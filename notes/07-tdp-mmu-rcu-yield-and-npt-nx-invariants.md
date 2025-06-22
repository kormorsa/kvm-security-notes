# KVM TDP MMU Lock-Yielding Iterator & NPT SPTE Invariants

**CVEs Covered**: `CVE-2021-47094`, `CVE-2022-50224`  
**Primary Files**: `arch/x86/kvm/mmu/tdp_mmu.c`, `arch/x86/kvm/mmu/tdp_iter.c`, `arch/x86/kvm/mmu/spte.c`

## 1. Architectural Shift: Legacy Shadow MMU vs. Modern TDP MMU

Since Linux 5.10+, KVM defaults on 64-bit x86 systems with Intel EPT or AMD NPT to the **Two-Dimensional Paging (TDP) MMU** (`arch/x86/kvm/mmu/tdp_mmu.c`):

- Unlike the legacy `rmap`-heavy shadow MMU (which serialized virtually all updates behind a write-locked `kvm->mmu_lock`), the TDP MMU traverses GPA-to-HPA radix trees under RCU (`rcu_read_lock()`) and uses `mmu_lock` in **read mode** for concurrent page faults via atomic `cmpxchg64` SPTE updates.
- Exclusive write acquisition of `kvm->mmu_lock` is still used for bulk teardown/zap operations (`tdp_mmu_zap_root`, `kvm_mmu_uninit_tdp_mmu`), which must periodically **yield** `mmu_lock` on large-memory VMs (hundreds of GiB of RAM) to avoid soft-lockups (`rcu_sched` stalls).

## 2. CVE-2021-47094: Double-Advance After `tdp_mmu_iter_cond_resched()` Restart

### Root Cause (`arch/x86/kvm/mmu/tdp_mmu.c`)

During bulk page-table zapping, KVM iterates over a TDP page-table root using `for_each_tdp_pte(iter, root, ...)`:

```c
#define for_each_tdp_pte(iter, root, min_level, start, end) \
    for (tdp_iter_start(&iter, root, min_level, start);     \
         iter.valid && iter.gfn < end;                      \
         tdp_iter_next(&iter))
```

Inside the loop body, when preemption or lock contention is detected, `tdp_mmu_iter_cond_resched(kvm, &iter, ...)` drops `kvm->mmu_lock`, calls `cond_resched()`, reacquires `kvm->mmu_lock`, and **resets `iter` back to the root (`tdp_iter_restart(&iter)`)** because concurrent vCPU threads may have modified or freed intermediate page-table pages while the lock was dropped!

Look at what happened when `tdp_mmu_iter_cond_resched()` returned `true` (indicating `iter` was just freshly restarted at the root entry) and the caller executed `continue;`:

```c
/* Vulnerable loop pattern in arch/x86/kvm/mmu/tdp_mmu.c */
for_each_tdp_pte(iter, root, PG_LEVEL_4K, start, end) {
    if (tdp_mmu_iter_cond_resched(kvm, &iter, false, shared))
        continue; /* BUG: jump to loop increment -> calls tdp_iter_next(&iter)! */

    ...
}
```

1. `tdp_iter_restart(&iter)` positioned `iter` directly on the **first valid top-level SPTE** (e.g., PML4 entry `0`, covering `0x0`..`0x7f_ffff_ffff`).
2. Executing `continue;` jumped straight to the `for` loop's post-expression **`tdp_iter_next(&iter)`** *without inspecting or descending into that restarted top-level SPTE*!
3. As a result, `tdp_iter_next()` stepped **over** the entire subtree under that top-level entry (skipping up to **512 GiB** of guest physical address space at PML4 level!), leaving live child page-table pages and non-zero `root->tdp_mmu_pages` accounting behind!
4. When the VM tore down (`kvm_mmu_uninit_tdp_mmu()`), `WARN_ON(!list_empty(&kvm->arch.tdp_mmu_roots))` or leaked TDP page-table memory triggered at `arch/x86/kvm/mmu/tdp_mmu.c:46`.

### Upstream Fix (`KVM: x86/mmu: Don't advance iterator after restart due to yielding`)

`tdp_iter_restart()` / `tdp_mmu_iter_cond_resched()` now marks `iter.yielded = true`, and `tdp_iter_next(&iter)` checks:

```c
if (iter->yielded) {
    iter->yielded = false;
    return;
}
```

Suppressing the post-loop advance on a yielded iteration guarantees that the restarted root SPTE is re-evaluated from the top of the tree before advancing.

## 3. CVE-2022-50224: NPT `PT64_NX_MASK` SPTE Validation in `make_spte()`

On AMD SVM with Nested Page Tables (NPT), `arch/x86/kvm/mmu/spte.c:make_spte()` constructs hardware NPT entries and runs `WARN_ON_ONCE(spte & ~valid_spte_bits)` sanity checks against architectural reserved-bit masks. Because NPT reuses x86-64 standard page-table bit layouts (unlike Intel EPT, where bit 63 is `SUPPRESS_VE` and execute permission lives in bit 2), failing to treat `PT64_NX_MASK` (bit 63, No-Execute) as a valid architectural SPTE bit under certain NPT configurations triggered spurious kernel warnings (`make_spte+0x327/0x340`) when mapping non-executable guest frames. Upstream explicitly includes `PT64_NX_MASK` in the valid NPT SPTE mask when `EFER.NXE` is active on the host.
