# KVM TDP MMU Lock-Yielding Iterator & NPT SPTE Invariants

**CVEs Covered**: `CVE-2021-47094`, `CVE-2022-50224`  
**Primary Files**: `arch/x86/kvm/mmu/tdp_mmu.c`, `arch/x86/kvm/mmu/tdp_iter.c`, `arch/x86/kvm/mmu/mmu.c`  
**Upstream Fix Commits**: `3a0f64de479c` (`CVE-2021-47094`), `6c6ab524cfae` (`CVE-2022-50224`)

## 1. Architectural Shift: Legacy Shadow MMU vs. Modern TDP MMU

Linux 5.10 added the **Two-Dimensional Paging (TDP) MMU** (`arch/x86/kvm/mmu/tdp_mmu.c`) as an opt-in feature (`tdp_mmu` module parameter, off by default). Since Linux 5.15 it is enabled by default on 64-bit x86 hosts with Intel EPT or AMD NPT:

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

1. `tdp_iter_restart(&iter)` put `iter` back at the **root level**, on the top-level SPTE that covers the GFN being processed (`next_last_level_gfn`). That SPTE had not been visited since the restart.
2. Executing `continue;` jumped straight to the `for` loop's post-expression **`tdp_iter_next(&iter)`**, which advanced the iterator *before* the restarted SPTE was processed.
3. When zapping everything (`min_level == root_level`), the iterator may not step down, so `try_step_side()` moved **past** the current top-level entry and its entire subtree (up to **512 GiB** of guest physical address space at PML4 level).

A skipped top-level SPTE shows up in one of two ways:
- **Leak**: if both `kvm_tdp_mmu_zap_all()` and `kvm_tdp_mmu_put_root()` skip it, the shadow page is leaked and `kvm_mmu_uninit_tdp_mmu()` hits a `WARN` at `arch/x86/kvm/mmu/tdp_mmu.c:46`.
- **Use-After-Free**: if `kvm_tdp_mmu_zap_all()` skips it but `kvm_tdp_mmu_put_root()` zaps it later, KVM marks a `struct page` dirty/accessed after that page was already returned to the free list, which can corrupt data.

The underlying flaw dates back to `faaf05b00aec`, which added TDP MMU zapping. Commit `1af4a96025b3` made it much worse by moving the yield to the **start** of each loop iteration, before the current GFN is processed. Both are listed in the fix's `Fixes:` tags.

### Upstream Fix (`3a0f64de479c`, `KVM: x86/mmu: Don't advance iterator after restart due to yielding`)

`tdp_mmu_iter_cond_resched()` no longer restarts the walk itself. It only sets `iter->yielded = true`, and `tdp_iter_next()` performs the restart **instead of** advancing:

```c
void tdp_iter_next(struct tdp_iter *iter)
{
    if (iter->yielded) {
        tdp_iter_restart(iter);   /* also clears iter->yielded */
        return;
    }
    ...
}
```

The loop body therefore always sees the restarted root SPTE before the iterator moves on. The fix also adds `WARN_ON_ONCE(iter->yielded)` to the SPTE setters and marks `tdp_mmu_iter_cond_resched()` as `__must_check`.

## 3. CVE-2022-50224: `PT64_NX_MASK` Treated as Reserved for NPT

`make_spte()` (`arch/x86/kvm/mmu/spte.c`) checks each new SPTE against KVM's reserved-bit masks (`is_rsvd_spte(&vcpu->arch.mmu->shadow_zero_check, ...)`) and warns if a reserved bit is set. NPT uses the regular x86-64 page-table layout, so bit 63 is **No-Execute**. (In Intel EPT, bit 63 is `SUPPRESS_VE` and execute permission lives in bit 2.)

### Root Cause

`reset_tdp_shadow_zero_bits_mask()` (`arch/x86/kvm/mmu/mmu.c`) built the NPT masks with `nx = false`, which marked bit 63 as **reserved**. When the **NX huge page mitigation** (`kvm.nx_huge_pages`) was enabled, KVM set NX on huge-page SPTEs and tripped its own check (`make_spte+0x327/0x340`). This is a spurious kernel warning, not a memory-safety bug, although it matters on hosts that run with `panic_on_warn`.

### Upstream Fix (`6c6ab524cfae`, `KVM: x86/mmu: Treat NX as a valid SPTE bit for NPT`)

A one-word change passes `nx = true` for AMD. It is unconditional because KVM already refuses to load `kvm_amd` on CPUs without NX support (`b26a71a1a5b9`).
