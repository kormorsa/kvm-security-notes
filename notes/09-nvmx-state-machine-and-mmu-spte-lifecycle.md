# x86 MMU SPTE Transitions & Intel nVMX State Machine Invariants

**CVEs Covered**: `CVE-2026-23401`, `CVE-2021-47092`  
**Primary Files**: `arch/x86/kvm/mmu/mmu.c`, `arch/x86/kvm/mmu/spte.c`, `arch/x86/kvm/vmx/vmx.c`, `arch/x86/kvm/vmx/nested.c`  
**Upstream Fix Commits**: `aad885e77496` (`CVE-2026-23401`), `a80dfc025924` (`CVE-2021-47092`)

## 1. KVM x86 MMU SPTE State Machine Overview

In `arch/x86/kvm/mmu/`, each Shadow Page Table Entry (**SPTE** — whether an Intel EPT entry, AMD NPT entry, or nested shadow PTE) transitions among distinct states encoded via hardware present/reserved bits and software metadata bits:

1. **Removed / Non-Present (`0`)**: Unmapped slot; any guest access triggers an EPT Violation / `#NPF`.
2. **Shadow-Present (`is_shadow_present_pte(spte) == true`)**: Maps a valid host `pfn` backing a `kvm_memory_slot`. Holds accounting metadata (dirty/accessed tracking, `rmap` reverse-mapping linkage in the legacy shadow MMU, and page-table child counts).
3. **Cached Emulated MMIO SPTE (`is_mmio_spte(spte) == true`)**: Installed by `mark_mmio_spte()` when a guest accesses an address with **no backing `kvm_memory_slot`** (device MMIO). On Intel EPT, KVM intentionally sets reserved physical-address bits or suppress-VE / misconfiguration encodings so subsequent MMIO accesses trigger a fast **EPT Misconfiguration** (`EXIT_REASON_EPT_MISCONFIG`) directly to `handle_ept_misconfig()`, bypassing a full page-table walk!

Crucially, **a `shadow-present` SPTE and an `MMIO` SPTE are mutually exclusive states**: overwriting a `shadow-present` SPTE directly without zapping it corrupts `rmap` accounting, leaks stale TLB/EPT translations, and triggers kernel `WARN_ON(is_shadow_present_pte(*sptep))`.

## 2. CVE-2026-23401: Unzapped Shadow-Present SPTE During MMIO SPTE Creation

### Root Cause (`arch/x86/kvm/mmu/mmu.c`, fixed by `aad885e77496`; stable backports include `bce7fe59d435`)

When shadowing guest page tables (such as nested EPT or shadow paging), KVM caches translations from Guest Virtual Address (GVA) -> Guest Physical Address (GPA) -> Host Physical Address (HPA) in shadow SPTEs (`*sptep`).

Earlier commit `a54aa15c6bda3` assumed that an already `shadow-present` SPTE could **never** transition directly into an emulated MMIO SPTE inside `mmu_set_spte()`, reasoning that if a guest modified its own shadowed guest PTE (`gPTE`), KVM's write-protection trap (`kvm_mmu_pte_write`) would already have zapped the shadow SPTE before the next fault.

That assumption overlooked **asynchronous host-userspace modifications to guest memory outside KVM's write-trap path**:

```text
  Host Userspace Thread (VMM)                  vCPU Thread (arch/x86/kvm/mmu/mmu.c)
  -------------------------------------------  -------------------------------------------
  1. Guest gPTE initially points to valid
     RAM GPA_1 -> *sptep is shadow-present.
  2. Host userspace writes directly to the
     guest page-table page via HVA (mmap),
     changing gPTE from GPA_1 (memslot RAM)
     to GPA_2 (unmapped emulated MMIO)!
     (Host HVA write bypasses guest EPT
      write-protection, so *sptep stays
      shadow-present!)
                                               3. Guest faults on the GVA (`ept_page_fault`
                                                  -> `kvm_mmu_do_page_fault`).
                                               4. Shadow walker reads the updated gPTE
                                                  (now GPA_2 -> `PFN_NOSLOT` / MMIO).
                                               5. `mmu_set_spte()` calls `mark_mmio_spte()`
                                                  directly on `*sptep` while
                                                  `is_shadow_present_pte(*sptep)` is TRUE!
```

Because `mmu_set_spte()` jumped straight into `mark_mmio_spte(vcpu, sptep, gfn, pte_access)` without first dropping/zapping the existing `shadow-present` SPTE:
- `WARN_ON_ONCE(is_shadow_present_pte(*sptep))` fired at `arch/x86/kvm/mmu/mmu.c:mark_mmio_spte()`.
- In the legacy shadow MMU, overwriting a live `shadow-present` SPTE without calling `mmu_spte_clear_track_bits()` / `rmap_remove()` leaves a **dangling `rmap` pointer** referencing an SPTE that now holds MMIO generation bits rather than a valid PFN, violating MMU memory-safety invariants and risking host DoS or rmap corruption.

### Upstream Fix (`KVM: x86/mmu: Drop/zap existing present SPTE even when creating an MMIO SPTE`)

The fix **moves** the MMIO branch in `mmu_set_spte()` so that it runs *after* the existing shadow-present handling. That earlier code already drops or zaps the old SPTE (removing its `rmap` entry) and records in `flush` whether a remote TLB flush is needed:

```c
if (is_shadow_present_pte(*sptep)) {
    /* existing handling: drop/zap the old SPTE and set 'flush' if required */
    ...
}

if (unlikely(is_noslot_pfn(pfn))) {
    vcpu->stat.pf_mmio_spte_created++;
    mark_mmio_spte(vcpu, sptep, gfn, pte_access);
    if (flush)
        kvm_flush_remote_tlbs_gfn(vcpu->kvm, gfn, level);
    return RET_PF_EMULATE;
}
```

## 3. CVE-2021-47092: Intel nVMX Contradictory `vmx->fail` vs. `emulation_required`

### Architectural Distinction: VM-Fail vs. VM-Exit in Intel SDM

In Intel VMX (`arch/x86/kvm/vmx/nested.c`), `VMLAUNCH` / `VMRESUME` has two strictly disjoint error reporting mechanisms:
- **VM-Fail (`CF=1` or `ZF=1` in L1 `RFLAGS`)**: Triggered by invalid **host-state or VMCS control fields** prior to loading guest state. No VM-Exit occurs, and `VMCS.EXIT_REASON` is untouched.
- **VM-Exit (`EXIT_REASON_INVALID_STATE`, reason 33)**: Triggered by invalid **guest architectural state** (`emulation_required == true` when `enable_unrestricted_guest == 0`). Hardware transitions cleanly via a VM-Exit back to the VMM.

### Root Cause & Fix

A regression set `vmx->fail = 1` when `is_guest_mode(vcpu)` (L2 active) coincided with `vmx->emulation_required`. Because `__vmx_handle_exit()` intercepts `emulation_required` *before* checking nested exits (`handle_invalid_guest_state()`), `vmx->fail = 1` remained silently armed while L2 continued running or tore down. During VM teardown (`vmx_free_vcpu` -> `vmx_leave_nested` -> `nested_vmx_vmexit`), KVM hit `WARN_ON_ONCE(vmx->fail)` because an active L2 context can never legitimately hold a pending L1 VM-Fail flag.

The fix (`a80dfc025924`, in `vmx_vcpu_run()`) unconditionally sets `vmx->fail = 0` whenever entering the `emulation_required` guest-state path, preserving strict separation between VMCS control validation (`VM-Fail`) and guest-state checks (`VM-Exit`).
