# AMD Nested SVM: VMCB12 Double-Fetch, MSR Bitmap UAF, and Intercept Gaps

**CVEs Covered**: `CVE-2021-29657`, `CVE-2021-3656`, `CVE-2021-3653`  
**Primary Files**: `arch/x86/kvm/svm/nested.c`, `arch/x86/kvm/svm/svm.c`

## 1. Architectural Background: How KVM Emulates Nested SVM (`nSVM`)

On AMD processors supporting Secure Virtual Machine (SVM), `VMRUN` takes a physical address pointing to a 4 KiB **Virtual Machine Control Block (VMCB)** split into two regions:

- **Control Area (`0x000`–`0x3ff`)**: Intercept vectors, `msrpm_base_pa` (host physical address of the 8 KiB MSR permission bitmap), `iopm_base_pa`, `nested_ctl` (`NP_ENABLE` for Nested Page Tables), `ncr3`, `int_ctl`, and `asid`.
- **State Save Area (`0x400`–`0xfff`)**: Architectural guest registers (`es`..`gs`, `gdtr`, `idtr`, `efer`, `cr0`..`cr4`, `rip`, `rsp`, `rax`).

When an L1 guest hypervisor executes `VMRUN` to launch an L2 guest:
1. L0 KVM intercepts `SVM_EXIT_VMRUN` and invokes `nested_svm_vmrun(struct vcpu_svm *svm)`.
2. The L1-supplied VMCB (`vmcb12`) resides inside **L1 guest physical memory**, meaning another vCPU belonging to the same L1 VM can concurrently mutate `vmcb12` in RAM while L0 is processing `nested_svm_vmrun()`.
3. L0 backs up L1's host state into `svm->nested.hsave` (a kernel-allocated `struct vmcb`), merges L0's mandatory security intercepts with L1's requested intercepts into `svm->vmcb02` (the shadow VMCB actually executed by the CPU), and enters guest mode (`enter_svm_guest_mode()`).

## 2. CVE-2021-29657: `nested_svm_vmrun()` TOCTOU & `msrpm` Use-After-Free

### Root Cause (`v5.10-rc1` through `v5.11.11`, fixed by `a58d9166a756`)

Prior to commit `a58d9166a756` ("KVM: nSVM: avoid picking up unsupported bits from L2 in int_ctl" / VMCB12 snapshot rework), `nested_svm_vmrun()` mapped `vmcb12` directly into L0 virtual address space via `kvm_vcpu_map(&svm->vcpu, gpa_to_gfn(vmcb12_gpa), &map)` and validated control fields **in place**:

```c
/* Simplified pre-patch control flow in arch/x86/kvm/svm/nested.c */
int nested_svm_vmrun(struct vcpu_svm *svm)
{
    struct vmcb *vmcb12;
    struct kvm_host_map map;

    ret = kvm_vcpu_map(&svm->vcpu, gpa_to_gfn(vmcb12_gpa), &map);
    vmcb12 = map.hva;

    /* [1] First fetch: consistency checks run directly against shared guest memory */
    if (!nested_vmcb_checks(svm, vmcb12)) {
        kvm_vcpu_unmap(&svm->vcpu, &map, false);
        return 1;
    }

    /* [2] Second fetch window: enter_svm_guest_mode() re-reads vmcb12->control */
    load_nested_vmcb_control(svm, &vmcb12->control);
    ...
}
```

Two distinct flaws combined into a guest-to-host escape:

1. **TOCTOU Race on `SVM_NESTED_CTL_NP_ENABLE` / Control Fields**: A second L1 vCPU could flip control bits inside `vmcb12->control` between `nested_vmcb_checks()` (`[1]`) and `load_nested_vmcb_control()` (`[2]`), allowing an L2 entry with an inconsistent `nested_ctl` state that caused an immediate `#VMEXIT(VMEXIT_INVALID)` *after* `is_guest_mode(vcpu)` had already been set.
2. **Corrupting `svm->nested.hsave->control.msrpm_base_pa` on Nested `VMRUN`**:
   - Normally, L1 cannot intercept `VMRUN` or trick L0 into running `nested_svm_vmrun()` while *already* in L2 guest mode because `INTERCEPT_VMRUN` is cleared from `svm->nested.ctl` once handled.
   - However, when the raced `VMEXIT_INVALID` path left stale control state or when a second `nested_svm_vmrun()` executed while `svm->vmcb` still pointed to the nested VMCB02, `copy_vmcb_control_area(&hsave->control, &svm->vmcb->control)` overwrote L1's saved `hsave->control.msrpm_base_pa` (which should point to L0's static L1 MSR bitmap) with **`svm->nested.msrpm`**, the dynamically allocated nested MSR permission bitmap!
3. **Freeing `svm->nested.msrpm` While `hsave` Still Points to Its Physical Address**:
   - When the vCPU subsequently cleared `EFER.SVME` (`svm_set_efer()` -> `svm_leave_nested()` -> `svm_free_nested()`), KVM freed the `svm->nested.msrpm` pages back to the Linux page allocator (`__free_pages()`), **without** resetting `hsave->control.msrpm_base_pa`.
   - Upon the next `VMEXIT` back to L1 context, `nested_svm_vmexit()` restored `svm->vmcb->control` from `hsave->control`, installing the **dangling physical address (`msrpm_base_pa`) of the freed 8 KiB pages** into the active hardware VMCB!
   - By reclaiming those freed physical pages inside guest RAM (page spray) and filling them with `0x00` bits, the guest cleared every MSR intercept bit in hardware, gaining unrestricted `RDMSR` / `WRMSR` access to host-only MSRs (such as `MSR_LSTAR` / `MSR_VM_HSAVE_PA`).

### Upstream Fix

- **Single-Fetch Snapshot**: `load_nested_vmcb_control()` now snapshots `vmcb12->control` into `svm->nested.ctl` *before* running `nested_vmcb_check_controls(&svm->nested.ctl)`, eliminating the guest-memory double-fetch window.
- **Strict State Separation (`vmcb01` vs. `vmcb02`)**: KVM refactored `hsave` handling so `vmcb01` permanently holds L1's control area and `msrpm_base_pa`, preventing nested `VMRUN` paths from polluting L1's host-controlled MSR bitmap pointer.

## 3. CVE-2021-3656 & CVE-2021-3653: Missing Nested SVM Intercepts

### CVE-2021-3656: Unintercepted `VMLOAD` / `VMSAVE` in L2
- **Mechanism**: AMD's `VMLOAD` and `VMSAVE` instructions load/store hidden host/guest state (`FS`, `GS`, `TR`, `LDTR`, `KernelGSBase`, `STAR`, `LSTAR`, `CSTAR`, `SFMASK`, `SYSENTER_*`) using a **physical address** supplied in `RAX` — bypassing Nested Page Tables (NPT) unless virtualized (`vls` / Virtual VMLOAD/VMSAVE) or intercepted!
- **Bug**: If L1 cleared `INTERCEPT_VMLOAD` and `INTERCEPT_VMSAVE` in `vmcb12`, `recalc_intercepts()` in older kernels failed to force those intercepts on when Virtual VMLOAD/VMSAVE was disabled or constrained, allowing L2 to execute `VMSAVE` / `VMLOAD` against arbitrary **L0 host physical addresses** in `RAX`.
- **Fix**: Force `INTERCEPT_VMLOAD` and `INTERCEPT_VMSAVE` in `vmcb02` whenever hardware virtualized VMLOAD/VMSAVE cannot safely confine `RAX` via NPT.

### CVE-2021-3653: `V_INTR_MASKING_MASK` & AVIC Physical Page Access
- **Mechanism**: `vmcb12->control.int_ctl` contains `V_INTR_MASKING_MASK` and `AVIC_ENABLE_MASK`. Copying unfiltered `int_ctl` bits from `vmcb12` into `vmcb02` allowed L1 to enable AVIC (Advanced Virtual Interrupt Controller) in `vmcb02` with L1-controlled physical backing pointers (`avic_backing_page`), risking writes to host physical frames.
- **Fix**: Explicitly mask `vmcb02->control.int_ctl` to an allowlist of virtual interrupt bits (`V_IRQ_MASK | V_TPR_MASK | ...`), stripping unsupported hardware-physical control flags from L1 input.
