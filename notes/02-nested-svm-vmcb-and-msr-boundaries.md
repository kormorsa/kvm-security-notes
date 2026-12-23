# AMD Nested SVM: VMCB12 Double-Fetch, MSR Bitmap UAF, and Intercept Gaps

**CVEs Covered**: `CVE-2021-29657`, `CVE-2021-3656`, `CVE-2021-3653`  
**Primary Files**: `arch/x86/kvm/svm/nested.c`, `arch/x86/kvm/svm/svm.c`  
**Upstream Fix Commits**: `a58d9166a756` (`CVE-2021-29657`), `c7dfa4009965` (`CVE-2021-3656`), `0f923e07124d` (`CVE-2021-3653`)

## 1. Architectural Background: How KVM Emulates Nested SVM (`nSVM`)

On AMD processors supporting Secure Virtual Machine (SVM), `VMRUN` takes a physical address pointing to a 4 KiB **Virtual Machine Control Block (VMCB)** split into two regions:

- **Control Area (`0x000`–`0x3ff`)**: Intercept vectors, `msrpm_base_pa` (host physical address of the 8 KiB MSR permission bitmap), `iopm_base_pa`, `nested_ctl` (`NP_ENABLE` for Nested Page Tables), `ncr3`, `int_ctl`, and `asid`.
- **State Save Area (`0x400`–`0xfff`)**: Architectural guest registers (`es`..`gs`, `gdtr`, `idtr`, `efer`, `cr0`..`cr4`, `rip`, `rsp`, `rax`).

When an L1 guest hypervisor executes `VMRUN` to launch an L2 guest:
1. L0 KVM intercepts `SVM_EXIT_VMRUN` and invokes `nested_svm_vmrun(struct vcpu_svm *svm)`.
2. The L1-supplied VMCB (`vmcb12`) resides inside **L1 guest physical memory**, meaning another vCPU belonging to the same L1 VM can concurrently mutate `vmcb12` in RAM while L0 is processing `nested_svm_vmrun()`.
3. L0 backs up L1's state into `svm->nested.hsave` (a kernel-allocated `struct vmcb`), merges L0's mandatory security intercepts with L1's requested intercepts into the active VMCB (`svm->vmcb`, the one the CPU actually executes; since v5.13 the L1 and L2 copies are separate and called `vmcb01` / `vmcb02`), and enters guest mode (`enter_svm_guest_mode()`).

## 2. CVE-2021-29657: `nested_svm_vmrun()` TOCTOU & `msrpm` Use-After-Free

### Root Cause (`v5.10-rc1` through `v5.11.11`, fixed by `a58d9166a756`)

Prior to commit `a58d9166a756` ("KVM: SVM: load control fields from VMCB12 before checking them"), `nested_svm_vmrun()` mapped `vmcb12` directly into L0 virtual address space via `kvm_vcpu_map(&svm->vcpu, gpa_to_gfn(vmcb12_gpa), &map)` and validated control fields **in place**:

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
        /* report SVM_EXIT_ERR to L1 */
        goto out;
    }

    /* Save the current VMCB as "L1 state" */
    copy_vmcb_control_area(&hsave->control, &vmcb->control);

    /* [2] Second fetch: -> load_nested_vmcb_control(svm, &vmcb12->control) */
    enter_svm_guest_mode(svm, vmcb12_gpa, vmcb12);
    ...
}
```

The flaws chain together into a guest-to-host escape:

1. **TOCTOU Race on `INTERCEPT_VMRUN`**: `nested_vmcb_check_controls()` requires L1 to set `INTERCEPT_VMRUN` in `vmcb12`. A second L1 vCPU could clear that bit between the check (`[1]`) and `load_nested_vmcb_control()` (`[2]`), leaving `svm->nested.ctl` **without** the VMRUN intercept.
2. **`nested_svm_vmrun()` Re-entered While Already in L2**:
   - Normally, when L2 executes `VMRUN`, `nested_svm_exit_handled()` sees the intercept bit in `svm->nested.ctl` and reflects the exit to L1.
   - With the bit cleared, L0 handled the `VMRUN` itself and called `nested_svm_vmrun()` a second time while `svm->vmcb` still held **L2** state.
   - `copy_vmcb_control_area(&hsave->control, &vmcb->control)` then overwrote the saved L1 control area. `hsave->control.msrpm_base_pa`, which should point to the vCPU's permanent L1 MSR bitmap, now pointed at **`svm->nested.msrpm`**, the dynamically allocated nested MSR permission bitmap.
3. **Freeing `svm->nested.msrpm` While the VMCB Still Points to It**:
   - When the vCPU cleared `EFER.SVME`, `svm_set_efer()` called `svm_leave_nested()`, which copied `hsave->control` (with the wrong `msrpm_base_pa`) into the active VMCB.
   - `svm_set_efer()` then called `svm_free_nested()`, which freed the `svm->nested.msrpm` pages.
   - The hardware VMCB was left holding a **dangling physical address** for its MSR permission bitmap. If the host reused those pages and filled them with zeros, the matching intercept bits were cleared and the guest gained direct `RDMSR` / `WRMSR` access to host MSRs.

The dynamic allocation that makes step 3 possible was introduced by `2fcf4876ada` ("KVM: nSVM: implement on demand allocation of the nested state") in v5.10-rc1.

### Upstream Fix (`a58d9166a756`)

- **Single-Fetch Snapshot**: `nested_svm_vmrun()` now calls `load_nested_vmcb_control()` first, which copies `vmcb12->control` into `svm->nested.ctl`. `nested_vmcb_check_controls(&svm->nested.ctl)` then validates that private copy, so the checked value and the used value are the same.
- **Related Later Hardening (not part of this fix)**: v5.13 split the state into `vmcb01` (L1) and `vmcb02` (L2) and removed `hsave`, so an L2 VMCB can no longer be copied over L1's saved control area this way.

## 3. CVE-2021-3656 & CVE-2021-3653: Unvalidated VMCB12 Control Fields

### CVE-2021-3656: Unintercepted `VMLOAD` / `VMSAVE` in L2
- **Mechanism**: AMD's `VMLOAD` and `VMSAVE` instructions load/store hidden host/guest state (`FS`, `GS`, `TR`, `LDTR`, `KernelGSBase`, `STAR`, `LSTAR`, `CSTAR`, `SFMASK`, `SYSENTER_*`) using a **physical address** supplied in `RAX`. Unless they are intercepted or virtualized (`VLS`, Virtual VMLOAD/VMSAVE), that address bypasses Nested Page Tables (NPT).
- **Bug**: The `virt_ext` field from `vmcb12` was not validated. If L1 cleared `INTERCEPT_VMLOAD` / `INTERCEPT_VMSAVE` and also left VLS disabled for L2, `recalc_intercepts()` did not force the intercepts back on, allowing L2 to execute `VMSAVE` / `VMLOAD` against **L0 host physical addresses** in `RAX`.
- **Fix** (`c7dfa4009965`, "KVM: nSVM: always intercept VMLOAD/VMSAVE when nested"): `recalc_intercepts()` **unconditionally** sets `INTERCEPT_VMLOAD` and `INTERCEPT_VMSAVE` while running L2.

### CVE-2021-3653: AVIC Enabled Through `int_ctl`
- **Mechanism**: `vmcb12->control.int_ctl` contains `AVIC_ENABLE_MASK`. KVM took every `int_ctl` bit from `vmcb12` except a short denylist (`V_INTR_MASKING_MASK | V_GIF_ENABLE_MASK | V_GIF_MASK`), so L1 could turn on AVIC (Advanced Virtual Interrupt Controller) for L2. KVM never set up the AVIC backing-page pointers for L2, so the CPU ran with AVIC **enabled but uninitialized**, letting L2 read and write host physical memory at some offsets.
- **Fix** (`0f923e07124d`, "KVM: nSVM: avoid picking up unsupported bits from L2 in int_ctl"): replaces the denylist with an **allowlist**. Only `V_TPR_MASK | V_IRQ_INJECTION_BITS_MASK` (`V_IRQ_MASK | V_INTR_PRIO_MASK | V_IGN_TPR_MASK`) is taken from `vmcb12`; the `V_INTR_MASKING` and `V_GIF` bits come from L0's own VMCB.
