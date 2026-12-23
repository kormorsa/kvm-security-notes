# x86 Paravirtualized Preemption & TLB Shootdown Race (`CVE-2022-39189`)

**CVE Covered**: `CVE-2022-39189`  
**Primary File**: `arch/x86/kvm/x86.c`  
**Upstream Fix Commit**: `6cd88243c7e03845a450795e134b488fc2afb736`

## 1. Background: `KVM_VCPU_PREEMPTED` & Paravirtualized TLB Shootdowns

Modern Linux guests running atop KVM enable paravirtualized steal-time (`MSR_KVM_STEAL_TIME`). Each vCPU registers a 64-byte `struct kvm_steal_time` structure in guest physical memory containing a `preempted` byte field:

- When L0 schedules a vCPU **out** (`kvm_arch_vcpu_put`), KVM calls `kvm_steal_time_set_preempted(vcpu)` to set `st->preempted = KVM_VCPU_PREEMPTED`.
- When L0 schedules the vCPU **back in** (`vcpu_enter_guest` -> `record_steal_time`), KVM clears `KVM_VCPU_PREEMPTED` (and checks `KVM_VCPU_FLUSH_TLB`).

To avoid sending expensive Inter-Processor Interrupts (IPIs) to sibling guest vCPUs that are currently **descheduled** on the host, the Linux guest kernel's paravirtualized `kvm_flush_tlb_multi()` optimizes remote TLB shootdowns:

1. If target `vCPU_B` has `KVM_VCPU_PREEMPTED` set in its shared `kvm_steal_time` struct, `vCPU_A` **skips sending an IPI** to `vCPU_B` and instead atomically sets `KVM_VCPU_FLUSH_TLB` in `vCPU_B`'s `preempted` field.
2. **Implicit Hardware Guarantee Assumed by Guest Kernel**: The guest kernel assumes that when `vCPU_B` was preempted out to the host (`VMEXIT`) and will later re-enter (`VMENTER`), either hardware VM-Entry flushes `vCPU_B`'s TLB or L0 KVM detects `KVM_VCPU_FLUSH_TLB` in `record_steal_time()` and executes `KVM_REQ_TLB_FLUSH` *before* `vCPU_B` resumes guest execution!

## 2. Root Cause: Reporting `KVM_VCPU_PREEMPTED` in the Middle of an Instruction

The re-entry side of this protocol was **not** the broken part. Before the fix, `kvm_arch_vcpu_load()` already requested `KVM_REQ_STEAL_UPDATE` unconditionally, so `record_steal_time()` ran and honored `KVM_VCPU_FLUSH_TLB` before the next `VMENTER`.

The flaw is that this flush only protects translations used **after** the next `VMENTER`. When a vCPU has exited to L0, KVM itself may be in the middle of a guest memory access (for example, emulating an instruction): the guest virtual address **has already been translated, but the access has not happened yet**. That in-flight translation lives in host software state, so no TLB flush can invalidate it.

Prior to commit `6cd88243c7e0`, `kvm_steal_time_set_preempted()` reported the vCPU as preempted wherever its thread was scheduled out, including at that point:

```text
  Guest vCPU_A (Running)                       Guest vCPU_B (Exited to L0)
  -------------------------------------------  -------------------------------------------
                                               1. vCPU_B exits to L0 and KVM starts
                                                  emulating an instruction. The guest
                                                  virtual address is translated, but the
                                                  memory access is still pending.
                                               2. Host preempts the vCPU_B thread:
                                                  `kvm_arch_vcpu_put()` sets
                                                  `st->preempted = KVM_VCPU_PREEMPTED`.
  3. Guest kernel changes the mapping and
     calls `kvm_flush_tlb_multi()`.
  4. Seeing `vCPU_B` marked `PREEMPTED`,
     `vCPU_A` skips the TLB shootdown IPI,
     sets `KVM_VCPU_FLUSH_TLB` in `st`, and
     treats the flush as complete. The old
     guest page can now be freed and reused.
                                               5. Host schedules vCPU_B back in.
                                                  `kvm_arch_vcpu_load()` requests
                                                  `KVM_REQ_STEAL_UPDATE`, but requests are
                                                  only processed at the next
                                                  `vcpu_enter_guest()`.
                                               6. Emulation resumes FIRST and completes
                                                  the pending access with the OLD
                                                  translation.
                                               7. Only now does `vcpu_enter_guest()` run
                                                  `record_steal_time()` and flush the TLB,
                                                  which is too late.
```

This is equivalent to using a stale TLB entry after the guest kernel was told the shootdown had finished. An unprivileged guest process could use it to reach a page the guest kernel had already reused, yielding **unprivileged Guest Ring-3 to Guest Ring-0 privilege escalation**. The host itself is not compromised.

## 3. Upstream Fix (`6cd88243c7e0`)

Commit `6cd88243c7e0` ("KVM: x86: do not report a vCPU as preempted outside instruction boundaries") only reports a vCPU as preempted when the guest is known to be at an instruction boundary:

1. A new flag, `vcpu->arch.at_instruction_boundary`, is cleared at the top of every `vcpu_run()` loop iteration.
2. The flag is set only when the VM-Exit was caused by a **host external interrupt** (`handle_external_interrupt_irqoff()` on VMX, `SVM_EXIT_INTR` in `svm_handle_exit_irqoff()` on SVM). A host reschedule request arrives as such an interrupt, so the common preemption case still benefits from the optimization.
3. `kvm_steal_time_set_preempted()` returns early when the flag is clear:

```c
if (!vcpu->arch.at_instruction_boundary) {
        vcpu->stat.preemption_other++;
        return;
}

vcpu->stat.preemption_reported++;
```

When the vCPU is not reported as preempted, sibling vCPUs fall back to sending a real TLB shootdown IPI. The new `preemption_reported` / `preemption_other` vCPU stats show how often each path is taken.
