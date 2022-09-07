# x86 Paravirtualized Preemption & TLB Shootdown Race (`CVE-2022-39189`)

**CVE Covered**: `CVE-2022-39189`  
**Primary File**: `arch/x86/kvm/x86.c`  
**Upstream Fix Commit**: `6cd88243c7e03845a450795e134b488fc2afb736`

## 1. Background: `KVM_VCPU_PREEMPTED` & Paravirtualized TLB Shootdowns

Modern Linux guests running atop KVM enable paravirtualized steal-time (`MSR_KVM_STEAL_TIME`). Each vCPU registers a 64-byte `struct kvm_steal_time` structure in guest physical memory containing a `preempted` byte field:

- When L0 schedules a vCPU **out** (`kvm_arch_vcpu_put`), KVM calls `kvm_steal_time_set_preempted(vcpu)` to set `st->preempted |= KVM_VCPU_PREEMPTED`.
- When L0 schedules the vCPU **back in** (`vcpu_enter_guest` -> `record_steal_time`), KVM clears `KVM_VCPU_PREEMPTED` (and checks `KVM_VCPU_FLUSH_TLB`).

To avoid sending expensive Inter-Processor Interrupts (IPIs) to sibling guest vCPUs that are currently **descheduled** on the host, the Linux guest kernel's paravirtualized `kvm_flush_tlb_multi()` optimizes remote TLB shootdowns:

1. If target `vCPU_B` has `KVM_VCPU_PREEMPTED` set in its shared `kvm_steal_time` struct, `vCPU_A` **skips sending an IPI** to `vCPU_B` and instead atomically sets `KVM_VCPU_FLUSH_TLB` in `vCPU_B`'s `preempted` field.
2. **Implicit Hardware Guarantee Assumed by Guest Kernel**: The guest kernel assumes that when `vCPU_B` was preempted out to the host (`VMEXIT`) and will later re-enter (`VMENTER`), either hardware VM-Entry flushes `vCPU_B`'s TLB or L0 KVM detects `KVM_VCPU_FLUSH_TLB` in `record_steal_time()` and executes `KVM_REQ_TLB_FLUSH` *before* `vCPU_B` resumes guest execution!

## 2. Root Cause: Premature `KVM_VCPU_PREEMPTED` Without Guaranteed `record_steal_time()`

With **VPID** (Intel Virtual Processor ID) or **ASID** (AMD Address Space ID) enabled, a normal `VMEXIT` followed by `VMENTER` on the same host pCPU **does NOT flush the vCPU's linear/combined TLB entries**!

Prior to commit `6cd88243c7e0`, `kvm_arch_vcpu_put()` called `kvm_steal_time_set_preempted(vcpu)` whenever the host kernel preempted the vCPU thread (for example, inside `vcpu_run()` loop between VM-Exits or during conditional rescheduling `cond_resched()`), **even when `KVM_REQ_STEAL_TIME` was NOT requested on re-entry**:

```text
  Guest vCPU_A (Running)                       Guest vCPU_B (Preempted in Host Loop)
  -------------------------------------------  -------------------------------------------
                                               1. vCPU_B exits to L0 (VPID keeps vCPU_B's
                                                  guest PTEs hot in hardware TLB!).
                                               2. Host preempts vCPU_B thread:
                                                  `kvm_arch_vcpu_put()` sets
                                                  `st->preempted = KVM_VCPU_PREEMPTED`.
  3. Guest kernel unmaps a sensitive page
     (e.g., `munmap` / page table free) and
     calls `kvm_flush_tlb_multi()`.
  4. Seeing `vCPU_B` marked `PREEMPTED`,
     `vCPU_A` skips the TLB shootdown IPI,
     sets `KVM_VCPU_FLUSH_TLB` in `st`, and
     frees the physical guest page back to
     the guest page allocator!
  5. Guest reallocates that physical page
     for a privileged kernel structure
     (e.g., page table or `cred` / pipe buf).
                                               6. Host schedules vCPU_B back onto the
                                                  SAME physical CPU core!
                                               7. `kvm_arch_vcpu_load()` runs, creative
                                                  path does NOT set `KVM_REQ_STEAL_TIME`!
                                               8. `vcpu_enter_guest()` skips
                                                  `record_steal_time()`, NEVER checks
                                                  `KVM_VCPU_FLUSH_TLB`, and executes
                                                  `VMRESUME` with the STALE VPID TLB!
```

Because `vCPU_B` resumed execution with **both**:
- Its stale writable TLB entry still pointing to the freed-and-reallocated guest physical page, AND
- `st->preempted` still falsely left set or unchecked until a later steal-time tick,

an unprivileged user-space thread pinned on `vCPU_B` inside the guest could continue reading and writing a physical page that the guest kernel had already freed and reused for privileged kernel memory — yielding **unprivileged Guest Ring-3 to Guest Ring-0 privilege escalation** inside KVM virtual machines!

## 3. Upstream Fix (`6cd88243c7e0`)

Commit `6cd88243c7e0` ("KVM: x86: Set `KVM_REQ_STEAL_TIME` in `kvm_arch_vcpu_load()`" / deferring `KVM_VCPU_PREEMPTED` synchronization) enforces a strict invariant between `kvm_steal_time_set_preempted()` and `record_steal_time()`:

1. Whenever L0 marks a vCPU as `KVM_VCPU_PREEMPTED` during `vcpu_put()`, L0 **must** unconditionally arm `KVM_REQ_STEAL_TIME` before the next `VMENTER` (or only mark `KVM_VCPU_PREEMPTED` when exiting to userspace / scheduling out with `KVM_REQ_STEAL_TIME` guaranteed on `vcpu_load`).
2. Before `VMENTER`, `record_steal_time()` atomically `xchg()`s `st->preempted` back to `0`; if `KVM_VCPU_FLUSH_TLB` was set by a sibling vCPU during the preemption window, L0 immediately executes `kvm_vcpu_flush_tlb_guest(vcpu)` (invalidating VPID/ASID guest linear translations) prior to `VMRESUME`.
