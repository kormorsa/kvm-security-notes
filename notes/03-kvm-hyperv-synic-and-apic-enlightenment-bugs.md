# KVM Hyper-V Enlightenments: SynIC, Stimer, and Missing In-Kernel LAPIC Checks

**CVEs Covered**: `CVE-2022-2153`, `CVE-2021-30178`  
**Primary Files**: `arch/x86/kvm/hyperv.c`, `arch/x86/kvm/x86.c`, `arch/x86/kvm/lapic.c`  
**Upstream Fix Commits**: `00b5f37189d2`, `7ec37d1cbe17`, `b1e34d325397`, `919f4ebc5987`

## 1. Why Linux KVM Emulates Hyper-V (`arch/x86/kvm/hyperv.c`)

When hosting Windows guests on Linux KVM, QEMU/libvirt exposes **Hyper-V Enlightenments** (`hv_relaxed`, `hv_vapic`, `hv_spinlocks`, `hv_synic`, `hv_stimer`, `hv_tlbflush`) via synthetic CPUID leaves (`0x40000000`–`0x4000000A`) and synthetic MSRs (`0x40000000`+). Windows kernels detect these enlightenments and switch from expensive APIC/timer MMIO exits to fast paravirtualized Hyper-V interfaces:

- **SynIC (Synthetic Interrupt Controller)**: Per-vCPU message & event-flag pages (`HV_X64_MSR_SIMP`, `HV_X64_MSR_SIEFP`) plus 16 Synthetic Interrupt Sources (`SINT0`..`SINT15`).
- **Stimers (Synthetic Timers)**: 4 per-vCPU high-precision timers (`STIMER0`..`STIMER3`) programmed via MSRs that deliver expiration events through SynIC SINT vectors into the vCPU's Local APIC.

Crucially, **KVM allows user space to configure VM interrupt controllers in three distinct modes**:
1. **Full In-Kernel IRQCHIP (`KVM_CREATE_IRQCHIP`)**: Both IOAPIC/PIC and per-vCPU Local APIC (`vcpu->arch.apic != NULL`) live in Ring-0 KVM.
2. **Split IRQCHIP (`KVM_CAP_SPLIT_IRQCHIP`)**: IOAPIC lives in user space (QEMU), while per-vCPU LAPIC lives in Ring-0 KVM (`lapic_in_kernel(vcpu) == true`).
3. **User-Space IRQCHIP (No `KVM_CREATE_IRQCHIP`)**: `vcpu->arch.apic` is **`NULL`**! Interrupts are injected manually by user space via `KVM_INTERRUPT`.

## 2. CVE-2022-2153: `vcpu->arch.apic` NULL Dereference via Hyper-V Stimers

### Root Cause (`arch/x86/kvm/hyperv.c` & `arch/x86/kvm/lapic.c`)

SynIC and Synthetic Timers inherently depend on an **in-kernel Local APIC** (`lapic_in_kernel(vcpu) == true`) to inject synthetic interrupt vectors (`kvm_irq_delivery_to_apic_fast()`).

However, prior to the `00b5f37189d2` / `b1e34d325397` fix series:
1. A local user with `/dev/kvm` access could create a VM **without** calling `ioctl(KVM_CREATE_IRQCHIP)` (leaving `vcpu->arch.apic == NULL`), yet still enable `KVM_CAP_HYPERV_SYNIC` / write Hyper-V Stimer MSRs via `KVM_SET_MSRS`!
2. Upon `ioctl(KVM_RUN)`, `vcpu_enter_guest()` processed pending `KVM_REQ_HV_STIMER` requests by calling `kvm_hv_process_stimers(vcpu)` (`arch/x86/kvm/hyperv.c`).
3. When an expired stimer fired in direct or SynIC mode, delivery called into `synic_set_irq()` -> `kvm_apic_set_irq()` / `kvm_irq_delivery_to_apic_fast()`, which dereferenced **`vcpu->arch.apic` (`NULL`)** inside Ring-0 host kernel context:

```text
  Local User Process (/dev/kvm)
    |-> ioctl(KVM_CREATE_VM)          [No KVM_CREATE_IRQCHIP -> vcpu->arch.apic = NULL]
    |-> ioctl(KVM_CREATE_VCPU)
    |-> ioctl(KVM_ENABLE_CAP, KVM_CAP_HYPERV_SYNIC)
    |-> ioctl(KVM_SET_MSRS)           [Arm HV_X64_MSR_STIMER0_CONFIG / COUNT]
    `-> ioctl(KVM_RUN)
          `-> vcpu_enter_guest()
                `-> kvm_hv_process_stimers()
                      `-> stimer_expiration() -> synic_set_irq()
                            `-> kvm_irq_delivery_to_apic_fast()
                                  `-> NULL pointer dereference on apic!
```

### Upstream Fix (`7ec37d1cbe17`, `00b5f37189d2`, `b1e34d325397`)

Upstream closed both the API entry gate and the delivery fast-path:
- **Gate SynIC Capability on In-Kernel LAPIC**: `kvm_hv_activate_synic()` now rejects `KVM_CAP_HYPERV_SYNIC` / `KVM_CAP_HYPERV_SYNIC2` with `-EINVAL` if `!lapic_in_kernel(vcpu)`.
- **Defensive Guard in Delivery**: `kvm_apic_set_irq()` and fast APIC delivery paths verify `lapic_in_kernel(vcpu)` rather than assuming callers already checked IRQCHIP configuration.

## 3. CVE-2021-30178: Conditional Hyper-V Context Allocation (`synic_get`)

During the Linux 5.12 cycle, commit `8f014550dfb1` ("KVM: x86: hyper-v: Make Hyper-V emulation enablement conditional") switched `vcpu_hv` (`vcpu->arch.hyperv`) from an embedded struct inside `kvm_vcpu_arch` to a **lazily allocated heap pointer** (`to_hv_vcpu(vcpu)` returning `NULL` until Hyper-V CPUID/capabilities are enabled on that vCPU).

Helper `to_hv_synic(vcpu)` / `synic_get()` dereferenced `&hv_vcpu->synic` without checking whether `hv_vcpu` had been allocated yet, allowing cross-vCPU SynIC message/event operations targeting an uninitialized vCPU ID to hit a `NULL` pointer offset dereference. Commit `919f4ebc5987` added explicit `hv_vcpu` NULL checks in `synic_get()`.
