# KVM Hyper-V Enlightenments: SynIC, Stimer, and Missing In-Kernel LAPIC Checks

**CVEs Covered**: `CVE-2022-2153`, `CVE-2021-30178`  
**Primary Files**: `arch/x86/kvm/hyperv.c`, `arch/x86/kvm/x86.c`, `arch/x86/kvm/lapic.c`  
**Upstream Fix Commits**: `7ec37d1cbe17`, `00b5f37189d2`, `b1e34d325397` (`CVE-2022-2153`), `919f4ebc5987` (`CVE-2021-30178`)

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

KVM already refused to **enable** `KVM_CAP_HYPERV_SYNIC` / `KVM_CAP_HYPERV_SYNIC2` without an in-kernel irqchip (`irqchip_in_kernel()` check, `-EINVAL`). The gap was in the MSR path. Prior to the fix series:
1. A local user with `/dev/kvm` access could create a VM **without** calling `ioctl(KVM_CREATE_IRQCHIP)` (leaving `vcpu->arch.apic == NULL`) and never activate SynIC, yet still write SynIC and Stimer MSRs through `KVM_SET_MSRS`. The `synic->active` check was skipped for host-initiated writes (`if (!synic->active && !host) return 1;`).
2. Upon `ioctl(KVM_RUN)`, `vcpu_enter_guest()` processed pending `KVM_REQ_HV_STIMER` requests by calling `kvm_hv_process_stimers(vcpu)` (`arch/x86/kvm/hyperv.c`).
3. When an expired stimer delivered its message through SynIC, `synic_set_irq()` built an interrupt with the `APIC_DEST_SELF` shorthand and passed `vcpu->arch.apic` (`NULL`) as the source APIC. `kvm_irq_delivery_to_apic_fast()` then dereferenced `src->vcpu` in Ring-0 host kernel context. (Direct-mode stimers were not affected: `stimer_notify_direct()` already checked `lapic_in_kernel()`.)

```text
  Local User Process (/dev/kvm)
    |-> ioctl(KVM_CREATE_VM)          [No KVM_CREATE_IRQCHIP -> vcpu->arch.apic = NULL]
    |-> ioctl(KVM_CREATE_VCPU)        [SynIC is never activated]
    |-> ioctl(KVM_SET_MSRS)           [Host-initiated SynIC + STIMER0 MSR writes]
    `-> ioctl(KVM_RUN)
          `-> vcpu_enter_guest()
                `-> kvm_hv_process_stimers()
                      `-> stimer_expiration() -> stimer_send_msg()
                            `-> synic_deliver_msg() -> synic_set_irq()
                                  `-> kvm_irq_delivery_to_apic_fast()
                                        `-> src->vcpu with src == NULL!
```

The impact is a host kernel oops (local denial of service).

### Upstream Fix (`7ec37d1cbe17`, `00b5f37189d2`, `b1e34d325397`)

Upstream closed both the MSR entry point and the delivery path:
- **Block the MSR Writes** (`b1e34d325397`): `synic_set_msr()`, `stimer_set_config()` and `stimer_set_count()` now reject **non-zero** host writes when SynIC was not activated. Writing zero is still allowed because QEMU clears `HV_X64_MSR_STIMER0_CONFIG` without SynIC.
- **Check in `synic_set_irq()`** (`7ec37d1cbe17`): returns `-EINVAL` through `KVM_BUG_ON(!lapic_in_kernel(vcpu), ...)`.
- **Check in `kvm_irq_delivery_to_apic_fast()`** (`00b5f37189d2`): `KVM_BUG_ON(!src, kvm)` for `APIC_DEST_SELF`, which kills only the offending VM instead of crashing the host.

## 3. CVE-2021-30178: Lazily Allocated Hyper-V Context (`synic_get`)

During the Linux 5.12 cycle, two commits changed the lifetime of the per-vCPU Hyper-V context (`vcpu->arch.hyperv`):
- `4592b7eaa87d` ("KVM: x86: hyper-v: Allocate 'struct kvm_vcpu_hv' dynamically") turned it from a struct embedded in `kvm_vcpu_arch` into a heap pointer.
- `8f014550dfb1` ("KVM: x86: hyper-v: Make Hyper-V emulation enablement conditional") made the allocation **lazy**, so `to_hv_vcpu(vcpu)` returns `NULL` until a Hyper-V MSR is accessed or SynIC is enabled on that vCPU.

`synic_get()` only checked that the vCPU existed, then used `to_hv_synic(vcpu)` without checking whether the context had been allocated. The syzkaller reproducer reached it by **setting the VM's IRQ routing table with a Hyper-V SINT entry** without ever enabling SynIC (`kvm_set_irq_routing()` -> `kvm_hv_irq_routing_update()` -> `kvm_hv_set_sint_gsi()` -> `synic_get()`), causing a `NULL` pointer dereference. Commit `919f4ebc5987` changed the check to `if (!vcpu || !to_hv_vcpu(vcpu)) return NULL;`.
