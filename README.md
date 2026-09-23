# Linux KVM Security & Root-Cause Notes

Source-level root-cause analyses of Linux Kernel KVM (`arch/x86/kvm/`, `virt/kvm/`, `drivers/vhost/`, `drivers/vfio/`, and `drivers/iommu/iommufd/`) isolation boundary bugs, tracking how subtle state transitions across nested virtualization control blocks, two-dimensional page tables (EPT/NPT), confidential computing GHCB channels (SEV-SNP), paravirtualized shared memory, `kvm_memory_slot` VMA mappings, and PCIe/IOMMU passthrough violate hypervisor invariants.

All notes and diagnostic utilities focus strictly on **kernel source-code mechanics, invariant breakdowns, upstream patch diffs, and defensive host detection & hardening**.

## KVM & Virtualization Isolation Surface Map

```text
  Guest Ring 0 / Ring 3 (L1, Nested L2, or Encrypted SEV-SNP / TDX Guest)
  =======================================================================================================
     |                     |                     |                     |                     |
     | VM-Exit (VMX/SVM)   | EPT / NPT / TDP     | SEV-SNP GHCB / PV   | vhost / irqbypass   | VFIO & iommufd
     v                     v                     v                     v                     v
  +------------------+  +-------------------+  +-------------------+  +-------------------+  +----------------+
  | {vmx,svm}/nested |  | mmu.c & tdp_mmu.c |  | svm/sev.c & x86.c |  | vhost/vdpa.c      |  | vfio_pci &     |
  | - VMCS12/VMCB12  |  | - Shadow/TDP SPTE |  | - VMGEXIT PSC OOB |  | - eventfd_ctx UAF |  | iommufd/       |
  | - msrpm UAF      |  | - mark_mmio_spte  |  | - guest_memfd     |  | - producer tokens |  | - ecap_perms[] |
  | - VMLOAD / AVIC  |  | - RCU iter yields |  | - Steal-time TLB  |  | - vring ioctls    |  | - async fput() |
  +------------------+  +-------------------+  +-------------------+  +-------------------+  +----------------+
```

## Case Studies (15 CVEs Analyzed Across 10 Notes)

| Note | CVE(s) | Subsystem & File | Core Bug Class | Upstream Fix |
| :--- | :--- | :--- | :--- | :--- |
| [`01-memslot-vma-pfnmap-refcount-boundaries.md`](./notes/01-memslot-vma-pfnmap-refcount-boundaries.md) | `CVE-2021-22543` | Core Memory Slots (`virt/kvm/kvm_main.c`) | Asymmetric `struct page` refcounting on `VM_IO \| VM_PFNMAP` VMAs leading to premature page free | `f8be156be163` series |
| [`02-nested-svm-vmcb-and-msr-boundaries.md`](./notes/02-nested-svm-vmcb-and-msr-boundaries.md) | `CVE-2021-29657`, `CVE-2021-3656`, `CVE-2021-3653` | AMD nSVM (`arch/x86/kvm/svm/nested.c`) | VMCB12 TOCTOU double-fetch, `msrpm` UAF, missing `VMLOAD`/`VMSAVE` & `V_INTR_MASKING` intercepts | `a58d9166a756` et al. |
| [`03-kvm-hyperv-synic-and-apic-enlightenment-bugs.md`](./notes/03-kvm-hyperv-synic-and-apic-enlightenment-bugs.md) | `CVE-2022-2153`, `CVE-2021-30178` | Hyper-V Emulation (`arch/x86/kvm/hyperv.c`) | `vcpu->arch.apic` NULL dereference when SynIC stimers fire without in-kernel LAPIC | `00b5f37189d2` et al. |
| [`04-paravirt-preemption-and-tlb-shootdown.md`](./notes/04-paravirt-preemption-and-tlb-shootdown.md) | `CVE-2022-39189` | x86 Paravirt Steal Time (`arch/x86/kvm/x86.c`) | Stale VPID/ASID TLB entries retained when `KVM_VCPU_PREEMPTED` skips `record_steal_time()` | `6cd88243c7e0` |
| [`05-vhost-vdpa-irq-bypass-eventfd-uaf.md`](./notes/05-vhost-vdpa-irq-bypass-eventfd-uaf.md) | `CVE-2024-47748` | Kernel vDPA (`drivers/vhost/vdpa.c`) | Dangling `irq_bypass_producer.token` (`eventfd_ctx`) UAF across `VHOST_SET_VRING_CALL` | `02e9e93` / `ca64edd` |
| [`06-vfio-pci-passthrough-ecap-and-iommu-dma.md`](./notes/06-vfio-pci-passthrough-ecap-and-iommu-dma.md) | `CVE-2024-53214` | VFIO PCI Passthrough (`drivers/vfio/pci/vfio_pci_config.c`) | Out-of-bounds `ecap_perms[]` read when hiding first-in-list PCIe Extended Capability at `0x100` | `9567bd34aa3b` |
| [`07-tdp-mmu-rcu-yield-and-npt-nx-invariants.md`](./notes/07-tdp-mmu-rcu-yield-and-npt-nx-invariants.md) | `CVE-2021-47094`, `CVE-2022-50224` | TDP MMU (`arch/x86/kvm/mmu/tdp_mmu.c`, `spte.c`) | Double-advance of `tdp_iter` after `mmu_lock` reschedule restart; NPT `PT64_NX_MASK` SPTE validation | `1af4a96025b3` follow-up |
| [`08-iommufd-fd-abort-and-ioas-pagetable-races.md`](./notes/08-iommufd-fd-abort-and-ioas-pagetable-races.md) | `CVE-2025-39966`, `CVE-2024-50120` | IOMMUFD (`drivers/iommu/iommufd/`) | Async `fput()` deferred `release()` UAF race against `iommufd_object` abort; `iopt_area` rollback | `c9b7c809b89f` et al. |
| [`09-nvmx-state-machine-and-mmu-spte-lifecycle.md`](./notes/09-nvmx-state-machine-and-mmu-spte-lifecycle.md) | `CVE-2026-23401`, `CVE-2021-47092` | x86 MMU & Intel nVMX (`arch/x86/kvm/mmu/mmu.c`, `vmx/nested.c`) | Unzapped shadow-present SPTE during MMIO SPTE installation; contradictory L2 `vmx->fail` state | `bce7fe59d435` et al. |
| [`10-sev-snp-ghcb-psc-and-gmem-boundaries.md`](./notes/10-sev-snp-ghcb-psc-and-gmem-boundaries.md) | `CVE-2026-53360`, `CVE-2026-90040` | AMD SEV-SNP (`arch/x86/kvm/svm/sev.c`) | Guest-driven GHCB Page State Change (`PSC`) host slab OOB read/write; `sev_gmem_invalidate` reload | `db3f2195d293` et al. |

## Read-Only Host Auditing & Detection Engineering (`tools/`)

- **`tools/audit-kvm-host.sh`**: Static sysfs & DAC check inspecting `kvm_intel`/`kvm_amd` `nested`, `nx_huge_pages`, `vfio_iommu_type1.allow_unsafe_interrupts`, IOMMU groups, `vfio-noiommu`, and permissions on `/dev/kvm`, `/dev/vhost-*`, `/dev/vfio/*`.
- **`tools/inspect_kvm_caps.c`**: C diagnostic querying `/dev/kvm` via `ioctl(KVM_CHECK_EXTENSION)` to enumerate exposed kernel virtualization capabilities (`KVM_CAP_NESTED_STATE`, `KVM_CAP_HYPERV_SYNIC`, `KVM_CAP_SYNC_MMU`).
- **`tools/trace-kvm-anomalies.bt`**: Live `bpftrace` / eBPF telemetry script monitoring 10-second burst rates across `kvm:kvm_nested_vmrun`, `kvm:kvm_page_fault`, `kvm:kvm_vmgexit_enter` (SEV-SNP GHCB traffic), and `VHOST_SET_VRING_CALL` / `iommufd` control `ioctl`s.

```sh
# 1. Static host configuration & DAC audit
bash tools/audit-kvm-host.sh

# 2. Build & run /dev/kvm capability surface inspector
gcc -O2 -Wall -Wextra -o inspect_kvm_caps tools/inspect_kvm_caps.c
./inspect_kvm_caps

# 3. Live eBPF / bpftrace anomaly telemetry (requires CAP_BPF / root)
sudo bpftrace tools/trace-kvm-anomalies.bt
```

## Defensive Hardening Principles

1. **Disable Nested Virtualization Unless Required**: Keep `kvm_intel.nested=0` / `kvm_amd.nested=0` on multi-tenant hosts to eliminate guest-controlled `vmcs12` / `vmcb12` parsers.
2. **Treat Confidential Guest Shared Buffers (GHCB / TDVMCALL) as Hostile**: Hardware memory encryption protects the guest from the host, not the host from the guest; every shared-page descriptor (`sw_scratch`, PSC arrays) must be snapshotted and bounds-checked before indexing host slab buffers.
3. **Account for Asynchronous Kernel Teardown (`fput`, RCU, `irqbypass`)**: Never free an object synchronously if an uninstalled `struct file` passed to `fput()` or a registered `irq_bypass_producer` still references its address.
4. **Enforce IOMMU Group & Interrupt Remapping Integrity**: Require hardware VT-d / AMD-Vi Interrupt Remapping (`allow_unsafe_interrupts=0`), disable `CONFIG_IOMMUFD_TEST` and `CONFIG_VFIO_NOIOMMU` in production kernels, and restrict `/dev/iommu`, `/dev/vfio/*`, and `/dev/vhost-vdpa-*` strictly to isolated VMM accounts.
