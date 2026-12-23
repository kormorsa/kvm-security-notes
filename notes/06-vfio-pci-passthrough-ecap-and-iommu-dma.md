# VFIO PCI Passthrough: Extended Capability Bounds & IOMMU Isolation (`CVE-2024-53214`)

**CVE Covered**: `CVE-2024-53214`  
**Primary Files**: `drivers/vfio/pci/vfio_pci_config.c`, `drivers/vfio/vfio_iommu_type1.c`  
**Upstream Fix Commit**: `fe4bf8d0b671` (mainline); stable backports include `9567bd34aa3b`

## 1. VFIO PCI Config Space Virtualization Architecture

When passing a physical PCIe device (such as an NVIDIA GPU or NVMe controller) directly to a KVM guest via `vfio-pci`, the guest cannot be allowed raw, unfiltered write access to the physical device's 4 KiB **PCIe Configuration Space**:
- Allowing raw config writes would let a malicious guest reprogram upstream BARs onto host RAM addresses, disable bus-master protections, corrupt MSI/MSI-X physical routing targets, or trigger vendor-specific hardware resets affecting sibling PCIe functions.

Therefore, `drivers/vfio/pci/vfio_pci_config.c` builds a **per-device 4 KiB virtualized capability map (`vdev->pci_config_map`)** during device open (`vfio_config_init()`):
- Standard capabilities (`0x40`–`0xff`) map against `cap_perms[]`.
- PCIe **Extended Capabilities** (`0x100`–`0xfff`) form a linked list starting at fixed offset **`0x100`**, where each 32-bit header encodes `[15:0] Cap ID`, `[19:16] Cap Version`, and `[31:20] Next Capability Offset`. Access permissions are indexed via **`ecap_perms[cap_id]`** (bounded by `PCI_EXT_CAP_ID_MAX`).

## 2. Root Cause of `CVE-2024-53214`: Out-of-Bounds `ecap_perms[]` Read at Offset `0x100`

Sometimes `vfio-pci` must **hide** a PCIe Extended Capability from the guest — either because it is an unknown vendor/future PCI-SIG capability (`cap_id > PCI_EXT_CAP_ID_MAX`) or an intentionally masked host-only capability.

Look at the structural difference between hiding capability `#N` (`N > 1`) vs. hiding the **very first capability at fixed offset `0x100`**:

1. **Hiding Capability `#2+` (Non-Head Node)**: `vfio-pci` simply rewrites the virtualized `Next Capability Offset` bits (`[31:20]`) of the *previous* capability in `vconfig` to skip over the hidden capability, and marks the hidden bytes in `pci_config_map` as `PCI_CAP_ID_INVALID`.
2. **Hiding Capability `#1` at Fixed Offset `0x100` (Head Node)**: In PCIe architecture, extended capabilities **always** begin at offset `0x100` — there is **no previous pointer** before `0x100` that can jump past `0x100`!
   - To hide the capability at `0x100` while preserving the rest of the linked list (`Next Offset != 0`), PCIe spec defines a dummy "null header" at `0x100`: `Cap ID = 0`, `Version = 0`, `Next Offset = <offset of second capability>`.
   - During `vfio_config_init()`, `vfio-pci` zeroed the virtualized ID & version at `0x100`, **but left the underlying `pci_config_map` byte tag or hardware `cap_id` lookup path carrying an out-of-range `cap_id > PCI_EXT_CAP_ID_MAX`**!

When guest/VMM user space subsequently issued `pread64()` / `pwrite64()` on the VFIO device FD covering offset `0x100` (`vfio_pci_config_rw()` -> `vfio_config_do_rw()`):

```c
/* Vulnerable lookup in drivers/vfio/pci/vfio_pci_config.c */
cap_id = vdev->pci_config_map[pos];
...
WARN_ON(cap_id > PCI_EXT_CAP_ID_MAX);   /* warns, but does not stop */
/* BUG: If cap_id > PCI_EXT_CAP_ID_MAX (e.g. hidden unknown head ecap at 0x100),
 * indexing &ecap_perms[cap_id] reads out-of-bounds past ecap_perms[]!
 */
perm = &ecap_perms[cap_id];
```

`vfio_config_do_rw()` only had a `WARN_ON(cap_id > PCI_EXT_CAP_ID_MAX)` and then indexed `ecap_perms[cap_id]` **anyway**, reading kernel memory out-of-bounds as a `struct perm_bits` structure (containing function pointers `readfn` / `writefn` and bitmasks!) and triggering a kernel warning/crash at `drivers/vfio/pci/vfio_pci_config.c:1900` (`CWE-125` / `CWE-129`).

## 3. Upstream Fix (`fe4bf8d0b671`) & VFIO Passthrough Security Model

### Fix (`vfio/pci: Properly hide first-in-list PCIe extended capability`)
In `vfio_config_do_rw()`, when handling extended capability space (`pos >= PCI_CFG_SPACE_SIZE`), if `cap_id > PCI_EXT_CAP_ID_MAX`, `vfio-pci` no longer indexes `ecap_perms[cap_id]`; instead, it substitutes a dedicated static `direct_ro_perms` (`struct perm_bits`) granting safe virtualized read-only header access (returning the zeroed ID/version and virtualized next pointer).

### Critical VFIO / IOMMU Host Invariants for GPU & PCIe Passthrough
1. **Strict IOMMU Group Granularity**: All PCIe functions sharing a non-ACS-isolated PCIe switch/root port fall into the same `/sys/kernel/iommu_groups/<N>`. Never apply `pcie_acs_override=downstream,multifunction` kernel patches on untrusted multi-tenant hosts, as peer-to-peer DMA between functions in the same physical non-ACS hierarchy bypasses the IOMMU completely.
2. **Mandatory Interrupt Remapping (`VT-d IR` / `AMD-Vi IR`)**: Without hardware interrupt remapping (`vfio_iommu_type1.allow_unsafe_interrupts=0`, the secure default), a passed-through PCIe bus master can perform DMA writes directly to the x86 MSI physical address window (`0xFEE00000`) to spoof arbitrary host APIC interrupts.
3. **Never Enable `vfio_noiommu`**: Ensure `CONFIG_VFIO_NOIOMMU` is disabled in production kernels so `/dev/vfio/noiommu-*` cannot expose raw bus-master DMA without IOMMU page-table translation.
