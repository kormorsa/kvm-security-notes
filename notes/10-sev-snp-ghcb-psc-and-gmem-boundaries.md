# AMD SEV-SNP Confidential Guests Attacking L0: GHCB PSC Slab OOB & `guest_memfd`

**CVEs Covered**: `CVE-2026-53360`, `CVE-2026-90040`  
**Primary File**: `arch/x86/kvm/svm/sev.c`  
**Upstream Fix Commits**: `db3f2195d293` (`CVE-2026-53360`), `sev_gmem_invalidate` reload fix (`CVE-2026-90040`)

## 1. Threat Model Inversion in Confidential Computing (AMD SEV-SNP / Intel TDX)

Confidential Computing architectures such as **AMD SEV-SNP** (Secure Encrypted Virtualization — Secure Nested Paging) and **Intel TDX** invert the traditional cloud trust model by protecting guest memory confidentiality and integrity from an untrusted L0 hypervisor using hardware memory encryption and the **Reverse Map Table (RMP)** / SEAM module.

However, **L0 still must defend itself against a malicious confidential guest**:
- Because L0 cannot read an SEV-SNP guest's encrypted private pages or general-purpose registers directly on `#VMEXIT`, every guest-to-host service request (CPUID, MMIO, MSR, Page State Changes) passes through an explicitly shared, unencrypted 4 KiB **Guest-Hypervisor Communication Block (GHCB)** controlled entirely by the untrusted guest!
- Any bounds-checking mistake in L0's `arch/x86/kvm/svm/sev.c` GHCB parsers exposes the host kernel to guest-driven memory corruption.

## 2. CVE-2026-53360: SEV-SNP Page State Change (PSC) Host Heap Out-of-Bounds Read/Write

### Background: How SEV-SNP Page State Change (`SVM_VMGEXIT_PSC`) Works

When an SEV-SNP guest converts guest physical pages between **Private** (encrypted, RMP-validated) and **Shared** (unencrypted DMA / GHCB pages), it triggers an Automatic Exit (`AE` `#VMGEXIT`, exit code `0x80000010` `SVM_VMGEXIT_PSC`) pointing `ghcb->save.sw_scratch` at a **`struct snp_psc_desc`** inside the shared GHCB buffer:

```c
struct psc_hdr {
    u16 cur_entry;
    u16 end_entry; /* Inclusive index of the last psc_entry in entries[]! */
    u32 reserved;
};

struct snp_psc_desc {
    struct psc_hdr hdr;
    struct psc_entry entries[]; /* Up to VMGEXIT_PSC_MAX_ENTRY (253) entries */
};
```

In `arch/x86/kvm/svm/sev.c` (introduced during v6.10 SNP host enablement in `9b54e248d264` / `4af663c`), L0 copies or allocates a host-side array on the kernel SLUB heap (`kmalloc` / `kmalloc-cg-*`) sized according to the clamped/expected count, and iterates from `cur_entry` through `end_entry` to dispatch `KVM_HC_MAP_GPA_RANGE` / RMP state updates.

### Root Cause (`arch/x86/kvm/svm/sev.c`, fixed by `db3f2195d293` in May 2026)

Look at the off-by-end / mismatched bound validation between allocation sizing and the `cur_entry <= end_entry` loop walk in `snp_handle_page_state_change()`:

1. **Unclamped `end_entry` vs. Host Slab Allocation Size**: When a guest crafted a `snp_psc_desc` header where `cur_entry` / `end_entry` exceeded the allocated host entry buffer count (or updated `hdr` across multi-step PSC resumption relative to a smaller `kmalloc` buffer), L0's loop walked **past the end of its `kmalloc` slab allocation**!
2. **Three Primitives Exposed to the Malicious Guest**:
   - **Host Heap Read / Layout Oracle**: L0 decoded out-of-bounds `entries[idx]` qwords directly from adjacent `kmalloc-cg-32` / `kmalloc` slab objects (`entry.gfn`, `entry.operation`, `entry.pagesize`). When an out-of-bounds qword failed validation, L0 wrote the failing index back to the guest in `SW_EXITINFO2`, giving the guest a repeatable slot-by-slot oracle distinguishing zeroed vs. non-zero adjacent host heap memory!
   - **Constrained Host Heap Write**: Whenever an out-of-bounds qword decoded as a valid-looking PSC operation and completed `KVM_HC_MAP_GPA_RANGE` processing, L0 wrote completion progress back into the **out-of-bounds host heap slot**:
     ```c
     entries[idx].cur_page = entry.pagesize ? 512 : 1;
     ```
     allowing repeatable guest-triggered corruption (`1` or `512` into a 12-bit field) of adjacent host kernel heap objects!

### Upstream Fix (`db3f2195d293`)

Mainline commit `db3f2195d293` strictly validates both `cur_entry <= end_entry` and `end_entry < VMGEXIT_PSC_MAX_ENTRY` (and verifies `sw_scratch` + full descriptor size fits entirely within the mapped GHCB shared buffer *prior* to allocating and indexing the host-side PSC array), rejecting malformed descriptors immediately before any loop iteration.

## 3. CVE-2026-90040: `sev_gmem_invalidate()` Reload State Invariant (`guest_memfd`)

SEV-SNP guests back their encrypted private memory with **`guest_memfd`** (`virt/kvm/guest_memfd.c`), an unmappable fd-based backing store isolated from host user-space page tables. When invalidating or converting `guest_memfd` ranges (`sev_gmem_invalidate()` in `arch/x86/kvm/svm/sev.c`), retry paths failed to re-request MMU root reload before committing invalidation changes, tripping `WARN_ON` at `arch/x86/kvm/svm/sev.c:5160` (`sev_gmem_invalidate+0x126/0x170`). Upstream ensures MMU reload requests are re-armed across retry boundaries before committing RMP/gmem state transitions.
