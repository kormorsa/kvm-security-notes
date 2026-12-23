# AMD SEV-SNP Confidential Guests Attacking L0: GHCB PSC Slab OOB & `guest_memfd`

**CVEs Covered**: `CVE-2026-53360`, `CVE-2026-90040`  
**Primary File**: `arch/x86/kvm/svm/sev.c`  
**Upstream Fix Commits**: `db3f2195d293` (`CVE-2026-53360`), `d1a3c2162334` (`CVE-2026-90040`)

## 1. Threat Model Inversion in Confidential Computing (AMD SEV-SNP / Intel TDX)

Confidential Computing architectures such as **AMD SEV-SNP** (Secure Encrypted Virtualization — Secure Nested Paging) and **Intel TDX** invert the traditional cloud trust model by protecting guest memory confidentiality and integrity from an untrusted L0 hypervisor using hardware memory encryption and the **Reverse Map Table (RMP)** / SEAM module.

However, **L0 still must defend itself against a malicious confidential guest**:
- Because L0 cannot read an SEV-SNP guest's encrypted private pages or general-purpose registers directly on `#VMEXIT`, every guest-to-host service request (CPUID, MMIO, MSR, Page State Changes) passes through an explicitly shared, unencrypted 4 KiB **Guest-Hypervisor Communication Block (GHCB)** controlled entirely by the untrusted guest!
- Any bounds-checking mistake in L0's `arch/x86/kvm/svm/sev.c` GHCB parsers exposes the host kernel to guest-driven memory corruption.

## 2. CVE-2026-53360: SEV-SNP Page State Change (PSC) Host Heap Out-of-Bounds Read/Write

### Background: How SEV-SNP Page State Change (`SVM_VMGEXIT_PSC`) Works

When an SEV-SNP guest converts guest physical pages between **Private** (encrypted, RMP-validated) and **Shared** (unencrypted DMA / GHCB pages), it triggers an Automatic Exit (`AE` `#VMGEXIT`, exit code `0x80000010` `SVM_VMGEXIT_PSC`) pointing `ghcb->save.sw_scratch` at a PSC descriptor (`struct psc_buffer` in KVM). The GHCB v2 spec requires that descriptor to live inside the GHCB shared buffer:

```c
struct psc_hdr {
    u16 cur_entry;
    u16 end_entry; /* Inclusive index of the last psc_entry in entries[]! */
    u32 reserved;
};

struct psc_buffer {
    struct psc_hdr hdr;
    struct psc_entry entries[]; /* GHCB-defined max: VMGEXIT_PSC_MAX_COUNT (253) */
};
```

KVM handles the request in `snp_begin_psc()` (`arch/x86/kvm/svm/sev.c`, added by `9b54e248d264` in v6.11). It walks from `cur_entry` through `end_entry` and forwards each contiguous range to user space as a `KVM_HC_MAP_GPA_RANGE` exit. (The fix's `Fixes:` tag points at `4af663c2f64a` from v6.10, which made the GHCB protocol version configurable per VM, so the CVE record lists 6.10 as the first affected version.)

### Root Cause (`arch/x86/kvm/svm/sev.c`, fixed by `db3f2195d293` in May 2026)

The bug is a mismatch between who sizes the buffer and what the loop bound is checked against:

1. **Guest-Controlled Allocation Size**: `setup_vmgexit_scratch()` accepted a scratch area **outside** the GHCB. In that case it copied the guest data into a host buffer from `kvzalloc(exit_info_2)`, where `exit_info_2` is chosen by the guest. For example, `exit_info_2 = 24` yields a 24-byte object in `kmalloc-cg-32`, which only has room for the 8-byte header plus `entries[0]` and `entries[1]`.
2. **`end_entry` Checked Against the Wrong Limit**: `snp_begin_psc()` rejected `end_entry >= VMGEXIT_PSC_MAX_COUNT` (253), but never compared `end_entry` with the **actual buffer size**. Any larger index walked past the end of the slab allocation.

**Primitives exposed to the malicious guest**:
- **Host Heap Read / Layout Oracle**: L0 read 8-byte `entries[idx]` values from adjacent slab objects. When validation failed, the error response (`VMGEXIT_PSC_ERROR_*` in `SW_EXITINFO2`) revealed whether the adjacent memory was zero or non-zero.
- **Constrained Host Heap Write**: When an out-of-bounds value passed PSC validation, `__snp_complete_one_psc()` wrote progress back into the **out-of-bounds slot**:
  ```c
  entry->cur_page = entry->pagesize ? 512 : 1;
  ```
- **Use-After-Free**: The upstream report also lists use-after-free conditions across `VMGEXIT`s.

### Upstream Fix (`db3f2195d293`)

Commit `db3f2195d293` ("KVM: SEV: Require in-GHCB scratch area if GHCB v2+ is in use") is a four-line change in `setup_vmgexit_scratch()`. It does not add new `cur_entry` / `end_entry` checks. Instead it removes the guest-sized heap buffer from the picture:

```c
} else {
        /* GHCB v2 requires the scratch area to be within the GHCB. */
        if (to_kvm_sev_info(svm->vcpu.kvm)->ghcb_version >= 2)
                goto e_scratch;
        ...
```

Because PSC requests need GHCB v2+, the descriptor must now sit inside the GHCB shared buffer, whose bounds were already enforced.

Current mainline `snp_begin_psc()` is hardened further by separate changes: it derives `max_nr_entries` from the real scratch length (`ghcb_sa_len`), rejects `end_entry >= max_nr_entries`, and snapshots both indices with `READ_ONCE()`.

## 3. CVE-2026-90040: Stale VMSA After Its `guest_memfd` Page Is Zapped

SEV-SNP guests back their encrypted private memory with **`guest_memfd`** (`virt/kvm/guest_memfd.c`). That includes any **guest-provided VMSA** (the encrypted vCPU register state page). KVM stores the VMSA's physical address in the vCPU's control structure, `vmcb->control.vmsa_pa`.

### Root Cause

When the page backing a guest-provided VMSA was removed from `guest_memfd` (for example with `PUNCH_HOLE`), or its memslot was deleted or moved, **KVM did not invalidate `vmsa_pa`**. If the vCPU was running, the VMSA page was still in use, so firmware rejected the `RMPUPDATE` that `sev_gmem_invalidate()` needs to reclaim the page (`FAIL_INUSE`). The result was:
- a `WARN` at `arch/x86/kvm/svm/sev.c:5160` (`sev_gmem_invalidate+0x126/0x170`), and
- a page returned to the host while the RMP still assigned it to the SNP VM, which causes an RMP `#PF` on its next use.

### Upstream Fix (`d1a3c2162334`)

Commit `d1a3c2162334` ("KVM: SEV: Forcefully invalidate SNP VMSA if its backing gmem page is zapped") treats the VMSA like VMX treats the APIC-access page:

1. A new `gmem_invalidate_range()` hook (`sev_gmem_invalidate_range()`) finds every vCPU whose VMSA GPA falls in the invalidated range and kicks it with a new request, `KVM_REQ_VMSA_PAGE_RELOAD`.
2. On reload, KVM snapshots `mmu_invalidate_seq`, gets the PFN from `guest_memfd`, and takes `mmu_lock` for read.
3. If an invalidation raced with the reload (`mmu_invalidate_retry_gfn()`), KVM re-requests the reload. Otherwise it commits the new `vmsa_pa`. If the page is really gone, a later reload fails to get a PFN and `KVM_RUN` fails.
