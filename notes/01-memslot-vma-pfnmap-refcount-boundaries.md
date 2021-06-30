# KVM Memory Slots & `VM_IO | VM_PFNMAP` Page Reference Lifecycle (`CVE-2021-22543`)

**CVE Covered**: `CVE-2021-22543`  
**Primary File**: `virt/kvm/kvm_main.c`

## 1. Background: How `KVM_SET_USER_MEMORY_REGION` Resolves Guest Pages

When a VMM (or a local process opening `/dev/kvm`) registers a guest physical memory slot via `ioctl(KVM_SET_USER_MEMORY_REGION)`, it supplies a Host Virtual Address (`userspace_addr` / HVA) and `memory_size`.

On a guest EPT/NPT fault (`__direct_map` / `kvm_faultin_pfn`), KVM translates `GFN -> HVA -> PFN` in `virt/kvm/kvm_main.c`:

1. **Standard Anonymous / Shmem RAM (`get_user_pages` / GUP)**: The HVA belongs to a normal `vm_area_struct` backed by refcounted `struct page` objects. GUP increments `page->_refcount` (`get_page()`), and when KVM later zaps the SPTE (`kvm_release_pfn_clean` / `kvm_release_pfn_dirty`), KVM decrements `page->_refcount` (`put_page()`).
2. **Remapped / Device / Special Mappings (`VM_IO | VM_PFNMAP`)**: Certain kernel drivers and subsystems expose memory via `remap_pfn_range()` into user space with `vma->vm_flags & (VM_IO | VM_PFNMAP)`.
   - Crucially, **`VM_PFNMAP` means the VMA manages raw PFNs without `vm_normal_page()` refcounting** — *even when the underlying PFN actually corresponds to regular system RAM that possesses a valid `struct page` (`pfn_valid(pfn) == true` and `!PageReserved(pfn_to_page(pfn))`)*! (For example, `/dev/kvm` vCPU `mmap()` rings or specialized kernel buffers mapped via `remap_pfn_range()`).

## 2. Two Bugs in `hva_to_pfn_remapped()` (`CVE-2021-22543`)

### Flaw A: Read-Only VMA Bypass via `follow_pte()`

In the earliest report of `CVE-2021-22543`, `hva_to_pfn_remapped()` resolved a `VM_IO | VM_PFNMAP` VMA using `follow_pte()` without verifying that a write fault (`write_fault == true`) was actually permitted by the PTE's write bit (`pte_write(pte)`), when the PTE had already been populated read-only in the caller's `mm_struct`!
- If a user mapped a kernel-exposed read-only `VM_PFNMAP` buffer into their HVA space and registered that HVA as a **writable** `kvm_memory_slot`, a guest write fault could install a **writable EPT/NPT SPTE** pointing directly to the read-only host kernel page.

### Flaw B: Asymmetric `get_page()` vs. `kvm_release_pfn_clean()` Reference Underflow

Even more subtly, look at how `hva_to_pfn_remapped()` pinned the resolved PFN vs. how KVM later released it:

```c
/* Simplified pre-fix logic in virt/kvm/kvm_main.c */
static int hva_to_pfn_remapped(struct vm_area_struct *vma,
                               unsigned long addr, bool *async,
                               bool write_fault, bool *writable,
                               kvm_pfn_t *p_pfn)
{
    ...
    r = follow_pte(vma->vm_mm, addr, &ptep, &ptl);
    ...
    pfn = pte_pfn(*ptep);
    /*
     * BUG: Attempted to pin the page with kvm_get_pfn(pfn) ONLY in one branch,
     * OR skipped get_page() while downstream kvm_is_reserved_pfn(pfn) returned
     * FALSE for non-PG_reserved RAM pages inside a VM_PFNMAP VMA!
     */
}
```

Downstream in KVM, `kvm_release_pfn_clean(kvm_pfn_t pfn)` decided whether to call `put_page(pfn_to_page(pfn))` using a global heuristic:

```c
void kvm_release_pfn_clean(kvm_pfn_t pfn)
{
    if (!is_error_noslot_pfn(pfn) && !kvm_is_reserved_pfn(pfn))
        put_page(pfn_to_page(pfn));
}
```

Look at the mismatch when a `VM_IO | VM_PFNMAP` VMA mapped a **valid, non-`PG_reserved` kernel RAM page** (such as KVM's own `struct kvm_run` / `coalesced_mmio` / subsystem shared pages):
1. `kvm_is_reserved_pfn(pfn)` checks `!pfn_valid(pfn) || PageReserved(pfn_to_page(pfn))`. For normal `alloc_page()` kernel allocations mapped via `remap_pfn_range()`, `pfn_valid(pfn)` is **true** and `PG_reserved` is **false** (`kvm_is_reserved_pfn(pfn) == false`)!
2. If the acquisition path did **not** increment `page->_refcount` (or if `try_get_page` / `VM_PFNMAP` semantics skipped refcounting), **every MMU zap cycle called an unmatched `put_page()`**, decrementing the host kernel page's `_refcount` down to `0`!
3. Once `_refcount` hit `0`, the Linux buddy allocator freed the physical page while the user-space VMA (and/or guest EPT mapping) **still held a live mapping to that physical frame** — yielding a deterministic **Host Physical Page Use-After-Free** exploitable by any local user with access to `/dev/kvm`!

## 3. Upstream Architectural Fix: Explicit `KVM_PFN_ERR_*` / Pin Tracking (`kvm_follow_pfn`)

Rather than guessing at release time whether `put_page()` should be called based on `!kvm_is_reserved_pfn(pfn)`, upstream Linux refactored KVM's PFN resolution pipeline (`f8be156be163` series and subsequent `kvm_follow_pfn` rework):

1. **Never Call `get_page()` / `put_page()` on `VM_IO | VM_PFNMAP` Mappings**: By definition, `VM_PFNMAP` pages are lifetime-managed by the owning VMA/driver (invalidated synchronously via `mmu_notifier_ops.invalidate_range_start` when the VMA unmaps), **never** via `struct page` reference counts.
2. **Track Pin Ownership Explicitly**: KVM separates *refcounted `struct page` mappings* (obtained via GUP, which require `put_page()` on unmap) from *mmu_notifier-guarded PFN mappings* (which must **never** call `put_page()`, regardless of whether `pfn_valid(pfn)` is true), completely eliminating refcount underflow across the `kvm_memory_slot` boundary.
