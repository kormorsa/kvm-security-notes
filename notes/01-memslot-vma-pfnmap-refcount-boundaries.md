# KVM Memory Slots & `VM_IO | VM_PFNMAP` Page Reference Lifecycle (`CVE-2021-22543`)

**CVE Covered**: `CVE-2021-22543`  
**Primary File**: `virt/kvm/kvm_main.c`

## 1. Background: How `KVM_SET_USER_MEMORY_REGION` Resolves Guest Pages

When a VMM (or a local process opening `/dev/kvm`) registers a guest physical memory slot via `ioctl(KVM_SET_USER_MEMORY_REGION)`, it supplies a Host Virtual Address (`userspace_addr` / HVA) and `memory_size`.

On a guest EPT/NPT fault (`__direct_map` / `kvm_faultin_pfn`), KVM translates `GFN -> HVA -> PFN` in `virt/kvm/kvm_main.c`:

1. **Standard Anonymous / Shmem RAM (`get_user_pages` / GUP)**: The HVA belongs to a normal `vm_area_struct` backed by refcounted `struct page` objects. GUP increments `page->_refcount` (`get_page()`), and when KVM later zaps the SPTE (`kvm_release_pfn_clean` / `kvm_release_pfn_dirty`), KVM decrements `page->_refcount` (`put_page()`).
2. **Remapped / Device / Special Mappings (`VM_IO | VM_PFNMAP`)**: Certain kernel drivers and subsystems expose memory via `remap_pfn_range()` into user space with `vma->vm_flags & (VM_IO | VM_PFNMAP)`.
   - Crucially, **`VM_PFNMAP` means the VMA manages raw PFNs without `vm_normal_page()` refcounting** — *even when the underlying PFN actually corresponds to regular system RAM that possesses a valid `struct page` (`pfn_valid(pfn) == true` and `!PageReserved(pfn_to_page(pfn))`)*! (For example, the tail pages of non-compound higher-order allocations, such as those made by TTM's `ttm_pool_alloc_page()`, which have a `_refcount` of 0.)

## 2. Two Bugs in `hva_to_pfn_remapped()` (`CVE-2021-22543`)

### Flaw A: Read-Only Bypass via `follow_pfn()`

Before `bd2fae8da794` (merged for v5.12), `hva_to_pfn_remapped()` resolved a `VM_IO | VM_PFNMAP` VMA with `follow_pfn()`. That helper returns only a PFN, so KVM lost the information about whether the PTE was writable, and then assumed that it was:

```c
/* v5.11 virt/kvm/kvm_main.c (abridged) */
r = follow_pfn(vma, addr, &pfn);
...
if (writable)
        *writable = true;   /* BUG: the PTE may be read-only */
```

- If a user registered a read-only `VM_IO` / `VM_PFNMAP` mapping as a **writable** `kvm_memory_slot`, a guest could get a **writable EPT/NPT SPTE** pointing at a read-only host kernel page. The original report demonstrated this with the vDSO `[vvar]` page, which is shared by every process on the system.

### Flaw B: Taking a Reference on Pages That Are Not Refcounted

`hva_to_pfn_remapped()` then took a reference on the PFN, because its callers later drop one:

```c
/* Pre-fix logic in virt/kvm/kvm_main.c (abridged) */
kvm_get_pfn(pfn);           /* get_page() unless kvm_is_reserved_pfn(pfn) */

void kvm_release_pfn_clean(kvm_pfn_t pfn)
{
    if (!is_error_noslot_pfn(pfn) && !kvm_is_reserved_pfn(pfn))
        put_page(pfn_to_page(pfn));
}
```

The get and the put are balanced. The problem is the **starting value** of the refcount when a `VM_IO | VM_PFNMAP` VMA maps a page that is valid but does not take part in normal refcounting:
1. `kvm_is_reserved_pfn(pfn)` is essentially `!pfn_valid(pfn) || PageReserved(pfn_to_page(pfn))`. For ordinary kernel allocations `pfn_valid(pfn)` is **true** and `PG_reserved` is **clear**, so KVM treats the page as refcounted.
2. A tail page of a non-compound higher-order allocation has `_refcount == 0`. `kvm_get_pfn()` raises it **from 0 to 1**.
3. `kvm_release_pfn_clean()` at the end of the guest page fault drops it **from 1 to 0**, and the page allocator frees the page, even though its real owner never released it. The VMA and the guest mapping **still point at that physical frame**, which is a **Host Physical Page Use-After-Free**.

On affected systems this lets a user who can start and control a VM read and write unrelated pages of host memory.

## 3. Upstream Fixes

1. **Read-only bypass** (`bd2fae8da794`, "KVM: do not assume PTE is writable after follow_pfn"): switches to `follow_pte()`, checks `pte_write()` under the PTE lock, returns `KVM_PFN_ERR_RO_FAULT` for a write fault on a read-only PTE, and reports the real writability through `*writable`.
2. **Refcount bug** (`f8be156be163`, "KVM: do not allow mapping valid but non-reference-counted pages"): takes the reference with `get_page_unless_zero()`. If the count is already zero, the page is not refcounted and KVM **refuses to map it**:

```c
static int kvm_try_get_pfn(kvm_pfn_t pfn)
{
    if (kvm_is_reserved_pfn(pfn))
        return 1;
    return get_page_unless_zero(pfn_to_page(pfn));
}
...
if (!kvm_try_get_pfn(pfn))
    r = -EFAULT;
```

3. **Later architectural rework** (`struct kvm_follow_pfn`, complete in v6.13): KVM stopped guessing from the PFN. It tracks refcounted pages explicitly (`refcounted_page`, obtained through GUP) and no longer takes or drops references on `VM_IO | VM_PFNMAP` mappings, whose lifetime is protected by `mmu_notifier` invalidation instead.
