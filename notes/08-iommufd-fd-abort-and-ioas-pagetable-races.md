# Linux `iommufd`: Asynchronous `fput()` Abort Race & IOVA Allocation Overflow

**CVEs Covered**: `CVE-2025-39966`, `CVE-2025-38688`  
**Primary Files**: `drivers/iommu/iommufd/main.c`, `drivers/iommu/iommufd/eventq.c`, `drivers/iommu/iommufd/io_pagetable.c`  
**Upstream Fix Commits**: `4e034bf045b1` (`CVE-2025-39966`), `b42497e3c0e7` (`CVE-2025-38688`)

## 1. Architectural Role of `iommufd` in Modern Linux Virtualization

In Linux 6.2+, **`iommufd`** (`drivers/iommu/iommufd/`, exposed via `/dev/iommu`) supersedes legacy `vfio_iommu_type1` as the unified user-space DMA and I/O page-table management subsystem for VFIO PCIe passthrough, vDPA, and nested SVA/stage-1 guest IOMMU virtualization:

- **`struct iommufd_ctx`**: Per-open `/dev/iommu` context managing an XArray (`ctx->objects`) of typed `struct iommufd_object` instances (`IOMMUFD_OBJ_IOAS`, `IOMMUFD_OBJ_HW_PAGETABLE`, `IOMMUFD_OBJ_DEVICE`, `IOMMUFD_OBJ_FAULT`, `IOMMUFD_OBJ_VIOMMU`).
- **FD-Backed Sub-Objects**: Certain `iommufd` objects (such as page-fault queues `iommufd_fault` or event channels) allocate **both** an internal `struct iommufd_object` in the XArray *and* an anonymous file descriptor (`struct file *`) whose `file->private_data` points directly to the `iommufd_object` while holding an elevated `obj->users` reference count.

## 2. CVE-2025-39966: Asynchronous `fput()` Deferred Release Race During Object Abort

### Subtle Kernel Rule: `fput()` Does NOT Run `f_op->release()` Synchronously

In the Linux VFS, calling `fput(file)` when dropping the last reference to an uninstalled `struct file` **does not invoke `file_operations->release()` inline**:
- Instead, `fput()` queues `file` onto `task_work` (via `task_work_add(..., TWA_RESUME)`) or `delayed_fput_list` (a global kernel workqueue) so `->release()` runs asynchronously later!
- (By contrast, `close()` on an installed FD already uses a synchronous variant of `fput()`, so the sequence `close(fd); ioctl(IOMMU_DESTROY)` is not affected.)

### Root Cause in `iommufd` Error-Unwind (`abort`) Paths

Look at what happened when an `iommufd` `ioctl` allocated an FD-backed `iommufd_object`, initialized `file->private_data = obj`, incremented `obj->users`, and then hit an **error before installing the FD** (triggering `iommufd_object_abort_and_destroy()`):

```text
  ioctl Thread (drivers/iommu/iommufd/)          Deferred task_work / delayed_fput Worker
  ---------------------------------------------  ---------------------------------------------
  1. Allocates `iommufd_object` (`obj`),
     allocates `anon_inode_getfile(..., obj)`,
     increments `obj->users` for `file`.
  2. Late setup step fails -> enters error
     abort path BEFORE `fd_install()`.
  3. Sub-driver abort calls `fput(file)`:
     `fput()` queues `file` onto async work;
     `f_op->release()` HAS NOT RUN YET!
  4. Core `iommufd_object_abort_and_destroy()`
     assumes sub-driver cleanup already
     dropped all refs, asserts/forces cleanup,
     and FREES `obj` immediately (`kfree(obj)`)!
                                                 5. Async `__fput()` finally executes
                                                    `f_op->release(inode, file)`!
                                                 6. `release()` reads `file->private_data`
                                                    (`obj`, ALREADY FREED!) and decrements
                                                    `refcount_dec(&obj->users)` -> UAF!
```

Because `fput(file)` left `file->private_data` holding a dangling pointer to `obj` while `iommufd_object_abort_and_destroy()` synchronously freed `obj`, the delayed `__fput()` callback dereferenced freed SLUB heap memory (`CWE-416` / `CWE-362`).

### Upstream Fix (`4e034bf045b1`, `iommufd: Fix race during abort for file descriptors`)

Upstream centralized FD lifecycle ownership inside `iommufd` core object management rather than letting individual object constructors call `fput()` ad hoc during abort:
- Each FD-backed object type declares where its `struct file *` lives (`IOMMUFD_FILE_OFFSET()` / `iommufd_object_ops.file_offset`).
- If allocation succeeds, the `file` holds a `users` refcount, so `obj` cannot be destroyed until `release()` drops it.
- If allocation aborts, `iommufd_object_abort_and_destroy()` itself calls **`__fput_sync()`** on that file, which guarantees `->release()` has finished *before* the following `kfree(obj)`.

## 3. CVE-2025-38688: `ALIGN()` Overflow in Automatic IOVA Allocation (`iopt_alloc_iova`)

### Root Cause (`drivers/iommu/iommufd/io_pagetable.c`)

When user space calls `IOMMU_IOAS_MAP` without `IOMMU_IOAS_MAP_FIXED_IOVA`, `iopt_alloc_area_pages()` asks `iopt_alloc_iova()` to choose a free IOVA range. Its helpers `__alloc_iova_check_hole()` and `__alloc_iova_check_used()` round the start of each candidate range up to the target alignment:

```c
/* Vulnerable pattern (pre-fix) */
span->start_hole = ALIGN(span->start_hole, iova_alignment) | page_offset;
if (span->start_hole > span->last_hole ||
    span->last_hole - span->start_hole < length - 1)
        return false;
```

If the candidate range starts close to `ULONG_MAX`, `ALIGN()` **wraps around** to a small value. The wrapped start then passes both range checks, and the allocator returns a corrupted IOVA. User space could therefore create a mapping that **overlaps another mapping or a reserved IOVA range**.

In `CONFIG_IOMMUFD_TEST` builds, the `WARN_ON(iopt_check_iova(...))` sanity check in `iopt_alloc_area_pages()` catches the bad result. Production builds do not run that check.

### Upstream Fix (`b42497e3c0e7`, `iommufd: Prevent ALIGN() overflow`)

Both helpers now share `__alloc_iova_check_range()`, which open-codes the round-up with `check_add_overflow()` and rejects the candidate range if the addition wraps:

```c
/* ALIGN_UP() */
if (check_add_overflow(*start, iova_alignment - 1, &aligned_start))
        return false;
aligned_start &= ~(iova_alignment - 1);
aligned_start |= page_offset;
```
