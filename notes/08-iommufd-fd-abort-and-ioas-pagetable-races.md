# Linux `iommufd`: Asynchronous `fput()` Abort Race & IOAS Page-Table Lifecycles

**CVEs Covered**: `CVE-2025-39966`, `CVE-2024-50120`  
**Primary Files**: `drivers/iommu/iommufd/main.c`, `drivers/iommu/iommufd/io_pagetable.c`  
**Upstream Fix Commits**: `c9b7c809b89f` and `iommufd` fd-abort lifecycle fix series

## 1. Architectural Role of `iommufd` in Modern Linux Virtualization

In Linux 6.2+, **`iommufd`** (`drivers/iommu/iommufd/`, exposed via `/dev/iommu`) supersedes legacy `vfio_iommu_type1` as the unified user-space DMA and I/O page-table management subsystem for VFIO PCIe passthrough, vDPA, and nested SVA/stage-1 guest IOMMU virtualization:

- **`struct iommufd_ctx`**: Per-open `/dev/iommu` context managing an XArray (`ctx->objects`) of typed `struct iommufd_object` instances (`IOMMUFD_OBJ_IOAS`, `IOMMUFD_OBJ_HW_PAGETABLE`, `IOMMUFD_OBJ_DEVICE`, `IOMMUFD_OBJ_FAULT`, `IOMMUFD_OBJ_VIOMMU`).
- **FD-Backed Sub-Objects**: Certain `iommufd` objects (such as page-fault queues `iommufd_fault` or event channels) allocate **both** an internal `struct iommufd_object` in the XArray *and* an anonymous file descriptor (`struct file *`) whose `file->private_data` points directly to the `iommufd_object` while holding an elevated `obj->users` reference count.

## 2. CVE-2025-39966: Asynchronous `fput()` Deferred Release Race During Object Abort

### Subtle Kernel Rule: `fput()` Does NOT Run `f_op->release()` Synchronously

In the Linux VFS, calling `fput(file)` when dropping the last reference to an uninstalled `struct file` **does not invoke `file_operations->release()` inline**:
- Instead, `fput()` queues `file` onto `task_work` (via `task_work_add(..., TWA_RESUME)`) or `delayed_fput_list` (a global kernel workqueue) so `->release()` runs asynchronously later!
- (By contrast, `close()` on an installed FD uses `__close_fd()` -> `filp_close()` -> `fput_close_sync()`, which behaves synchronously in normal user return paths.)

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

### Upstream Fix (`iommufd: Fix race during abort for file descriptors`)

Upstream centralized FD lifecycle ownership inside `iommufd` core object management rather than letting individual object constructors call `fput()` ad hoc during abort:
- Objects declare their associated `struct file *` pointer to core `iommufd` lifecycle tracking.
- If allocation succeeds and commits (`iommufd_object_finalize`), `fd_install()` publishes the FD while `file` owns a `users` refcount keeping `obj` alive until `release()`.
- If allocation aborts prior to commit, core cleanup coordinates synchronous teardown so `obj` is never `kfree()`d ahead of `file`'s release callback.

## 3. CVE-2024-50120: `io_pagetable.c` Error-Unwind Leak / State Corruption (`iopt_alloc_area_pages`)

In `drivers/iommu/iommufd/io_pagetable.c` (commit `c9b7c809b89f`), `iopt_alloc_area_pages()` allocates and maps `iopt_area` intervals into IOMMU domains while pinning user pages (`iopt_pages`). On partial mapping or domain-attachment failure mid-allocation, incomplete unwind in `iopt_alloc_area_pages()` left inconsistent area/domain page accounting, triggering a kernel warning/fault at `iopt_alloc_area_pages`. Upstream tightened transactional rollback across `iopt_area` creation so failed `IOMMU_IOAS_MAP` calls leave zero partially populated IOVA intervals.
