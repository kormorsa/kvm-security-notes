# Kernel `vhost_vdpa` & IRQ Bypass Producer Lifecycle (`CVE-2024-47748`)

**CVE Covered**: `CVE-2024-47748`  
**Primary Files**: `drivers/vhost/vdpa.c`, `virt/lib/irqbypass.c`  
**Upstream Fix Commit**: `02e9e9366fef` (mainline); stable backports include `ca64edd7ae93`

## 1. Architectural Context: KVM <-> `vhost_vdpa` IRQ Bypass Bridge

In high-throughput virtualization (100GbE SmartNICs / DPUs), **vDPA (virtio Data Path Acceleration)** exposes hardware virtqueues directly to a KVM guest while keeping control-plane setup inside the Linux kernel's `drivers/vhost/vdpa.c` (`/dev/vhost-vdpa-*`).

To eliminate host kernel context switches when hardware completes a packet RX/TX ring entry, Linux pairs two subsystems via **`virt/lib/irqbypass.c`** using a shared **`struct eventfd_ctx *`** token:

```text
  +-----------------------------------+       Shared eventfd_ctx       +-----------------------------------+
  | drivers/vhost/vdpa.c              |         Match Token            | virt/kvm/eventfd.c (irqfd)        |
  | - struct irq_bypass_producer      | =============================> | - struct irq_bypass_consumer      |
  | - call_ctx.producer.token = ctx   |   irq_bypass_register_*()      | - irqfd->consumer.token = ctx     |
  +-----------------------------------+                                +-----------------------------------+
                   |                                                                     |
                   +-----> Hardware MSI-X vector routes directly into Guest APICv/AVIC --+
```

1. User space (QEMU) creates an `eventfd`, binds one side to KVM (`KVM_IRQFD` — consumer), and passes the file descriptor to `vhost-vdpa` via `ioctl(VHOST_SET_VRING_CALL)` (producer).
2. `virt/lib/irqbypass.c` maintains a global mutex-protected list of producers and consumers; whenever a producer and consumer share the exact same `producer->token == consumer->token` (`struct eventfd_ctx *` pointer!), `irqbypass` wires direct hardware interrupt posting (Intel Posted Interrupts / AMD AVIC) into the guest VM!

## 2. Root Cause of `CVE-2024-47748`: Dangling `producer.token` Use-After-Free

Look closely at the pointer-lifetime hazard when using a **kernel heap pointer (`struct eventfd_ctx *`) as an identity token** in a global registry (`producers` list in `virt/lib/irqbypass.c`):

1. When user space invokes `ioctl(VHOST_SET_VRING_CALL)` on a `vhost_vdpa` virtqueue (`vhost_vring_ioctl()` in `drivers/vhost/vhost.c`), `vhost_vring_ioctl()` swaps `vq->call_ctx.ctx` to the new `eventfd` (or `NULL` when clearing) and calls **`eventfd_ctx_put(old_ctx)`**, immediately dropping the reference count on `old_ctx` — **freeing `old_ctx` back to the SLUB allocator if user space closed the `eventfd` file descriptor**!
2. However, in `drivers/vhost/vdpa.c`, `vhost_vdpa_setup_vq_irq()` / `vhost_vdpa_clean_irq()` left **`vq->call_ctx.producer.token`** still pointing to `old_ctx` while registered (or unregistered it *after* `vhost_vring_ioctl()` had already dropped `old_ctx`'s refcount, or re-registered/unregistered across `VHOST_VDPA_SET_STATUS` transitions without holding a dedicated `eventfd_ctx` reference for the `producer`)!

```text
  Thread / Syscall Sequence on /dev/vhost-vdpa-X
  -------------------------------------------------------------------------
  1. ioctl(VHOST_SET_VRING_CALL, fd_A)
     -> vq->call_ctx.ctx = ctx_A (refcount = 1 after close(fd_A))
  2. Driver status -> VIRTIO_CONFIG_S_DRIVER_OK
     -> vhost_vdpa_setup_vq_irq() registers producer with producer.token = ctx_A
  3. ioctl(VHOST_SET_VRING_CALL, -1)  [Replace/clear call eventfd!]
     -> vhost_vring_ioctl() releases ctx_A via eventfd_ctx_put(ctx_A)!
     -> ctx_A is FREED in SLUB while producer.token STILL holds ctx_A
        inside global irqbypass producers list!
  4. Subsequent irq_bypass_unregister_producer() (or new consumer registration
     allocating a new eventfd_ctx at the recycled SLUB address!) operates on
     stale/aliased producer state -> CWE-416 Use-After-Free!
```

## 3. Upstream Fix & Defensive Mitigations

### Fix Mechanics (`02e9e9366fef`, `vhost_vdpa: assign irq bypass producer token correctly`)
- **Unregister Producer *Before* Dropping `eventfd_ctx`**: `vhost_vdpa_vring_ioctl()` now handles `VHOST_SET_VRING_CALL` before delegating to `vhost_vring_ioctl()`. If the virtqueue already has a call eventfd, it calls `vhost_vdpa_unsetup_vq_irq(v, idx)` (`irq_bypass_unregister_producer(&vq->call_ctx.producer)`) when the device status has `DRIVER_OK` set, so `old_ctx` is never freed while still enrolled in `irqbypass`.
- **Clear the Token**: it then sets `producer.token = NULL`, so later status transitions cannot re-use a released `eventfd_ctx` address.
- **Bind the Token to the ioctl**: `producer.token` is now assigned only in the `VHOST_SET_VRING_CALL` handler, after `vhost_vring_ioctl()` has installed the new eventfd. `vhost_vdpa_setup_vq_irq()`, which can also run from `set_status()`, no longer unregisters the producer or changes the token.

### Host Hardening
- Unload and blocklist `vhost_vdpa` (`/etc/modprobe.d/blacklist-vhost-vdpa.conf`) on virtualization hosts that do not attach physical vDPA SmartNICs/DPUs.
- Enforce strict `udev` ACLs (`0600`, root or dedicated `qemu`/`libvirt` group only) on `/dev/vhost-*` and `/dev/vhost-vdpa-*` character devices.
