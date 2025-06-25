/*
 * inspect_kvm_caps.c - Read-only diagnostic tool querying /dev/kvm extension
 * exposure (nested state, Hyper-V SynIC, TDP/MMU sync, coalesced MMIO).
 *
 * Build (on Linux): gcc -O2 -Wall -Wextra -o inspect_kvm_caps inspect_kvm_caps.c
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct cap_entry {
    const char *name;
    int cap;
    const char *surface_note;
};

static const struct cap_entry k_caps[] = {
    {"KVM_CAP_IRQCHIP", KVM_CAP_IRQCHIP, "In-kernel PIC/IOAPIC/LAPIC emulation"},
    {"KVM_CAP_SPLIT_IRQCHIP", KVM_CAP_SPLIT_IRQCHIP, "User-space IOAPIC + in-kernel LAPIC"},
    {"KVM_CAP_SYNC_MMU", KVM_CAP_SYNC_MMU, "mmu_notifier synchronous HVA->SPTE invalidation"},
    {"KVM_CAP_COALESCED_MMIO", KVM_CAP_COALESCED_MMIO, "Shared ring buffer MMIO batching"},
    {"KVM_CAP_NESTED_STATE", KVM_CAP_NESTED_STATE, "Nested VMX/SVM state serialization (nVMX/nSVM)"},
    {"KVM_CAP_HYPERV", KVM_CAP_HYPERV, "Base Hyper-V CPUID/MSR enlightenment surface"},
    {"KVM_CAP_HYPERV_SYNIC", KVM_CAP_HYPERV_SYNIC, "Hyper-V SynIC (requires in-kernel LAPIC)"},
    {"KVM_CAP_HYPERV_SYNIC2", KVM_CAP_HYPERV_SYNIC2, "Hyper-V SynIC2 event/message pages"},
    {"KVM_CAP_HYPERV_TLBFLUSH", KVM_CAP_HYPERV_TLBFLUSH, "Paravirtualized HvFlushVirtualAddress* hypercalls"},
};

int main(void)
{
    int kvm_fd = open("/dev/kvm", O_RDONLY | O_CLOEXEC);
    if (kvm_fd < 0) {
        fprintf(stderr, "open(/dev/kvm) failed: %s\n", strerror(errno));
        return 1;
    }

    int api_ver = ioctl(kvm_fd, KVM_GET_API_VERSION, 0);
    printf("KVM API Version: %d\n\n", api_ver);
    printf("%-28s %-10s %s\n", "Capability", "Value", "Attack-Surface Context");
    printf("%-28s %-10s %s\n", "----------------------------", "----------", "----------------------------------------");

    for (size_t i = 0; i < sizeof(k_caps) / sizeof(k_caps[0]); i++) {
        int val = ioctl(kvm_fd, KVM_CHECK_EXTENSION, k_caps[i].cap);
        printf("%-28s %-10d %s\n", k_caps[i].name, val, k_caps[i].surface_note);
    }

    close(kvm_fd);
    return 0;
}
