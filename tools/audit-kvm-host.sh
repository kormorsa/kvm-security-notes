#!/usr/bin/env bash
# Read-only defensive auditor for Linux KVM / VFIO / vhost host isolation settings.
set -euo pipefail

echo "=== Linux KVM & IOMMU Host Isolation Audit ==="
echo "[*] Kernel Release : $(uname -r)"

check_param() {
    local label="$1"
    local path="$2"
    if [[ -r "$path" ]]; then
        echo "[*] ${label}: $(cat "$path")"
    else
        echo "[-] ${label}: (not loaded / unavailable)"
    fi
}

echo ""
echo "--- 1. Nested Virtualization Exposure ---"
check_param "kvm_intel.nested" "/sys/module/kvm_intel/parameters/nested"
check_param "kvm_amd.nested  " "/sys/module/kvm_amd/parameters/nested"
check_param "kvm.nx_huge_pages" "/sys/module/kvm/parameters/nx_huge_pages"

echo ""
echo "--- 2. VFIO & IOMMU DMA / Interrupt Remapping ---"
check_param "vfio_iommu_type1.allow_unsafe_interrupts" "/sys/module/vfio_iommu_type1/parameters/allow_unsafe_interrupts"
check_param "iommufd.allow_unsafe_interrupts" "/sys/module/iommufd/parameters/allow_unsafe_interrupts"

# The directory exists on any kernel with IOMMU support built in, even when no
# IOMMU is active, so an empty directory has to be reported as well.
group_count=0
if [[ -d /sys/kernel/iommu_groups ]]; then
    group_count=$(find /sys/kernel/iommu_groups -mindepth 1 -maxdepth 1 -type d | wc -l)
fi
if (( group_count > 0 )); then
    echo "[*] Active IOMMU Groups: ${group_count}"
else
    echo "[!] WARNING: No IOMMU groups found (IOMMU disabled or unsupported)"
fi

if [[ -e /dev/vfio/noiommu-0 ]] || ls /dev/vfio/noiommu-* >/dev/null 2>&1; then
    echo "[!] WARNING: Unsafe /dev/vfio/noiommu-* device detected!"
else
    echo "[+] No unsafe vfio-noiommu devices present."
fi

echo ""
echo "--- 3. Device Node Permissions (/dev/kvm, /dev/iommu, /dev/vhost-*, /dev/vfio/*) ---"
for node in /dev/kvm /dev/iommu /dev/vhost-net /dev/vhost-vsock /dev/vhost-vdpa-* /dev/vfio/*; do
    if [[ -e "$node" ]]; then
        stat -c "    %A %U:%G %n" "$node"
    fi
done

echo ""
echo "--- 4. Loaded Virtualization Kernel Modules ---"
lsmod | awk 'NR==1 || /^(kvm|vhost|vfio|iommufd)/ {print "    " $0}'
