#!/usr/bin/env bash
# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# Runs a script as root in a VM with two software RDMA devices (rdma_rxe),
# 10.0.0.1 for clients and 10.0.0.2 for the server. No host needs an RDMA
# device, a kernel module or root for it. Without /dev/kvm it is emulated, and
# programs built for a CPU beyond what qemu emulates (AVX-512) do not run.
#
# usage: run.sh DIR SCRIPT [ARGUMENT...]
#
# DIR is the guest's /work, writable: SCRIPT (a name in it) runs there, and
# finds its programs and leaves its files there. The host's /nix/store is
# mounted read-only. Exits 0 only if SCRIPT did and the kernel is well. The
# console goes to DIR/console.log, and its lines that start with ==, PASS, FAIL
# or GUEST to stdout.
#
# Environment: VM_KERNEL (bzImage), VM_MODULES (its lib/modules/<version>),
# VM_BUSYBOX (static), VM_IPROUTE (bin with ip and rdma), all required, with
# qemu, python3, cpio and gzip on PATH: stacks/rdma's `vm` sets these.
# VM_TIMEOUT (seconds, 900), VM_CPUS (4), VM_MEMORY (MiB, 3072).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(realpath "$1")"
shift
root="$(mktemp -d "${TMPDIR:-/tmp}/rdma-vm.XXXXXX")"
trap 'rm -rf "$root" "$root.initrd"' EXIT
mkdir -p "$root"/{bin,modules,proc,sys,dev,tmp,work,nix/store}

# rdma_rxe and libcrc32c look the crc32 modules up by name as they load, which
# modules.dep doesn't say.
python3 -I "$here/modules.py" "$VM_MODULES" "$root/modules" \
    virtio_pci 9pnet_virtio 9p crc32c_generic crc32_generic rdma_rxe ib_uverbs rdma_ucm veth
cp "$VM_BUSYBOX" "$root/bin/busybox"
for tool in ip rdma; do ln -s "$(realpath "$VM_IPROUTE/$tool")" "$root/bin/$tool"; done
install -m 755 "$here/init" "$root/init"
printf '%s\n' "$*" >"$root/command"
(cd "$root" && find . | cpio -o -H newc --owner 0:0 --quiet | gzip -1) >"$root.initrd"

accel=(-accel "tcg,thread=multi" -cpu max)
[[ -w /dev/kvm ]] && accel=(-accel kvm -cpu host)
status=0
timeout -k 5 "${VM_TIMEOUT:-900}" qemu-system-x86_64 -M q35 "${accel[@]}" \
    -smp "${VM_CPUS:-4}" -m "${VM_MEMORY:-3072}M" \
    -nodefaults -no-user-config -nic none -display none -no-reboot \
    -kernel "$VM_KERNEL" -initrd "$root.initrd" \
    -append "console=ttyS0 quiet loglevel=4 panic=-1 mitigations=off" \
    -virtfs local,path=/nix/store,mount_tag=store,security_model=none,readonly=on,multidevs=remap \
    -virtfs "local,path=$work,mount_tag=work,security_model=none" \
    -serial "file:$work/console.log" || status=$?
tr -d '\r' <"$work/console.log" | grep -aE '^(==|PASS|FAIL|GUEST)' || true
if [[ $status != 0 ]]; then
    echo "FAIL qemu exited with $status (124: the VM ran out of time)" >&2
    exit 1
fi
tr -d '\r' <"$work/console.log" | grep -aqx 'GUEST EXIT 0' || {
    echo "FAIL the guest did not report success: $work/console.log" >&2
    exit 1
}
