#!/usr/bin/env bash
# Called only on a fresh, verified disposable copy.
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
image="${1:?missing image}"
pub="${2:?missing public key}"
export LIBGUESTFS_BACKEND=direct
[[ -f "$image" && ! -L "$image" && -f "$pub" && "$pub" == *.pub ]] || exit 1
[[ "$(basename "$image")" == .sys-net.qcow2.tmp.* ]] || exit 1
layout="$(guestfish --ro --format=qcow2 -a "$image" run : part-get-parttype /dev/sda : list-partitions : inspect-os : vfs-type /dev/sda3 : blockdev-getss /dev/sda)"
[[ "$layout" == $'gpt\n/dev/sda1\n/dev/sda2\n/dev/sda3\n/dev/sda3\next4\n512' ]] || {
    echo "Неожиданная разметка Alpine. Изменения отменены: $layout" >&2
    exit 1
}
qemu-img resize -f qcow2 "$image" 1G
guestfish --rw --format=qcow2 -a "$image" <<'FISH'
run
part-expand-gpt /dev/sda
part-resize /dev/sda 3 2097118
e2fsck-f /dev/sda3
resize2fs /dev/sda3
mount-ro /dev/sda3 /
df-h
FISH
# DEPRECATED. Never copy the Wi-Fi CGI into the appliance.
#   --mkdir /var/www/wifi/cgi-bin \
#   --copy-in "${base}/scripts/wifi_admin.cgi:/var/www/wifi/cgi-bin/" \
virt-customize --network --format qcow2 -a "$image" \
  --password-crypto sha512 --root-password disabled \
  --ssh-inject "alpine:file:${pub}" \
  --copy-in "${base}/scripts/netvm_wifi.py:/tmp/" \
  --copy-in "${base}/scripts/alpine_wlan_setup.sh:/tmp/" \
  --run "${base}/scripts/alpine_guest_setup.sh"
qemu-img check -f qcow2 "$image"
