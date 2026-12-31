#!/usr/bin/env bash
set -euo pipefail
umask 077
BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
source "$BASE_DIR/config.env"
source "$BASE_DIR/scripts/alpine_image.sh"
[[ ! -e /run/netvm-gateway.enabled && ! -e /etc/netvm-gateway.enabled ]] || {
    echo '[FAIL] Стенд требует режима Development.' >&2; exit 1;
}
echo '[STEP] Проверка образа Alpine и его подписи'
mkdir -p "$BASE_DIR/build"
tmp="$(mktemp -d "$BASE_DIR/build/alpine-test.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
prepare_alpine_image "$tmp"
image="$tmp/.sys-net.qcow2.tmp.test"
mv "$tmp/image/$ALPINE_IMAGE_FILE" "$image"
ssh-keygen -q -t ed25519 -N '' -f "$tmp/test"
echo '[STEP] Подготовка одноразового диска Alpine'
bash "$BASE_DIR/scripts/customize_alpine.sh" "$image" "$tmp/test.pub"
echo "[OK] Временная сборка завершена. Рабочие ВМ и PCI не затрагивались."
echo '[STEP] Проверка диска до загрузки и подготовка стенда OpenRC'
if [[ ${1:-} == stack ]]; then
    bash "$BASE_DIR/scripts/test_openrc.sh" "$tmp" stack
    exit 0
fi
bash "$BASE_DIR/scripts/test_openrc.sh" "$tmp"
echo '[STEP] Повторная загрузка с тестовым init'
cat > "$tmp/probe" <<'PROBE'
#!/bin/sh
set -eu
test -s /etc/alpine-release
test -x /usr/sbin/sshd
grep -q 'address 10.137.1.1' /etc/network/interfaces
echo NETVM_ALPINE_ROOT_OK >/dev/ttyS0
while :; do sleep 60; done
PROBE
export LIBGUESTFS_BACKEND=direct
guestfish --rw --format=qcow2 -a "$image" -i <<FISH
upload $tmp/probe /sbin/netvm-probe
chmod 0755 /sbin/netvm-probe
sh "sed -i '/cmdline:/s|$| init=/sbin/netvm-probe console=ttyS0,115200n8|' /boot/limine/limine.conf"
cat /boot/limine/limine.conf
FISH
python3 -B "$BASE_DIR/scripts/test_alpine_boot.py" "$tmp"
