#!/usr/bin/env bash
# Prepare the production disk independently of PCI selection and libvirt.
set -euo pipefail
umask 077
BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
source "$BASE_DIR/scripts/development.sh"
netvm_require_development
source "$BASE_DIR/config.env"
source "$BASE_DIR/scripts/alpine_image.sh"
cd "$BASE_DIR"
[[ $EUID != 0 && ! -e /run/netvm-gateway.enabled && ! -e /etc/netvm-gateway.enabled ]] || {
    echo 'Нужен обычный пользователь в Development mode.' >&2; exit 1;
}
key="$(python3 -B "$BASE_DIR/scripts/admin_key.py")"
[[ "$key" == /*.pub && -f "$key" ]] || { echo 'Нужен абсолютный путь к публичному ключу.' >&2; exit 1; }
ssh-keygen -lf "$key"
mkdir -p build
exec 8>build/stage-sys-net.lock
flock -n 8 || { echo 'Уже идёт подготовка диска.' >&2; exit 1; }
tmp="$(mktemp -d "$BASE_DIR/build/sys-net-stage.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
selection="$BASE_DIR/build/sys-net-selected"
if [[ ${1:-} == --selected ]]; then
    [[ -s "$selection" ]] || { echo 'Сначала выполните ./install.sh --stage-sys-net с подключённым адаптером.' >&2; exit 1; }
    read -r selected < "$selection"
    [[ -z ${2:-} || "$selected" == "$2" ]] || { echo 'Сборка изменилась' >&2; exit 1; }
    [[ "$selected" =~ ^[0-9a-f]{64}$ ]] || exit 1
    cp "build/sys-net-stages/$selected/adapter.alias" "$tmp/adapter.alias"
else
    if [[ ${2:-} != --probe ]]; then
        : > "$tmp/invalid"
        mv -T "$tmp/invalid" "$selection"
    fi
    [[ -n ${1:-} ]] || { echo 'Выберите USB-интерфейс из ./install.sh --list-adapters' >&2; exit 1; }
    python3 -B scripts/wifi_adapter.py select "$1" > "$tmp/adapter.alias"
fi
inputs() {
    # DEPRECATED. Historical CGI build input.
#     sha256sum scripts/{wifi_adapter.py,stage_sys_net.sh,customize_alpine.sh,alpine_guest_setup.sh,alpine_wlan_setup.sh,wifi_admin.cgi,alpine_image.sh}
    sha256sum scripts/{wifi_adapter.py,stage_sys_net.sh,customize_alpine.sh,alpine_guest_setup.sh,alpine_wlan_setup.sh,netvm_wifi.py,alpine_image.sh}
    sha256sum < "$key"
    cat "$tmp/adapter.alias"
    printf '%s\n' "$ALPINE_IMAGE_FILE" "$GPG_FINGERPRINT"
}
inputs > "$tmp/inputs"
digest="$(sha256sum < "$tmp/inputs" | cut -d' ' -f1)"
mkdir -p build/sys-net-stages
stage="$BASE_DIR/build/sys-net-stages/$digest"
if [[ ${1:-} == --selected ]]; then
    [[ "$selected" == "$digest" ]] || { echo 'Изменились параметры сборки. Повторите --stage-sys-net с адаптером.' >&2; exit 1; }
fi
if [[ ! -e "$stage" ]]; then
    prepare_alpine_image "$tmp"
    mkdir "$tmp/ready"
    disk="$tmp/ready/.sys-net.qcow2.tmp.stage"
    mv "$tmp/image/$ALPINE_IMAGE_FILE" "$disk"
    bash scripts/customize_alpine.sh "$disk" "$key"
    export LIBGUESTFS_BACKEND=direct
    virt-customize --network --format qcow2 -a "$disk" \
      --copy-in "$tmp/adapter.alias:/tmp/" --copy-in "$BASE_DIR/scripts/wifi_adapter.py:/tmp/" \
      --run-command 'python3 /tmp/wifi_adapter.py provision && rm /tmp/adapter.alias /tmp/wifi_adapter.py'
    guestfish --ro --format=qcow2 -a "$disk" -i cat /etc/netvm-adapter > "$tmp/ready/adapter.info"
    cp "$tmp/adapter.alias" "$tmp/ready/"
    inputs | cmp - "$tmp/inputs"
    mv "$disk" "$tmp/ready/sys-net.qcow2"
    mv "$tmp/inputs" "$tmp/ready/inputs"
    printf '%s\n' "$ACTUAL" > "$tmp/ready/base.sha512"
    (cd "$tmp/ready" && sha256sum sys-net.qcow2 inputs base.sha512 adapter.alias adapter.info > checksums)
    mv -T "$tmp/ready" "$stage"
else
    cmp "$tmp/inputs" "$stage/inputs" || { echo 'Изменились ключ или сборка. Сохраните повреждённую сборку под другим именем.' >&2; exit 1; }
fi
(cd "$stage" && sha256sum sys-net.qcow2 inputs base.sha512 adapter.alias adapter.info | cmp - checksums)
qemu-img check -f qcow2 "$stage/sys-net.qcow2"
cat "$stage/adapter.info"
if [[ ${1:-} != --selected ]]; then
    python3 -B scripts/wifi_adapter.py select "$1" | cmp - "$tmp/adapter.alias"
    if [[ ${2:-} != --probe ]]; then
        echo "$digest" > "$tmp/selection"
        mv -T "$tmp/selection" "$selection"
    fi
fi
echo "[OK] $stage/sys-net.qcow2 проверен. PCI и сеть не изменялись."
