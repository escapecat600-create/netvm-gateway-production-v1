#!/usr/bin/env bash
# Shared by standalone image verification and production build.
GPG_FINGERPRINT="F26ADFADBAE702EF7AF637459DA7EF23BFFCDF22"

verify_alpine_image() {
    local dir="$1" keyring="$2" image="$1/$ALPINE_IMAGE_FILE" status expected actual
    mkdir -m 0700 "$keyring"
    gpg --no-options --homedir "$keyring" --batch --import "$dir/signing.asc"
    status="$(gpg --no-options --homedir "$keyring" --batch --status-fd=1 --verify "$image.asc" "$image")"
    awk -v pin="$GPG_FINGERPRINT" '$2=="VALIDSIG" {n++; if ($3==pin || $NF==pin) ok++} END {exit !(n==1 && ok==1)}' <<< "$status" ||
        { echo "Подпись не соответствует закреплённому ключу Alpine." >&2; return 1; }
    expected="$(awk 'NR==1 {print $1}' "$image.sha512")"
    [[ "$expected" =~ ^[0-9a-fA-F]{128}$ ]] || { echo "Некорректный SHA-512" >&2; return 1; }
    actual="$(sha512sum "$image" | awk '{print $1}')"
    [[ "${actual,,}" == "${expected,,}" ]] || { echo "SHA-512 не совпал" >&2; return 1; }
    qemu-img info --output=json -f qcow2 "$image" | python3 -c 'import json,sys
d=json.load(sys.stdin)
if d.get("backing-filename") or d.get("encrypted") or d.get("snapshots") or d["format"]!="qcow2":
    sys.exit("Требуется самостоятельный образ Alpine")
print("Виртуальный размер Alpine (байт)", d["virtual-size"])'
    qemu-img check -f qcow2 "$image"
    ACTUAL="$actual"
    echo "[OK] Проверены подпись Alpine, SHA-512 и QCOW2."
}

prepare_alpine_image() {
    local dir="$1" cache="$BASE_DIR/build/$ALPINE_IMAGE_FILE.verified" name
    [[ "$ALPINE_IMAGE_FILE" =~ ^alpine-[0-9.]+-x86_64-cloudinit-r[0-9]+\.qcow2$ ]] || return 1
    mkdir -m 0700 "$dir/image"
    if [[ -d "$cache" ]]; then
        for name in signing.asc "$ALPINE_IMAGE_FILE"{,.asc,.sha512}; do
            [[ -f "$cache/$name" && ! -L "$cache/$name" ]] || { echo "Повреждён кэш Alpine" >&2; return 1; }
            cp -- "$cache/$name" "$dir/image/"
        done
    else
        local -a fetch=(curl --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 900 -fsSL)
        "${fetch[@]}" "$ALPINE_KEY_URL" -o "$dir/image/signing.asc"
        for name in "$ALPINE_IMAGE_FILE"{.asc,.sha512,}; do
            echo "[INFO] $name"
            "${fetch[@]}" "$ALPINE_CLOUD_URL/$name" -o "$dir/image/$name"
        done
    fi
    verify_alpine_image "$dir/image" "$dir/gnupg"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -euo pipefail
    umask 077
    BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
    source "$BASE_DIR/config.env"
    [[ ! -e /run/netvm-gateway.enabled && ! -e /etc/netvm-gateway.enabled ]] || exit 1
    mkdir -p "$BASE_DIR/build"
    tmp="$(mktemp -d "$BASE_DIR/build/alpine-fetch.XXXXXXXX")"
    trap 'rm -rf -- "$tmp"' EXIT
    prepare_alpine_image "$tmp"
    cache="$BASE_DIR/build/$ALPINE_IMAGE_FILE.verified"
    if [[ ! -d "$cache" ]]; then mv -T "$tmp/image" "$cache"; fi
    echo "[OK] $cache/$ALPINE_IMAGE_FILE"
fi
