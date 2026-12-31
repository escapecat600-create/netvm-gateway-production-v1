#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "${BASE_DIR}/config.env"

BASE_IMAGE="${FREEBSD_BASE_IMAGE}"
BASE_URL="$FREEBSD_URL"
IMAGE_XZ="$FREEBSD_XZ"
# SHA-256 опубликован в официальном анонсе FreeBSD 15.1-RELEASE.
EXPECTED_SHA256="e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f"

for cmd in curl sha256sum xz qemu-img ip; do
  command -v "$cmd" >/dev/null || { echo "Не найдена команда: $cmd" >&2; exit 1; }
done
DEFAULT_ROUTE="$(ip route show default)"
if [[ -f /run/netvm-gateway.enabled || -z "$DEFAULT_ROUTE" ]]; then
  echo "Скачивание base image выполняется только в Development mode с обычным uplink." >&2
  exit 1
fi
mkdir -p "$BASE_DIR/build"
receipt="$BASE_DIR/build/freebsd-${EXPECTED_SHA256}.sha256"
existing=no
if sudo test -e "$BASE_IMAGE"; then
  [[ "${1:-}" == --reuse ]] || { echo "Образ существует. Перезапись запрещена." >&2; exit 1; }
  sudo test -f "$BASE_IMAGE"
  sudo test ! -L "$BASE_IMAGE"
  existing=yes
  installed="$(sudo sha256sum "$BASE_IMAGE" | awk '{print $1}')"
  if [[ -f "$receipt" ]]; then
    [[ "$installed" == "$(<"$receipt")" ]] || { echo "Локальный SHA-256 образа изменился. Остановка." >&2; exit 1; }
    echo "[OK] Образ совпадает с локальной записью. Повторная загрузка не нужна."
    sudo qemu-img check -f qcow2 "$BASE_IMAGE"
    sudo qemu-img info -f qcow2 "$BASE_IMAGE"
    exit 0
  fi
  echo "Нет локальной записи SHA-256. Сверяю существующий образ с проверенной загрузкой."
fi

TMP_DIR="$(mktemp -d "$HOME/.netvm-freebsd.XXXXXXXX")"
stage=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [[ -n "$stage" ]]; then sudo rm -f -- "$stage"; fi
}
trap cleanup EXIT

curl -q --proto '=https' --proto-redir '=https' -fL "${BASE_URL}/${IMAGE_XZ}" -o "${TMP_DIR}/${IMAGE_XZ}"
ACTUAL_SHA256="$(sha256sum "${TMP_DIR}/${IMAGE_XZ}" | awk '{print $1}')"
if [[ "${ACTUAL_SHA256,,}" != "$EXPECTED_SHA256" ]]; then
  echo "SHA-256 архива FreeBSD не совпадает. Остановка." >&2
  exit 1
fi
xz -t "$TMP_DIR/$IMAGE_XZ"
image="$TMP_DIR/freebsd-base.qcow2"
xz -dc "$TMP_DIR/$IMAGE_XZ" > "$image"
qemu-img check -f qcow2 "$image"
digest="$(sha256sum "$image" | awk '{print $1}')"
if [[ "$existing" == no ]]; then
  # Publish only a complete file. A concurrent creator must never be overwritten.
  stage="$(sudo mktemp "${BASE_IMAGE}.tmp.XXXXXXXX")"
  sudo install -o root -g root -m 0644 "$image" "$stage"
  sudo restorecon -v "$stage"
  installed="$(sudo sha256sum "$stage" | awk '{print $1}')"
  [[ "$installed" == "$digest" ]] || { echo "Ошибка копирования образа." >&2; exit 1; }
  sudo ln -T "$stage" "$BASE_IMAGE"
  sudo restorecon -v "$BASE_IMAGE"
elif [[ "$installed" != "$digest" ]]; then
  echo "Существующий образ отличается от официального. Файл сохранён без изменений." >&2
  exit 1
fi
sudo qemu-img check -f qcow2 "$BASE_IMAGE"
sudo qemu-img info -f qcow2 "$BASE_IMAGE"
printf '%s\n' "$digest" > "$TMP_DIR/receipt"
mv "$TMP_DIR/receipt" "$receipt"
echo "[OK] FreeBSD 15.1 BASIC-CLOUDINIT UFS, SHA-256 и QCOW2 проверены."
