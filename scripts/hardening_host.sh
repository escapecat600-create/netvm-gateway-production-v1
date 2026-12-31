#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
[[ -t 0 && -z "${SSH_CONNECTION:-}" ]] || { echo "Требуется локальная консоль" >&2; exit 1; }
source "$base/scripts/development.sh"
netvm_require_development
"$base/scripts/detect_hardware.sh" --check-only
read -r -p "Резервная копия и локальный доступ готовы. Установить пакеты перед отдельным подтверждением LAN? [y/N] " answer
[[ "$answer" =~ ^[Yy]$ ]] || exit 1
# Keep the existing daemon model. Starting libvirtd can trigger legacy VM autostart.
sudo python3 -I "$base/scripts/check_autostart.py"
sudo dnf install -y pciutils @virtualization virt-install guestfs-tools nftables curl xz gnupg2 firewalld
exec python3 -B "$base/scripts/prepare_lan.py"
