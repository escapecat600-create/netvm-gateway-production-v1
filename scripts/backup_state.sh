#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
state="$base/infra/terraform.tfstate"
[[ ! -e "$base/infra/.terraform.tfstate.lock.info" ]] || { echo "OpenTofu state заблокирован." >&2; exit 1; }
[[ -f "$state" && ! -L "$state" && -s "$state" ]] || { echo "Ожидается непустой локальный state." >&2; exit 1; }
umask 077
folder="$(mktemp -d "$HOME/netvm-state.XXXXXXXX")"
sudo install -o root -g root -m 0600 "$state" "$folder/terraform.tfstate"
sudo cmp "$state" "$folder/terraform.tfstate"
sudo chmod 0600 "$state"
echo "[OK] Копия state проверена, доступ ограничен владельцем: $folder/terraform.tfstate"
pair="$base/infra/netvm-endpoint.auto.tfvars.json"
if [[ -e "$pair" || -L "$pair" ]]; then
    python3 -I -B "$base/scripts/endpoint.py" --check-profile
    install -m 0600 "$pair" "$folder/"
    cmp "$pair" "$folder/${pair##*/}"
    echo "[OK] Адрес sys-firewall и порт SOCKS сохранены рядом со state."
fi
os_profile="$base/infra/netvm-firewall.auto.tfvars.json"
receipt="$base/infra/netvm-openbsd.json"
if [[ -e "$os_profile" || -L "$os_profile" || -e "$receipt" || -L "$receipt" ]]; then
    os="$(python3 -I -B "$base/scripts/firewall_os.py")"
    records=("$os_profile")
    if [[ "$os" == openbsd ]]; then records+=("$receipt"); fi
    for file in "${records[@]}"; do
        [[ -s "$file" && -f "$file" && ! -L "$file" ]] || { echo "[FAIL] Проверьте $file" >&2; exit 1; }
        install -m 0600 "$file" "$folder/"
        cmp "$file" "$folder/${file##*/}"
    done
    echo "[OK] Профиль $os сохранён рядом со state."
fi
