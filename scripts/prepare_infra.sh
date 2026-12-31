#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
source "$base/scripts/development.sh"
netvm_require_development
source "$base/config.env"
system="$(python3 -I -B "$base/scripts/firewall_os.py")"
dir="${FREEBSD_BASE_IMAGE%/*}"
v=(sudo virsh -c qemu:///system)
fail() { echo "[FAIL] $*" >&2; exit 1; }
for cmd in tofu virsh python3 sudo curl sha256sum xz qemu-img restorecon ip flock; do
  command -v "$cmd" >/dev/null || fail "Нет $cmd. Проверьте ./install.sh --check-tools и установку libvirt."
done
[[ ! -e /run/netvm-gateway.enabled && ! -e /etc/netvm-gateway.enabled ]] || fail "Требуется Development mode."
mkdir -p "$base/build"
exec 8>"$base/build/prepare.lock"
flock -n 8 || fail "Подготовка уже выполняется."
sudo python3 -I "$base/scripts/check_autostart.py"

echo "[1/4] Проверка OpenTofu и закреплённых провайдеров"
sudo tofu -chdir="$base/infra" fmt -check -diff
sudo tofu -chdir="$base/infra" init -input=false -lockfile=readonly
sudo tofu -chdir="$base/infra" validate
sudo tofu -chdir="$base/infra" providers

echo "[2/4] Проверка хранилища libvirt"
check_pool() {
  "${v[@]}" pool-dumpxml default "$@" | python3 -c '
import sys, xml.etree.ElementTree as ET
p = ET.parse(sys.stdin).getroot()
if p.get("type") != "dir" or p.findtext("target/path") != sys.argv[1]:
    sys.exit("[FAIL] Пул default не соответствует ожидаемому каталогу " + sys.argv[1])
' "$dir"
}
if ! sudo test -d "$dir"; then
  [[ "$dir" == /var/lib/libvirt/images ]] || fail "Нет каталога $dir"
  sudo test -d /var/lib/libvirt
  sudo test ! -L "$dir"
  sudo mkdir -m 0711 "$dir"
  sudo restorecon "$dir"
fi
sudo test ! -L "$dir"
pools="$("${v[@]}" pool-list --all --name)"
if ! grep -Fxq default <<< "$pools"; then
  [[ -z "$pools" ]] || fail "Есть другие пулы. Проверьте конфигурацию перед созданием default."
  files="$(sudo find "$dir" -mindepth 1 -maxdepth 1 -print -quit)"
  [[ -z "$files" ]] || fail "Каталог $dir не пуст. Автоматическое создание пула отменено."
  "${v[@]}" pool-define-as default dir --target "$dir"
fi
persistent="$("${v[@]}" pool-list --all --persistent --name)"
grep -Fxq default <<< "$persistent" || fail "Пул default не постоянный."
check_pool --inactive
active="$("${v[@]}" pool-list --name)"
if ! grep -Fxq default <<< "$active"; then
  "${v[@]}" pool-start default
fi
check_pool
autostart="$("${v[@]}" pool-list --all --autostart --name)"
if ! grep -Fxq default <<< "$autostart"; then
  "${v[@]}" pool-autostart default
fi
"${v[@]}" pool-info default

echo "[3/4] Подготовка и проверка базового диска $system"
case "$system" in
  freebsd)
    image="$FREEBSD_BASE_IMAGE"
    "$base/scripts/fetch_freebsd_base.sh" --reuse ;;
  openbsd)
    image="$(python3 -I -B "$base/scripts/firewall_os.py" --base)"
    python3 -I -B -u "$base/scripts/prepare_openbsd.py" ;;
  *) fail "Неизвестная ОС sys-firewall" ;;
esac

echo "[4/4] Проверка регистрации образа в libvirt"
"${v[@]}" pool-refresh default
volume="$("${v[@]}" vol-path --pool default "${image##*/}")"
[[ "$volume" == "$image" ]] || fail "Неожиданный путь тома: $volume"
"${v[@]}" vol-list default
echo "[OK] Пул, OpenTofu и базовый образ проверены. План и apply не выполнялись."
