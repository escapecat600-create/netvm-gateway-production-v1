#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "${BASE_DIR}/config.env"
source "$BASE_DIR/scripts/development.sh"
netvm_require_development
netvm_lock_profile
[[ -z ${NETVM_EXPECT_PCI:-} || "$NETVM_EXPECT_PCI" == "$USB_PCI_BDF $USB_PCI_ID $USB_IOMMU_GROUP $USB_PCI_PATH" ]] || {
    echo 'Сменился аппаратный профиль.' >&2; exit 1;
}

VM_NAME="sys-net"
SETUP_SCRIPT="${BASE_DIR}/scripts/alpine_guest_setup.sh"
# DEPRECATED. ADMIN_CGI="${BASE_DIR}/scripts/wifi_admin.cgi"
WIFI_CLI="${BASE_DIR}/scripts/netvm_wifi.py"
PUBKEY="$(python3 -B "$BASE_DIR/scripts/admin_key.py")"


for cmd in virt-xml-validate qemu-img guestfish virt-customize virsh sha512sum gpg ip; do
  command -v "$cmd" >/dev/null || { echo "Не найдена команда: $cmd" >&2; exit 1; }
done
DEFAULT_ROUTE="$(ip route show default)"
if [[ -e /run/netvm-gateway.enabled || -e /etc/netvm-gateway.enabled || -z "$DEFAULT_ROUTE" ]]; then
  echo "Сборка sys-net требует Development mode и обычный uplink для загрузки образа/APK." >&2
  exit 1
fi
[[ -r "$PUBKEY" ]] || { echo "Нет публичного SSH-ключа: $PUBKEY" >&2; exit 1; }
"${BASE_DIR}/scripts/detect_hardware.sh" --check-only
# DEPRECATED. [[ -f "$SETUP_SCRIPT" && -f "$ADMIN_CGI" ]] || { echo "Не найдены setup/CGI файлы." >&2; exit 1; }
[[ -f "$SETUP_SCRIPT" && -f "$WIFI_CLI" ]] || { echo "Не найдены файлы настройки Alpine и Wi-Fi." >&2; exit 1; }
sudo python3 -I "$BASE_DIR/scripts/check_autostart.py"
sudo virsh -c qemu:///system net-info "$WAN_NETWORK" >/dev/null || {
  echo "Сеть ${WAN_NETWORK} не создана. Сначала согласуйте/примените infra/ OpenTofu." >&2
  exit 1
}
WAN_XML="$(sudo virsh -c qemu:///system net-dumpxml "$WAN_NETWORK")"
python3 -B -c 'import sys; sys.path.insert(0,sys.argv[1]); from topology import network; network(sys.stdin.read(),"netvm-wan")' "$BASE_DIR/scripts" <<< "$WAN_XML"
active="$(sudo virsh -c qemu:///system net-list --name)"
grep -Fxq "$WAN_NETWORK" <<< "$active" || { echo "WAN inactive" >&2; exit 1; }
mkdir -p "$BASE_DIR/build"
source "$BASE_DIR/scripts/alpine_image.sh"
IMG_FILE="$ALPINE_IMAGE_FILE"
echo "[3/5] Проверка или подготовка рабочего диска Alpine"
read -r selected < "$BASE_DIR/build/sys-net-selected" || { echo 'Сначала выполните --stage-sys-net с адаптером.' >&2; exit 1; }
[[ -z ${NETVM_EXPECT_STAGE:-} || "$NETVM_EXPECT_STAGE" == "$selected" ]] || {
    echo 'Сменился выбранный адаптер.' >&2; exit 1;
}
SSH_PUB_KEY="$PUBKEY" bash "$BASE_DIR/scripts/stage_sys_net.sh" --selected "$selected"
exec 8<"$BASE_DIR/build/stage-sys-net.lock"
flock -sn 8
[[ "$(cat "$BASE_DIR/build/sys-net-selected")" == "$selected" ]] || { echo 'Сборка изменилась.' >&2; exit 1; }
[[ "$selected" =~ ^[0-9a-f]{64}$ ]] || exit 1
READY="$BASE_DIR/build/sys-net-stages/$selected"
ACTUAL="$(cat "$READY/base.sha512")"
expected="$(awk 'NR==1 && $2=="sys-net.qcow2" {print $1}' "$READY/checksums")"
echo "[4/5] Проверка образа, профиля и XML"
"$BASE_DIR/scripts/detect_hardware.sh" --check-only
echo "[5/5] Регистрация или проверка прерванной регистрации без запуска ВМ"
sudo python3 -B "$BASE_DIR/scripts/register_sys_net.py" "$READY/sys-net.qcow2" "$expected" \
  "$USB_PCI_BDF" "$USB_PCI_ID" "$USB_IOMMU_GROUP" "$USB_PCI_PATH"
cat > "${BASE_DIR}/build/sys-net-build-info.txt" <<INFO
image=${IMG_FILE}
sha512=${ACTUAL}
gpg_fingerprint=${GPG_FINGERPRINT}
gpg_verified=yes
ssh_user=alpine
network=${WAN_NETWORK}
wan_ip=${ALPINE_WAN_IP}
pci_bdf=${USB_PCI_BDF}
pci_id=${USB_PCI_ID}
INFO

echo "[OK] ${VM_NAME} зарегистрирована без автозапуска в ${WAN_NETWORK}."
# DEPRECATED. echo "     После запуска sys-net и сверки SSH откройте scripts/wifi_admin.sh"
echo "     После запуска sys-net и сверки SSH используйте ./install.sh --wifi --wifi-ssid SSID --wifi-password -"
