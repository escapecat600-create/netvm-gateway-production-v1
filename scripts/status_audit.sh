#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z ${NETVM_LOG_ACTIVE:-} && -r "$base/scripts/run_log.py" ]] && command -v python3 >/dev/null; then
    exec python3 -I -B "$base/scripts/run_log.py" "$0" "$@"
fi
action=status
if (( $# )); then
    [[ $# == 1 && $1 == --dev ]] || exit 2
    action=dev-status
fi
source "$base/config.env"
netvm_lock_profile
echo '[STEP] Проверка состояния ВМ, сетей и SOCKS через sudo' >&2
sudo -p '[sudo] Для проверки NetVM введите пароль %p и нажмите Enter: ' \
    python3 -B "$base/scripts/transition.py" "$action" "$USB_PCI_BDF" "$USB_PCI_ID" "$USB_IOMMU_GROUP" "$USB_PCI_PATH"
