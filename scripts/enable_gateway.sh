#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z ${NETVM_LOG_ACTIVE:-} && -r "$base/scripts/run_log.py" ]] && command -v python3 >/dev/null; then
    exec python3 -I -B "$base/scripts/run_log.py" "$0" "$@"
fi
source "$base/config.env"
netvm_lock_profile
case "$#" in
  0) [[ -t 0 && -z "${SSH_CONNECTION:-}" ]] || { echo "Требуется локальная консоль" >&2; exit 1; }
     action=enable ;;
  1) [[ "$1" == --check ]] || exit 2; action=--check ;;
  *) exit 2 ;;
esac
# The main process must release its lock before the independent 120 s rollback.
budget=240s
if [[ "$action" == enable ]]; then budget=105s; fi
sudo timeout --foreground --kill-after=5s "$budget" python3 -B "$base/scripts/transition.py" "$action" "$USB_PCI_BDF" "$USB_PCI_ID" "$USB_IOMMU_GROUP" "$USB_PCI_PATH"
