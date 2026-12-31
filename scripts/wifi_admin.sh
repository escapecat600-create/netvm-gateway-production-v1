#!/usr/bin/env bash
# DEPRECATED. Do not start a web listener or forward any ports.
echo 'Веб-панель Wi-Fi отключена. Настройте сеть через ./install.sh --wifi --wifi-ssid SSID --wifi-password -.' >&2
exit 2

# #!/usr/bin/env bash
# set -euo pipefail
# base="$(cd "$(dirname "$0")/.." && pwd)"
# if [[ -z ${NETVM_LOG_ACTIVE:-} && -r "$base/scripts/run_log.py" ]] && command -v python3 >/dev/null; then
#     exec python3 -I -B "$base/scripts/run_log.py" "$0" "$@"
# fi
# [[ ! -e /run/netvm-gateway.enabled ]] || { echo "Для SSH нужен Development mode" >&2; exit 1; }
# exec python3 -B "$base/scripts/ssh_access.py" wifi
