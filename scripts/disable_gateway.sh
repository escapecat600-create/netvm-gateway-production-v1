#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")" && pwd)"
if [[ -z ${NETVM_LOG_ACTIVE:-} && -r "$base/run_log.py" ]] && command -v python3 >/dev/null; then
    exec python3 -I -B "$base/run_log.py" "$0" "$@"
fi
if (( $# )); then
    [[ $# == 1 && $1 == --verify-open && -t 0 && -z ${SSH_CONNECTION:-} ]] || {
        echo "Используйте disable_gateway.sh или локально disable_gateway.sh --verify-open" >&2
        exit 2
    }
fi
exec sudo python3 -I "$base/recovery.py" "$@"
