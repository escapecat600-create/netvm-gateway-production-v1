#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
if (( $# )); then
    exec python3 -I -B "$base/scripts/cli_options.py" "$0" "$@"
fi
if [[ -z ${NETVM_LOG_ACTIVE:-} && -r "$base/scripts/run_log.py" ]] && command -v python3 >/dev/null; then
    exec python3 -I -B "$base/scripts/run_log.py" "$0" "$@"
fi
python3 -B "$base/scripts/ssh_access.py" configure
if [[ -n ${NETVM_INPUT_FD:-} ]]; then exec {NETVM_INPUT_FD}<&-; unset NETVM_INPUT_FD; fi
exec "$base/scripts/status_audit.sh"
