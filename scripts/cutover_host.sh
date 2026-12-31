#!/usr/bin/env bash
set -euo pipefail
cat >&2 <<'MSG'
Этот legacy-скрипт отключён: он назначал Alpine прямым default gateway Fedora,
что противоречит Production v1 (Blind Host + SOCKS5 на FreeBSD).
Для боевого режима используйте scripts/enable_gateway.sh.
Для возврата обычной сети — scripts/disable_gateway.sh.
MSG
exit 2
