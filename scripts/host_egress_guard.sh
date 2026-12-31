#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")" && pwd)"
case "${1:-status}" in
  status) exec python3 -B -c 'import sys; sys.path.insert(0,sys.argv[1]); from guard import verify_guard; verify_guard(); print("Guard OK")' "$base" ;;
  *) echo "Для изменения режима используйте enable_gateway.sh или disable_gateway.sh" >&2; exit 2 ;;
esac
