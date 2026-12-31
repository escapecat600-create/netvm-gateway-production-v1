#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
(( $# == 0 )) || { echo 'Используйте ./install.sh --start без параметров.' >&2; exit 2; }
exec "$base/install.sh" --start
