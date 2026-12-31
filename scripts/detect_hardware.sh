#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
set -a
source "$base/config.env"
set +a
exec python3 -B "$base/scripts/pci_audit.py" "$@"
