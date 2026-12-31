#!/usr/bin/env bash
set -euo pipefail
sudo python3 -I "$(dirname "$0")/check_autostart.py"
sudo virsh -c qemu:///system net-list --all
sudo virsh -c qemu:///system list --all
ip -br addr show
ip -4 route show table all default
ip -6 route show table all default
exec "$(dirname "$0")/status_audit.sh"
