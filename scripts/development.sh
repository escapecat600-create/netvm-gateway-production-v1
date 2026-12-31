# Hold the same shared lock across shell operations, including package installation.
netvm_require_development() {
    local helper
    helper="$(dirname "${BASH_SOURCE[0]}")/development.py"
    sudo python3 -I "$helper" --prepare-lock
    exec {netvm_development_fd}</run/netvm-transition.lock
    flock -sn "$netvm_development_fd" || { echo "Идёт переход сети или восстановление" >&2; return 1; }
    sudo python3 -I "$helper" --check
}
