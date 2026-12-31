#!/usr/bin/env bash
# Install only missing deployment tools. No PCI, libvirt or network configuration.
set -euo pipefail
case "${1:-}" in
  --check-tools|--install-tools) ;;
  *) exit 2 ;;
esac
declare -A packages=(
  [virt-xml-validate]=libvirt-client [xmllint]=libxml2
  [virsh]=libvirt-client [qemu-system-x86_64]=qemu-system-x86-core
  [xorriso]=xorriso [mkisofs]=/usr/bin/mkisofs [arping]=iputils
  [ssh-agent]=openssh-clients [ssh-add]=openssh-clients [nmcli]=NetworkManager
  [nft]=nftables [firewall-cmd]=firewalld [systemd-run]=systemd [systemctl]=systemd
  [timeout]=coreutils [blkid]=util-linux [modinfo]=kmod
  [tofu]=opentofu [ansible-playbook]=ansible-core
  [guestfish]=/usr/bin/guestfish [virt-customize]=/usr/bin/virt-customize [qemu-img]=qemu-img
  [ssh]=openssh-clients [ssh-keygen]=openssh-clients [ssh-keyscan]=openssh-clients
  [lspci]=pciutils [python3]=python3 [flock]=util-linux [unshare]=util-linux
  [gpg]=gnupg2 [xz]=xz [curl]=curl [ip]=iproute [restorecon]=policycoreutils [tcpdump]=tcpdump
)
missing=()
collect_missing() {
  local cmd pkg seen=""
  missing=()
  for cmd in tofu ansible-playbook virt-customize "${!packages[@]}"; do
    if [[ " $seen " == *" $cmd "* ]]; then continue; fi
    seen+=" $cmd"
    if ! command -v "$cmd" >/dev/null; then
      pkg="${packages[$cmd]}"
      echo "[НЕТ] $cmd ($pkg)"
      if [[ " ${missing[*]} " != *" $pkg "* ]]; then missing+=("$pkg"); fi
    fi
  done
  for pkg in yaml:python3-pyyaml jinja2:python3-jinja2; do
    if ! python3 -I -c "import ${pkg%%:*}"; then missing+=("${pkg#*:}"); fi
  done
  if [[ ! -e /usr/lib/systemd/system/virtqemud.socket ]]; then
    missing+=(libvirt-daemon-kvm)
  else
    for cmd in virtqemud virtnetworkd virtstoraged virtnodedevd virtsecretd virtnwfilterd virtlogd virtlockd; do
      pkg="/usr/lib/systemd/system/$cmd.socket"
      if [[ ! -e "$pkg" ]]; then missing+=("$pkg"); fi
    done
  fi
}
collect_missing
if (( ${#missing[@]} )); then
  printf 'Для установки: sudo dnf install'
  printf ' %q' "${missing[@]}"
  printf '\n'
  if [[ "$1" == --check-tools ]]; then exit 1; fi
  # Let DNF show its transaction and ask for confirmation.
  if [[ -t 0 && -n ${NETVM_LOG_ACTIVE:-} ]]; then
    echo '[STEP] DNF. Транзакция доступна только в локальном терминале'
    sudo dnf install "${missing[@]}" >/dev/tty 2>&1 || {
      code=$?
      echo "[FAIL] DNF завершился с кодом $code. Проверьте локальный вывод транзакции." >&2
      exit "$code"
    }
  else
    sudo dnf install "${missing[@]}"
  fi
  collect_missing
  (( ${#missing[@]} == 0 )) || { echo "Не все инструменты доступны после DNF." >&2; exit 1; }
fi
echo "[OK] Инструменты доступны в PATH. Проверка KVM, ключей и VM выполняется отдельно."
