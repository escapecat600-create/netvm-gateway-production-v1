#!/usr/bin/env bash
set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z ${NETVM_LOG_ACTIVE:-} && -r "$BASE_DIR/scripts/run_log.py" ]] && command -v python3 >/dev/null; then
    exec python3 -I -B "$BASE_DIR/scripts/run_log.py" "$0" "$@"
fi
# shellcheck disable=SC1091
source "${BASE_DIR}/config.env"
FAIL=0
ok(){ printf '[ OK ] %s\n' "$*"; }
warn(){ printf '[WARN] %s\n' "$*"; }
fail(){ printf '[FAIL] %s\n' "$*"; FAIL=1; }

echo '[STEP] Preflight. Инструменты Fedora, sys-firewall и KVM'
for c in bash sudo flock python3 lspci timeout ip; do
  command -v "$c" >/dev/null 2>&1 && ok "command: $c" || fail "не найдена базовая команда: $c"
done
for c in virsh nft curl nmcli systemd-run firewall-cmd; do
  command -v "$c" >/dev/null 2>&1 && ok "command: $c" || warn "команда появится после host bootstrap либо должна быть установлена: $c"
done
if ! "$BASE_DIR/scripts/deploy_tools.sh" --check-tools; then
  fail "Установите инструменты через ./install.sh --setup или --install-tools"
fi
if [[ -f "$BASE_DIR/infra/terraform.tfstate" ]]; then
  if uri="$(python3 -I -B "$BASE_DIR/scripts/endpoint.py" --uri)"; then
    ok "sys-firewall и inventory согласованы, SOCKS $uri"
  else
    fail "Сверьте локальные параметры sys-firewall с inventory и резервной копией state"
  fi
fi
if [[ ! -c /dev/kvm ]]; then
  fail "В текущей среде не виден /dev/kvm. Проверьте в локальном терминале Fedora."
fi

echo '[STEP] Preflight. Активные подключения и контроллер PCI'
if uplink_report="$(python3 -B "$BASE_DIR/scripts/uplink.py" 2>&1)"; then
  printf '%s\n' "$uplink_report"
else
  warn "Проверка для Blind Host. ${uplink_report#\[FAIL\] }"
  echo '[INFO] В Development текущие соединения остаются активными.'
fi
if ! "$BASE_DIR/scripts/detect_hardware.sh" --check-only; then
  fail "Перед запуском sys-net требуется проверенный пустой xHCI. Для работающей VM используйте status_audit.sh"
fi

if command -v virsh >/dev/null && [[ "$FAIL" == 0 ]]; then
  echo '[STEP] Preflight. Автозапуск, сети и домены libvirt'
  sudo python3 -I "$BASE_DIR/scripts/check_autostart.py"
  networks="$(sudo virsh -c qemu:///system net-list --all --name)"
  domains="$(sudo virsh -c qemu:///system list --all --name)"
  autostart="$(sudo virsh -c qemu:///system list --all --autostart --name)"
  for name in "$ISOLATED_NETWORK" "$WAN_NETWORK"; do
    grep -Fxq "$name" <<< "$networks" && ok "$name" || warn "Нет сети $name"
  done
  for name in sys-net sys-firewall; do
    grep -Fxq "$name" <<< "$domains" && ok "$name" || warn "Нет ВМ $name"
  done
  if grep -Fxq sys-net <<< "$autostart"; then
    fail "sys-net autostart обходит проверку PCI. См. SAFETY_AUDIT.md"
  fi
  if grep -Fxq sys-firewall <<< "$autostart"; then
    fail "Включён автозапуск sys-firewall. Выполните ./install.sh --disable-freebsd-autostart"
  fi
fi

echo '[STEP] Preflight. Наличие ключей SSH, базового диска и lock-файла'
PUBKEY="$(python3 -B "$BASE_DIR/scripts/admin_key.py")"
[[ -r "$PUBKEY" && -r "${PUBKEY%.pub}" ]] && ok "SSH key files found: $PUBKEY" || fail "Нет пары ключей. Выполните ./install.sh --setup"
base_image="$(python3 -I -B "$BASE_DIR/scripts/firewall_os.py" --base)"
[[ -f "$base_image" ]] && ok "Базовый диск sys-firewall найден" || fail "Отсутствует база sys-firewall $base_image"

if [[ -f "${BASE_DIR}/infra/.terraform.lock.hcl" ]]; then
  ok "OpenTofu provider lockfile present"
else
  fail "Нет infra/.terraform.lock.hcl"
fi

if [[ "$FAIL" -ne 0 ]]; then
  echo "Preflight: FAIL — исправьте ошибки до изменения системы." >&2
  exit 1
fi
echo "Preflight: базовые проверки завершены. WARN требуют проверки на целевой машине."
