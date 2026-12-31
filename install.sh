#!/usr/bin/env bash
set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Strip CLI values before the journal or any privileged operation starts.
offset=1
[[ ${1:-} != --debug ]] || offset=2
case "${!offset:-}" in
  --update-wifi)
    mac_args=("${@:offset+1}")
    if [[ -v NETVM_INPUT_FD || ( ${#mac_args[@]} != 0 &&
          ( ${#mac_args[@]} != 2 || ${mac_args[0]} != --wifi-mac || ! ${mac_args[1]} =~ ^(random|permanent)$ ) ) ]]; then
      echo '[FAIL] Допустимо только --update-wifi [--wifi-mac random|permanent] без канала учётных данных.' >&2
      exit 2
    fi ;;
  --start|--disable-freebsd-autostart|--prepare-parallel)
    if (( $# != offset )) || [[ -v NETVM_INPUT_FD ]]; then
      echo "[FAIL] Команда ${!offset} не принимает параметры или канал учётных данных." >&2
      exit 2
    fi ;;
  --setup|--setup-wifi|--dev|--wifi|--review-infra|--plan-infra)
    if (( $# > offset )) || [[ ${!offset} == --setup-wifi && -z ${NETVM_INPUT_FD:-} ]]; then
      exec python3 -I -B "$BASE_DIR/scripts/cli_options.py" "$0" "$@"
    fi ;;
  *)
    for arg in "$@"; do
      case "$arg" in
        --firewall-os|--firewall-os=*|--service|--service=*|--socks-*|--wifi-*|--ssid|--ssid=*)
          echo 'Параметры ОС, службы, SOCKS или Wi-Fi не поддерживаются этой командой.' >&2
          if [[ -r "$BASE_DIR/scripts/run_log.py" ]] && command -v python3 >/dev/null; then
            exec python3 -I -B "$BASE_DIR/scripts/run_log.py" --rejected-options
          fi
          exit 2 ;;
      esac
    done ;;
esac
if [[ -z ${NETVM_LOG_ACTIVE:-} && -r "$BASE_DIR/scripts/run_log.py" ]] && command -v python3 >/dev/null; then
    exec python3 -I -B "$BASE_DIR/scripts/run_log.py" "$0" "$@"
fi

case "${1:-}" in
  --review-freebsd|--replace-freebsd|--backup-freebsd|--explain-freebsd|--trace-freebsd-boot|--inspect-freebsd|--disable-freebsd-autostart|--fetch-freebsd-base)
    python3 -I -B "$BASE_DIR/scripts/firewall_os.py" --freebsd-only ;;
esac

# Keep the latest attempt separate from successful review/backup receipts.
freebsd_report() {
    local kind="$1" program="$2" dir="$BASE_DIR/build" report lock
    shift 2
    umask 077
    mkdir -p "$dir"
    [[ -O "$dir" && ! -L "$dir" ]] || { echo '[FAIL] Проверьте владельца и путь build.' >&2; exit 1; }
    exec {lock}<"$dir"
    flock -n "$lock" || { echo '[FAIL] Уже выполняется обслуживание FreeBSD.' >&2; exit 1; }
    if [[ ${NETVM_REPORT_ID:-} =~ ^[a-z0-9_]{8}$ ]]; then
        report="$dir/$kind-result.$NETVM_REPORT_ID"
        (set -o noclobber; : > "$report")
    else
        report="$(mktemp "$dir/$kind-result.XXXXXXXX")"
    fi
    echo "Отчёт $report"
    ln -s -- "${report##*/}" "$report.link"
    mv -Tf -- "$report.link" "$dir/$kind-freebsd.latest"
    python3 -B -u "$BASE_DIR/scripts/$program" "$@" 2>&1 | tee "$report"
    # With pipefail, neither a failed command nor a failed tee publishes a receipt.
    if [[ $kind != verify && $kind != replace ]]; then
        ln -s -- "${report##*/}" "$report.link"
        mv -Tf -- "$report.link" "$dir/$kind-freebsd.log"
    fi
}

case "${1:---check}" in
  --prepare-parallel)
    exec python3 -I -B -u "$BASE_DIR/scripts/update_wifi.py" --parallel ;;
  --update-wifi)
    exec python3 -I -B "$BASE_DIR/scripts/update_wifi.py" "${mac_args[@]}" ;;
  --wifi)
    exec python3 -B "$BASE_DIR/scripts/ssh_access.py" wifi
    ;;
  --restore-services)
    [[ $# == 2 ]] || exit 2
    source "$BASE_DIR/scripts/development.sh"
    netvm_require_development
    exec python3 -I -B "$BASE_DIR/scripts/service_state.py" "$2"
    ;;
  --setup|--setup-wifi|--dev|--start|--disable-freebsd-autostart)
    [[ $# == 1 && $EUID != 0 && -t 0 && -z ${SSH_CONNECTION:-} ]] || {
      echo "Запустите ./install.sh $1 обычным пользователем с локальной консоли." >&2; exit 2;
    }
    [[ ! -e /run/netvm-gateway.enabled && ! -e /etc/netvm-gateway.enabled ]] || {
      echo "Требуется Development mode." >&2; exit 1;
    }
    state="$BASE_DIR/infra/terraform.tfstate"
    [[ ! -L "$state" && ! -e "$BASE_DIR/infra/.terraform.tfstate.lock.info" &&
       ( -s "$state" && -f "$state" || ! -e "$state" && ! -e "$state.backup" && "$1" == --setup ) ]] || {
      echo "Проверьте наличие, тип и блокировку infra/terraform.tfstate. См. STATE_MIGRATION.md." >&2; exit 1;
    }
    required=(sudo python3)
    case "$1" in
      --setup|--setup-wifi) required+=(dnf) ;;
      --disable-freebsd-autostart) required+=(tofu virsh) ;;
    esac
    for cmd in "${required[@]}"; do
      command -v "$cmd" >/dev/null || { echo "[FAIL] Не найдена команда $cmd." >&2; exit 1; }
    done
    if [[ "$1" == --disable-freebsd-autostart ]]; then
      echo '[STEP] Проверка запрета автозапуска sys-net перед миграцией sys-firewall'
      sudo python3 -I "$BASE_DIR/scripts/check_autostart.py" --allow-existing-freebsd
      exec python3 -B -u "$BASE_DIR/scripts/first_setup.py" "$1"
    fi
    [[ -r "$BASE_DIR/infra/.terraform.lock.hcl" && -r /etc/fedora-release ]] || {
      echo "Нужны Fedora и файл infra/.terraform.lock.hcl." >&2; exit 1;
    }
    [[ "$(uname -m)" == x86_64 && -c /dev/kvm ]] || {
      echo "Проверьте KVM и архитектуру x86_64." >&2; exit 1;
    }
    (
      if [[ -n ${NETVM_INPUT_FD:-} ]]; then exec {NETVM_INPUT_FD}<&-; unset NETVM_INPUT_FD; fi
      echo '[STEP] Проверка запрета автозапуска sys-net и sys-firewall'
      sudo python3 -I "$BASE_DIR/scripts/check_autostart.py"
      echo '[STEP] Проверка режима Development и зависимостей Fedora'
      if [[ "$1" == --dev || "$1" == --start ]]; then
        echo '[DEV] Проверка зависимостей без установки пакетов Fedora. Blind Host не включается.'
      else
        python3 -B "$BASE_DIR/scripts/development.py" --install-tools
      fi
      "$BASE_DIR/scripts/deploy_tools.sh" --check-tools
    )
    exec python3 -B -u "$BASE_DIR/scripts/first_setup.py" "$1"
    ;;
  --backup-state)
    exec "$BASE_DIR/scripts/backup_state.sh"
    ;;
  --verify-firewall|--verify-freebsd) freebsd_report verify verify_freebsd.py ;;
  --replace-freebsd) freebsd_report replace replace_freebsd.py ;;
  --backup-freebsd)  freebsd_report backup backup_freebsd.py ;;
  --explain-freebsd) freebsd_report explain review_freebsd.py --explain ;;
  --review-freebsd)  freebsd_report review review_freebsd.py ;;
  --trace-freebsd-boot) freebsd_report trace trace_freebsd.py ;;
  --inspect-freebsd)
    exec python3 -B "$BASE_DIR/scripts/inspect_freebsd.py"
    ;;
  --diagnose-firewall|--diagnose-freebsd)
    sudo python3 -I "$BASE_DIR/scripts/check_autostart.py"
    exec python3 -B "$BASE_DIR/scripts/check_freebsd.py" --console
    ;;
  --check-firewall|--check-freebsd)
    sudo python3 -I "$BASE_DIR/scripts/check_autostart.py"
    exec python3 -B "$BASE_DIR/scripts/check_freebsd.py"
    ;;
  --prepare-lan)
    exec python3 -B "$BASE_DIR/scripts/prepare_lan.py"
    ;;
  --apply-infra)
    shift
    exec python3 -B "$BASE_DIR/scripts/apply_infra.py" "$@"
    ;;
  --review-infra)
    exec python3 -B "$BASE_DIR/scripts/plan_infra.py" --save
    ;;
  --plan-infra)
    exec python3 -B "$BASE_DIR/scripts/plan_infra.py"
    ;;
  --prepare-infra)
    exec "$BASE_DIR/scripts/prepare_infra.sh"
    ;;
  --check-downloads)
    source "$BASE_DIR/config.env"
    alpine="$ALPINE_CLOUD_URL/$ALPINE_IMAGE_FILE"
    releases=$(python3 -I -B "$BASE_DIR/scripts/verified_download.py" --urls)
    if [[ -n $releases ]]; then
      mapfile -t guest_urls <<< "$releases"
    else
      guest_urls=("$FREEBSD_URL/$FREEBSD_XZ")
    fi
    failed=0
    for url in "${guest_urls[@]}" "$ALPINE_KEY_URL" "$alpine" "$alpine.asc" "$alpine.sha512"; do
      if curl -q --proto '=https' --proto-redir '=https' -fsSIL --max-time 20 "$url" >/dev/null; then
        echo "[OK] $url"
      else
        echo "[FAIL] HEAD $url" >&2
        failed=1
      fi
    done
    exit "$failed"
    ;;
  --install-tools)
    exec python3 -B "$BASE_DIR/scripts/development.py" --install-tools ;;
  --check-tools)
    exec "${BASE_DIR}/scripts/deploy_tools.sh" "$1"
    ;;
  --check)
    "${BASE_DIR}/scripts/preflight.sh"
    echo
    echo "Это безопасная проверка. Ничего не менялось."
    echo "Порядок первичной установки описан в README.md, раздел 'Первичная установка'."
    ;;
  --apply-host)
    "${BASE_DIR}/scripts/hardening_host.sh"
    ;;
  --list-adapters)
    exec python3 -B "$BASE_DIR/scripts/wifi_adapter.py" list ;;
  --check-adapter|--stage-sys-net)
    [[ $# -le 2 ]] || exit 2
    interface="${2:-}"
    if [[ -z "$interface" ]]; then
      interface="$(python3 -B "$BASE_DIR/scripts/wait_usb_adapter.py")"
    fi
    [[ "$interface" != -* ]] || exit 2
    mode=()
    if [[ "$1" == --check-adapter ]]; then mode=(--probe); fi
    exec bash "$BASE_DIR/scripts/stage_sys_net.sh" "$interface" "${mode[@]}" ;;
  --test-stack)
    exec bash "$BASE_DIR/scripts/test_alpine.sh" stack ;;
  --test-freebsd-handoff)
    [[ $# == 1 ]] || exit 2
    exec python3 -B "$BASE_DIR/scripts/test_freebsd_handoff.py"
    ;;
  --test-proxy)
    exec python3 -B "$BASE_DIR/scripts/test_proxy.py"
    ;;
  --test-alpine)
    exec bash "$BASE_DIR/scripts/test_alpine.sh"
    ;;
  --prepare-alpine)
    exec bash "$BASE_DIR/scripts/alpine_image.sh"
    ;;
  --build-sys-net)
    "${BASE_DIR}/scripts/build_sys_net.sh"
    ;;
  --fetch-freebsd-base)
    "${BASE_DIR}/scripts/fetch_freebsd_base.sh"
    ;;
  *)
    echo "Usage: $0 --start | $0 --disable-freebsd-autostart | $0 --restore-services NAME | $0 --setup [--firewall-os freebsd|openbsd] [--socks-ip IP] [--socks-port PORT] [--socks-user USER --socks-password -] | $0 --dev [--service socks] [--adapter USB] [--wifi-ssid SSID --wifi-password -] [--socks-user USER --socks-password -] | $0 --setup-wifi --wifi-ssid SSID --wifi-password - | $0 --update-wifi [--wifi-mac random|permanent] | $0 --prepare-parallel | $0 --wifi [--wifi-ssid SSID --wifi-password - [--wifi-security wpa2-ccmp]] | $0 [--debug] --diagnostics | --apply-infra PLAN SHA256 | --verify-firewall | --check-firewall | --diagnose-firewall | $0 [--verify-freebsd|--replace-freebsd|--backup-freebsd|--explain-freebsd|--review-freebsd|--trace-freebsd-boot|--inspect-freebsd|--diagnose-freebsd|--backup-state|--check-freebsd|--review-infra|--prepare-lan|--plan-infra|--prepare-infra|--check-downloads|--check-tools|--install-tools|--check|--apply-host|--fetch-freebsd-base|--list-adapters|--check-adapter [USB_INTERFACE]|--stage-sys-net [USB_INTERFACE]|--test-stack|--test-freebsd-handoff|--test-proxy|--test-alpine|--prepare-alpine|--build-sys-net]" >&2
    exit 2
    ;;
esac
