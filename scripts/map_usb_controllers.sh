#!/usr/bin/env bash
set -euo pipefail
echo "Сравните вывод до и после подключения тестового устройства. Не отключайте рабочий uplink."
for root in /sys/bus/usb/devices/usb*; do
  [[ -e "$root" ]] || { echo "Нет доступных USB root hubs" >&2; exit 1; }
  path="$(realpath -e "$root")"
  controller="$(dirname "$path")"
  echo "${controller##*/} ${root##*/}"
  for port in "$root"/*:*/usb*-port*; do
    [[ -d "$port" ]] || continue
    peer="-"; panel="-"; location="-"
    if [[ -L "$port/peer" ]]; then peer="$(realpath -e "$port/peer")"; fi
    if [[ -r "$port/physical_location/panel" ]]; then panel="$(<"$port/physical_location/panel")"; fi
    if [[ -r "$port/location" ]]; then location="$(<"$port/location")"; fi
    echo "  ${port##*/} $(<"$port/connect_type") panel=$panel location=$location peer=${peer##*/}"
  done
  for dev in "$root"/[0-9]*-[0-9]*; do
    [[ -e "$dev" && "$dev" != *:* ]] || continue
    printf '  %s %s:%s\n' "${dev##*/}" "$(<"$dev/idVendor")" "$(<"$dev/idProduct")"
  done
done
exec "$(dirname "$0")/detect_hardware.sh" --list
