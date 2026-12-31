#!/bin/sh
# Run only inside the Alpine image during offline provisioning.
set -eu
test -f /etc/alpine-release
test -x /sbin/dhcpcd
test -x /sbin/wpa_supplicant
# The radio lab enables its mode only in the disposable test overlay.
test ! -e /etc/netvm-isolated-radio-test && test ! -L /etc/netvm-isolated-radio-test || exit 1
cat > /etc/dhcpcd.conf <<'CONF'
allowinterfaces wlan0
ipv4only
noipv4ll
nohook wpa_supplicant
require dhcp_server_identifier
CONF
# Only publish the current lease address and gateway, never SSIDs or credentials.
test ! -s /etc/dhcpcd.exit-hook
cat > /etc/dhcpcd.exit-hook <<'LEASE'
if [ "$interface" = wlan0 ]; then
    case "$reason" in
        BOUND|RENEW|REBIND|REBOOT)
            if [ -n "${new_ip_address:-}" ] && [ -n "${new_routers:-}" ] && [ -n "${new_dhcp_server_identifier:-}" ]; then
                printf '%s %s\n' "$new_ip_address" "${new_routers%% *}" > /run/netvm-lease.tmp &&
                    chmod 644 /run/netvm-lease.tmp && mv /run/netvm-lease.tmp /run/netvm-lease
            else
                rm -f /run/netvm-lease
            fi ;;
        EXPIRE|FAIL|RELEASE|STOP|STOPPED|DEPARTED|NOCARRIER|PREINIT) rm -f /run/netvm-lease ;;
    esac
fi
LEASE
cat > /usr/local/bin/netvm-wlan <<'WAITER'
#!/bin/sh
set -eu
fail_radio() {
    echo "$1" >/run/netvm-radio-error
    echo "[FAIL] $1" >/dev/console
    exit 1
}
manifest=/etc/netvm-adapter
lab=/etc/netvm-isolated-radio-test
if [ -f "$lab" ] && [ ! -L "$lab" ]; then
    [ ! -e "$manifest" ] && [ ! -L "$manifest" ] || fail_radio 'Mixed production and lab configuration'
    while [ ! -e /sys/class/net/wlan0/phy80211 ]; do sleep 2; done
    [ -d /sys/module/mac80211_hwsim ] || fail_radio 'Expected a virtual Wi-Fi radio'
else
    [ -f "$manifest" ] && [ ! -L "$manifest" ] || fail_radio 'Missing /etc/netvm-adapter'
    {
        IFS= read -r alias_expected &&
        IFS= read -r driver_expected &&
        IFS= read -r kernel_expected &&
        IFS= read -r packages &&
        ! IFS= read -r extra && [ -z "$extra" ]
    } < "$manifest" || fail_radio 'Incomplete adapter manifest'
    printf '%s\n' "$alias_expected" | grep -Eq '^usb:v[0-9A-F]{4}p[0-9A-F]{4}d[0-9A-F]{4}dc[0-9A-F]{2}dsc[0-9A-F]{2}dp[0-9A-F]{2}ic[0-9A-F]{2}isc[0-9A-F]{2}ip[0-9A-F]{2}in[0-9A-F]{2}$' ||
        fail_radio 'Invalid adapter modalias'
    case "$driver_expected" in ''|*[!A-Za-z0-9_]*) fail_radio 'Invalid driver name' ;; esac
    [ "$kernel_expected" = "$(uname -r)" ] || fail_radio 'Unexpected kernel version'
    if [ -n "$packages" ]; then
        printf '%s\n' "$packages" | grep -Eq '^linux-firmware-[A-Za-z0-9_.+-]+( linux-firmware-[A-Za-z0-9_.+-]+)*$' ||
            fail_radio 'Invalid firmware package list'
    fi
    # The controller must be empty at handoff. Start the timeout on insertion.
    while :; do
        for device in /sys/bus/usb/devices/*:*/modalias; do
            [ -f "$device" ] || continue
            case "$device" in *-0:*) continue ;; esac
            if [ "$(cat "$device")" = "$alias_expected" ]; then break 2; fi
        done
        if [ -e /sys/class/net/wlan0/phy80211 ]; then fail_radio 'Unexpected Wi-Fi adapter'; fi
        sleep 2
    done
    i=0
    while [ ! -e /sys/class/net/wlan0/phy80211 ]; do
        [ "$i" -lt 30 ] || fail_radio 'No wlan0 after USB insertion. Check driver and firmware.'
        sleep 1
        i=$((i+1))
    done
    [ "$(cat /sys/class/net/wlan0/device/modalias)" = "$alias_expected" ] || fail_radio 'USB identity mismatch'
    module=$(readlink -f /sys/class/net/wlan0/device/driver/module) || fail_radio 'Unable to identify Wi-Fi driver'
    [ "${module##*/}" = "$driver_expected" ] || fail_radio 'Unexpected driver'
fi
if ! /usr/local/sbin/netvm-wifi --prepare-radio; then
    fail_radio 'Wi-Fi MAC not confirmed before WPA. Check adapter driver and MAC mode.'
fi
rm -f /run/netvm-radio-error
iw dev wlan0 set power_save off || logger -t netvm "wlan0 power_save unsupported"
exec /sbin/wpa_supplicant -i wlan0 -D nl80211 -c /etc/wpa_supplicant/wpa_supplicant.conf
WAITER
chmod 0755 /usr/local/bin/netvm-wlan
cat > /etc/init.d/netvm-wlan <<'SERVICE'
#!/sbin/openrc-run
description="Wait for the guest Wi-Fi radio"
supervisor=supervise-daemon
command="/usr/local/bin/netvm-wlan"
respawn_delay=3
respawn_max=5
respawn_period=60
depend() {
    need nftables networking
}
SERVICE
chmod 0755 /etc/init.d/netvm-wlan
cat > /etc/conf.d/dhcpcd <<'CONF'
rc_need="nftables networking"
CONF
rc-update add netvm-wlan default
rc-update add dhcpcd default
