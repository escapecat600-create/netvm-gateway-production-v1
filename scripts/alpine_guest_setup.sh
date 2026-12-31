#!/bin/sh
set -eu
# This script only runs in the Alpine build appliance.
test -f /etc/alpine-release
test -f /boot/limine/limine.conf
# Provisioning is complete offline. Do not let cloud-init replace static eth0 or SSH keys.
for service in /etc/runlevels/*/cloud-*; do
    if [ -L "$service" ]; then
        rc-update del "${service##*/}" "$(basename "$(dirname "$service")")"
    fi
done

ALLOWED_WAN_CIDR="0.0.0.0/0"
FIREWALL_WAN_IP="10.137.1.2"

sed -i 's|latest-stable|v3.25|g; s/^#\(.*\/community\)/\1/' /etc/apk/repositories
apk update
apk add --no-cache python3 dhcpcd linux-lts linux-firmware-none kmod wireless-regdb wpa_supplicant nftables iproute2 iw openssh doas
if apk info -e linux-virt; then apk del linux-virt; fi
test -s /boot/vmlinuz-lts
test -s /boot/initramfs-lts
sed -i 's|/vmlinuz-virt|/vmlinuz-lts|g; s|/initramfs-virt|/initramfs-lts|g' /boot/limine/limine.conf

cat << 'NETEOF' > /etc/network/interfaces
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet static
    address 10.137.1.1
    netmask 255.255.255.0

NETEOF

mkdir -p /etc/wpa_supplicant
cat << 'WPAEOF' > /etc/wpa_supplicant/wpa_supplicant.conf
ctrl_interface=/var/run/wpa_supplicant
update_config=0
WPAEOF
chmod 600 /etc/wpa_supplicant/wpa_supplicant.conf

echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-router.conf
grep -q '^net.ipv4.ip_forward' /etc/sysctl.conf 2>/dev/null || echo 'net.ipv4.ip_forward = 1' >> /etc/sysctl.conf
# The appliance's live sysctls do not belong to the installed guest.

cat << NFTEOF > /etc/nftables.nft
#!/usr/sbin/nft -f
flush ruleset

define LAN_IF = "eth0"
define WAN_IF = "wlan0"
define ALLOWED_DST = ${ALLOWED_WAN_CIDR}

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        iifname \$LAN_IF ip saddr ${FIREWALL_WAN_IP} ip protocol icmp accept
        ct state established,related accept
        # DEPRECATED. iifname \$LAN_IF ip saddr ${FIREWALL_WAN_IP} tcp dport { 22, 8080 } accept
        iifname \$LAN_IF ip saddr ${FIREWALL_WAN_IP} tcp dport 22 accept
        iifname \$WAN_IF udp sport 67 udp dport 68 accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
        iifname \$WAN_IF oifname \$LAN_IF ip daddr ${FIREWALL_WAN_IP} ct state established,related accept
        iifname \$LAN_IF oifname \$WAN_IF ip saddr ${FIREWALL_WAN_IP} ip daddr \$ALLOWED_DST accept
        log prefix "[C2-BLOCKED] " drop
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}

table ip nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname \$WAN_IF ip saddr ${FIREWALL_WAN_IP} masquerade
    }
}
NFTEOF

# DEPRECATED. Web panel, nc listener and CGI wrapper are no longer installed.
# chmod 0755 /var/www/wifi/cgi-bin/wifi_admin.cgi
# cat > /usr/local/bin/cgi_httpd.sh <<'CGIEOF'
# #!/bin/sh
# exec timeout 20 /var/www/wifi/cgi-bin/wifi_admin.cgi 2>/dev/console
# CGIEOF
# chmod 0755 /usr/local/bin/cgi_httpd.sh
#
# cat << 'SVCEOF' > /etc/init.d/wifi-admin
# #!/sbin/openrc-run
# command="/bin/busybox"
# command_args="nc -lk -p 8080 -s 10.137.1.1 -e /usr/local/bin/cgi_httpd.sh"
# command_background=true
# pidfile="/run/wifi-admin.pid"
# depend() {
#     need networking nftables
# }
# SVCEOF
# chmod +x /etc/init.d/wifi-admin
#

# One narrowly scoped, argument-free helper. Never execute user code as root.
mkdir -p /usr/local/sbin
cp /tmp/netvm_wifi.py /usr/local/sbin/netvm-wifi
chown root:root /usr/local/sbin/netvm-wifi
chmod 0755 /usr/local/sbin/netvm-wifi
rm /tmp/netvm_wifi.py
# Alpine reads /etc/doas.conf first and then /etc/doas.d/*.conf. The cloud
# image also grants passwordless root to wheel, which includes alpine.
configure_doas() (
    etc=$1
    main="$etc/doas.conf"
    dir="$etc/doas.d"
    wheel="$dir/wheel.conf"
    test -d "$dir" && test ! -L "$dir" && test "$(stat -c '%u:%g:%a' "$dir")" = 0:0:750 ||
        { echo 'Unexpected Alpine doas.d directory' >&2; exit 1; }
    test -f "$main" && test ! -L "$main" && test "$(stat -c '%u:%g:%a:%h' "$main")" = 0:0:640:1 &&
        awk 'NF && $1 !~ /^#/ {exit 1}' "$main" ||
        { echo 'Unexpected Alpine doas.conf settings' >&2; exit 1; }
    other=$(find "$dir" -mindepth 1 -maxdepth 1 ! -name wheel.conf -print)
    test -z "$other" || { echo 'Unexpected Alpine doas.d entries' >&2; exit 1; }
    if test -e "$wheel" || test -L "$wheel"; then
        test -f "$wheel" && test ! -L "$wheel" && test "$(stat -c '%u:%g:%a:%h' "$wheel")" = 0:0:644:1 &&
            printf 'permit nopass :wheel\n' | cmp - "$wheel" ||
            { echo 'Unexpected Alpine wheel policy' >&2; exit 1; }
        rm "$wheel"
    fi
    chmod 0600 "$main"
    cat >"$main" <<'DOASEOF'
permit nopass alpine as root cmd /usr/local/sbin/netvm-wifi args
DOASEOF
    install -m 0600 "$main" "$dir/netvm.conf"
    cmp "$main" "$dir/netvm.conf"
)
configure_doas /etc
doas -C /etc/doas.conf
doas -C /etc/doas.d/netvm.conf
# SSH admin: only the cloud image's alpine account, key-only; root login disabled.
# DEPRECATED. AllowTcpForwarding local
# PermitOpen 10.137.1.1:8080
# OpenRC must establish the isolated address before sshd binds to it.
echo 'rc_need="networking nftables"' >>/etc/conf.d/sshd
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/00-netvm.conf <<'SSHEOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers alpine
ListenAddress 10.137.1.1:22
DisableForwarding yes
AllowTcpForwarding no
AllowStreamLocalForwarding no
PermitOpen none
AllowAgentForwarding no
SSHEOF

rc-update add networking default
rc-update add sysctl boot
/bin/sh /tmp/alpine_wlan_setup.sh
rm /tmp/alpine_wlan_setup.sh
rc-update add sshd default
rc-update add nftables boot
# DEPRECATED. rc-update add wifi-admin default

# Check the installed files before allowing domain registration.
grep -Fq 'path: boot():/vmlinuz-lts' /boot/limine/limine.conf
grep -Fq 'module_path: boot():/initramfs-lts' /boot/limine/limine.conf
test -s /home/alpine/.ssh/authorized_keys
# DEPRECATED. test -x /var/www/wifi/cgi-bin/wifi_admin.cgi
test ! -e /var/www/wifi/cgi-bin/wifi_admin.cgi
test ! -e /etc/init.d/wifi-admin
test ! -e /usr/local/bin/cgi_httpd.sh
test -x /usr/local/sbin/netvm-wifi
test -u /usr/bin/doas
for cmd in sshd iw wpa_cli wpa_supplicant; do command -v "$cmd"; done
for svc in boot/nftables default/sshd default/networking default/netvm-wlan default/dhcpcd; do
    test -x "/etc/runlevels/$svc" || { echo "Не установлен сервис OpenRC $svc" >&2; exit 1; }
done
test -s /etc/nftables.nft
test -s /etc/wpa_supplicant/wpa_supplicant.conf
testdir="$(mktemp -d)"
trap 'rm -rf "$testdir"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$testdir/host"
sshd -T -h "$testdir/host" -C user=alpine,addr=10.137.1.2,host=10.137.1.2 > "$testdir/effective"
while read -r setting; do
    grep -Fxiq "$setting" "$testdir/effective" || { echo "Не подтверждено sshd: $setting" >&2; exit 1; }
done < /etc/ssh/sshd_config.d/00-netvm.conf

# sshd -T may print ListenAddress in mixed case. The setting above must
# match exactly once and no additional wildcard or IPv6 listener is allowed.
test "$(grep -ic '^listenaddress ' "$testdir/effective")" = '1' || {
    echo 'У sshd обнаружены дополнительные или отсутствующие адреса прослушивания' >&2
    exit 1
}
