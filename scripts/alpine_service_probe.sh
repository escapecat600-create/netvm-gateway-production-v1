#!/bin/sh
# Runs only in the isolated OpenRC test overlay.
exec >/dev/ttyS0 2>&1
probe() {
    label=$1
    shift
    if "$@"; then echo "NETVM_${label}_OK"; else echo "NETVM_${label}_FAIL"; fi
}
echo NETVM_OPENRC_OK
probe ADDRESS sh -c 'ip -4 addr show dev eth0 | grep -q "inet 10.137.1.1/24 "'
probe SSHD rc-service sshd status
probe SSH_BANNER python3 -c 'import socket
with socket.create_connection(("10.137.1.1",22),timeout=4) as s:
    if not s.makefile("rb").readline(256).startswith(b"SSH-2.0-"):
        raise SystemExit(1)'
# DEPRECATED — retired HTTP panel
# probe WIFI_SERVICE rc-service wifi-admin status
# probe PANEL sh -c 'wget -T 6 -qO- http://10.137.1.1:8080/ | grep -q "<title>sys-net Wi-Fi</title>"'
# probe SECOND_GET sh -c 'wget -T 6 -qO- http://10.137.1.1:8080/ | grep -q "<title>sys-net Wi-Fi</title>"'
# probe ORIGIN python3 -c 'import http.client
# c=http.client.HTTPConnection("10.137.1.1",8080,timeout=5)
# c.request("POST","/",body="action=disconnect",headers={"Origin":"http://example.invalid","Host":"127.0.0.1:8080","Content-Type":"application/x-www-form-urlencoded"})
# if c.getresponse().status!=403:
#     raise SystemExit(1)'
probe NO_WEB python3 -I /root/no_web.py
probe SSH_POLICY sh -ec '
    sshd -T -C user=alpine,addr=10.137.1.2,host=10.137.1.2 > /run/netvm-sshd-policy
    for setting in "allowtcpforwarding no" "disableforwarding yes" "permitopen none"; do
        grep -Fxiq "$setting" /run/netvm-sshd-policy
    done'
probe NO_RADIO test ! -e /sys/class/net/wlan0
probe WAITER rc-service netvm-wlan status
probe DHCP_SERVICE rc-service dhcpcd status
probe LAN_STATIC sh -c 'test "$(ip -4 -o addr show dev eth0 | wc -l)" -eq 1 && ! ip route show default | grep -q eth0'
probe RADIO_TEST sh /root/radio.sh
echo NETVM_PROBE_DONE
