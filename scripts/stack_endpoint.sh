#!/bin/sh
# Runs only in the disposable Alpine overlay.
set -eu
exec >/dev/ttyS0 2>&1
trap 'echo STACK_FAILED' EXIT
test -e /etc/netvm-isolated-radio-test
ip -4 addr show dev eth0 | grep -q 'inet 10.137.1.1/24 '
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
rc-service nftables status
nft -c -f /etc/nftables.nft
nft list chain inet filter forward | grep -q 'policy drop'
nft list chain ip nat postrouting | grep -q 'masquerade'
# DEPRECATED — retired HTTP panel
# wget -T 6 -qO- http://10.137.1.1:8080/ | grep -q '<title>sys-net Wi-Fi</title>'
# echo STACK_PANEL
python3 -I /root/no_web.py
echo STACK_SSH_ONLY
echo STACK_NFT
ip netns add upstream
ip link add wlan0 type veth peer name server0 netns upstream
ip addr add 192.0.2.1/24 dev wlan0
ip link set wlan0 up
ip -n upstream link set lo up
ip -n upstream addr add 192.0.2.10/24 dev server0
ip -n upstream link set server0 up
routes=$(ip -n upstream -4 route show)
test "$(printf '%s\n' "$routes" | wc -l)" -eq 1
printf '%s\n' "$routes" | grep -q '^192[.]0[.]2[.]0/24 dev server0 '
echo STACK_ISOLATED
ip netns exec upstream python3 /root/stack_server.py 192.0.2.1
trap - EXIT
