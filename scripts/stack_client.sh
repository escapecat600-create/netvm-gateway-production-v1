#!/bin/sh
set -eu
trap 'echo LAB_EXIT_$?; echo LAB_DONE' EXIT
echo LAB_START
cd /
read -r proxy_ip proxy_port _ < /mnt/test/endpoint
tar -xOf /mnt/test/proxy.pkg /usr/local/bin/3proxy >/tmp/3proxy
chmod 0755 /tmp/3proxy
sh /mnt/test/socks_log_dir.sh
route -n get 192.0.2.10 | grep -Eq 'gateway: +10[.]137[.]1[.]1$'
if [ ! -c /dev/pf ]; then kldload pf; fi
pfctl -nf /mnt/test/pf.conf
pfctl -f /mnt/test/pf.conf
pfctl -e
pfctl -si | grep -q '^Status: Enabled'
echo LAB_PF
nc -z -w 4 10.137.1.1 22
echo LAB_SSH_PORT
# DEPRECATED — retired HTTP panel
# if nc -vz -w 3 10.137.1.1 8080 >/tmp/panel 2>&1; then
#     echo LAB_PANEL_EXPOSED
#     exit 1
# fi
# cat /tmp/panel
# grep -iq 'timed out' /tmp/panel
# echo LAB_PANEL_BLOCKED
# install -m 0600 /mnt/test/test /tmp/lab_identity
# ssh -F /dev/null -fN -i /tmp/lab_identity -o BatchMode=yes -o IdentitiesOnly=yes \
#     -o HostKeyAlgorithms=ssh-ed25519 -o StrictHostKeyChecking=yes \
#     -o UserKnownHostsFile=/mnt/test/known_hosts -o GlobalKnownHostsFile=/dev/null \
#     -o ConnectTimeout=8 -o ExitOnForwardFailure=yes \
#     -L 127.0.0.1:8080:10.137.1.1:8080 alpine@10.137.1.1
# fetch -T 10 -qo /tmp/page http://127.0.0.1:8080/
# grep -q '<title>sys-net Wi-Fi</title>' /tmp/page
# echo LAB_TUNNEL
install -m 0600 /mnt/test/test /tmp/lab_identity
ssh -F /dev/null -T -i /tmp/lab_identity -o BatchMode=yes -o IdentitiesOnly=yes \
    -o HostKeyAlgorithms=ssh-ed25519 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile=/mnt/test/known_hosts -o GlobalKnownHostsFile=/dev/null \
    -o ConnectTimeout=8 alpine@10.137.1.1 \
    'set -eu
     test "$(id -un)" = alpine
     test -x /usr/local/sbin/netvm-wifi
     test ! -e /etc/init.d/wifi-admin
     if /usr/bin/doas -n /bin/true; then
         echo "Unexpected unrestricted Alpine doas grant" >&2
         exit 1
     else
         test "$?" -eq 1
     fi'
echo LAB_SSH_CLI
/tmp/3proxy /mnt/test/proxy.cfg
sleep 1
sockstat -4 -l | grep -F " $proxy_ip:$proxy_port "
kldload -n pflog
if ! ifconfig pflog0 >/dev/null 2>&1; then
    ifconfig pflog0 create
fi
ifconfig pflog0 up
tcpdump -n -e -l -i pflog0 -c 1 'src host 10.137.0.2 and dst host 192.0.2.10 and tcp dst port 8088' >/tmp/blocked &
capture=$!
sleep 1
kill -0 "$capture"
echo LAB_READY
wait "$capture"
cat /tmp/blocked
grep -q 'block in on vtnet0' /tmp/blocked
echo LAB_PF_BLOCK
