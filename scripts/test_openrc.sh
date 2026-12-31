#!/usr/bin/env bash
# Requires the temporary working directory of test_alpine.sh.
set -euo pipefail
base="$(cd "$(dirname "$0")/.." && pwd)"
cd "${1:?test folder}"
[[ "$PWD" == "$base"/build/alpine-test.* && -f .sys-net.qcow2.tmp.test ]] || exit 1
# Exercise the same offline guard as registration before making disposable overlays.
python3 -I -B - "$base/scripts" <<'PY'
from pathlib import Path
import sys

scripts = Path(sys.argv[1])
sys.path.insert(0, str(scripts))
import sys_net_disk

sys_net_disk.check_wifi(Path('.sys-net.qcow2.tmp.test'), sys_net_disk.digest(scripts/'netvm_wifi.py'))
PY
qemu-img create -q -f qcow2 -F qcow2 -b .sys-net.qcow2.tmp.test openrc.qcow2
ssh-keygen -q -t ed25519 -N '' -f labhost
printf '10.137.1.1 %s\n' "$(cat labhost.pub)" > known_hosts
ssh-keygen -E sha256 -lf known_hosts
if [[ ${2:-} == stack ]]; then
    cp "$base/scripts/stack_endpoint.sh" probe.start
    cp "$base/scripts/stack_lan.sh" lan.start
    python3 -B "$base/scripts/lab_freebsd.py" >endpoint
    qemu-img create -q -f qcow2 -F qcow2 -b .sys-net.qcow2.tmp.test lan.qcow2
    export LIBGUESTFS_BACKEND=direct
    guestfish --rw --format=qcow2 -a lan.qcow2 -i <<'FISH'
upload endpoint /etc/netvm-lan-test
rm /etc/runlevels/boot/nftables
# DEPRECATED rm /etc/runlevels/default/wifi-admin
rm /etc/runlevels/default/netvm-wlan
rm /etc/runlevels/default/dhcpcd
rm /etc/runlevels/default/sshd
sh "sed -i 's/address 10.137.1.1/address 10.137.0.2/' /etc/network/interfaces"
mkdir-p /etc/local.d
upload lan.start /etc/local.d/lan.start
chmod 0755 /etc/local.d/lan.start
ln-s /etc/init.d/local /etc/runlevels/default/local
FISH
else
    cp "$base/scripts/alpine_service_probe.sh" probe.start
fi
# Keep the installed firewall and its service dependencies in the stack lab.
export LIBGUESTFS_BACKEND=direct
cp "$base/scripts/alpine_radio_probe.sh" radio.sh
cp "$base/scripts/stack_server.py" stack_server.py
if [[ ${2:-} != stack ]]; then virt-customize --network --format qcow2 -a openrc.qcow2 --run-command 'apk add --no-cache hostapd dnsmasq' ; fi
if [[ ${2:-} != stack ]]; then
guestfish --rw --format=qcow2 -a openrc.qcow2 -i <<'FISH'
rm /etc/runlevels/boot/nftables
# DEPRECATED sh "sed -i 's/need networking nftables/need networking/' /etc/init.d/wifi-admin"
sh "sed -i 's/networking nftables/networking/' /etc/conf.d/sshd"
sh "sed -i 's/need nftables networking/need networking/' /etc/init.d/netvm-wlan"
sh "sed -i 's/nftables networking/networking/' /etc/conf.d/dhcpcd"
upload test /root/lab_identity
chmod 0600 /root/lab_identity
upload known_hosts /root/lab_known_hosts
FISH
fi
# Verify the actual listening sockets even in the lab without packet filtering.
cat > no_web.py <<'PY'
import os
from pathlib import Path
import socket

for path in ('/etc/init.d/wifi-admin','/etc/runlevels/default/wifi-admin',
             '/usr/local/bin/cgi_httpd.sh','/var/www/wifi/cgi-bin/wifi_admin.cgi'):
    if os.path.lexists(path):
        raise SystemExit('Deprecated Wi-Fi component installed')
listeners=[]
for name in ('tcp','tcp6'):
    table=Path('/proc/net')/name
    for row in table.read_text().splitlines()[1:]:
        fields=row.split()
        if fields[3]=='0A':
            address, port=fields[1].split(':')
            listeners.append((name,bytes.fromhex(address)[::-1],int(port,16)))
if listeners != [('tcp',socket.inet_aton('10.137.1.1'),22)]:
    raise SystemExit('Unexpected listening TCP sockets in Alpine')
PY
guestfish --rw --format=qcow2 -a openrc.qcow2 -i <<'FISH'
touch /etc/netvm-isolated-radio-test
upload labhost /etc/ssh/ssh_host_ed25519_key
chmod 0600 /etc/ssh/ssh_host_ed25519_key
upload labhost.pub /etc/ssh/ssh_host_ed25519_key.pub
upload no_web.py /root/no_web.py
upload radio.sh /root/radio.sh
upload stack_server.py /root/stack_server.py
mkdir-p /etc/local.d
upload probe.start /etc/local.d/probe.start
chmod 0755 /etc/local.d/probe.start
ln-s /etc/init.d/local /etc/runlevels/default/local
FISH
if [[ ${2:-} == stack ]]; then
    exec python3 -B "$base/scripts/test_stack.py" "$PWD"
fi
python3 -B "$base/scripts/test_alpine_boot.py" "$PWD" openrc
