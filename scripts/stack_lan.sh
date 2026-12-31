#!/bin/sh
# Only in the LAN client overlay, never run on the host.
set -eu
exec >/dev/ttyS0 2>&1
trap 'echo LAN_FAILED' EXIT
read -r proxy_ip proxy_port denied_ip < /etc/netvm-lan-test
ip -4 addr show eth0 | grep -q 'inet 10.137.0.2/24 '
routes=$(ip -4 route show default)
test -z "$routes"
ip route add 192.0.2.10/32 via "$proxy_ip" dev eth0
ip addr add "$denied_ip/32" dev eth0
python3 -u - "$proxy_ip" "$proxy_port" "$denied_ip" <<'PY'
import socket
import sys

proxy = (sys.argv[1], int(sys.argv[2]))
def blocked(target, source):
    with socket.socket() as sock:
        sock.bind((source, 0))
        sock.settimeout(3)
        try:
            sock.connect(target)
        except socket.timeout:
            return
        raise RuntimeError('Unexpected connection')

with socket.create_connection(proxy, timeout=5):
    print('LAN_REACHABLE')
blocked(('192.0.2.10', 8088), '10.137.0.2')
print('LAN_DIRECT_BLOCKED')
blocked(proxy, sys.argv[3])
print('LAN_SOURCE_BLOCKED')
with socket.create_connection(proxy, timeout=10, source_address=('10.137.0.2', 0)) as sock:
    stream = sock.makefile('rb')
    sock.sendall(bytes.fromhex('050100'))
    if stream.read(2) != bytes.fromhex('0500'):
        raise RuntimeError('SOCKS negotiation')
    sock.sendall(bytes.fromhex('0501000308')+b'lab.test'+bytes.fromhex('1f98'))
    if stream.read(4) != bytes.fromhex('05000001') or len(stream.read(6)) != 6:
        raise RuntimeError('SOCKS CONNECT')
    sock.sendall(b'TEST_REQUEST\n')
    if stream.readline(128) != b'TEST_RESPONSE\n':
        raise RuntimeError('Invalid reply')
    print('LAN_CONNECT')
PY
trap - EXIT
echo LAN_DONE
