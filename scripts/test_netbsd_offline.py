"""Integration test on two disposable QEMU guests with private point-to-point links."""
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__=='__main__':
    sys.path.insert(0,str(ROOT/'scripts'))

import endpoint
import netbsd_image as image
from netbsd_platform import NODE,login_checks
import netbsd_service as service
from pci_audit import require
import socks_log
from verified_download import sha256

# Synthetic addresses, including a public-shaped destination for the outbound ACL.
# The two virtual cables have no route to Fedora or the outside world.
IP, PORT = '10.137.0.177', 49163
REMOTE = '93.184.216.34'
DENIED = '93.184.216.35'


def client(private,host,count):
    observer,source = socks_log.netbsd_observer([(IP,PORT)])
    return f"""#!/bin/sh
set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t tmpfs tmpfs /tmp
umask 077
cat >/tmp/adm <<'KEY'
{private}KEY
echo '{IP} {host}' >/tmp/known_hosts
ifconfig vioif0 inet {endpoint.HOST} netmask {endpoint.NETWORK.netmask}
ifconfig vioif1 inet {NODE.gateway} netmask {NODE.network.netmask}
ifconfig vioif1 inet {REMOTE} netmask 255.255.255.255 alias
ifconfig vioif1 inet {DENIED} netmask 255.255.255.255 alias
remote() {{
    ssh -F /dev/null -o IdentitiesOnly=yes -i /tmp/adm -o GlobalKnownHostsFile=/dev/null \
        -o UserKnownHostsFile=/tmp/known_hosts -o StrictHostKeyChecking=yes -o ConnectTimeout=5 \
        -o BatchMode=yes -T root@{IP} "$@"
}}
echo NETVM_CLIENT
for i in 1 2 3 4 5 6 7 8 9 10; do
    if remote {shlex.quote(login_checks(IP))}; then break; fi
    test "$i" -lt 10
    sleep 3
done
echo NETVM_AUTHENTICATED
dd if=/dev/rld0d bs=512 count={count} | remote 'set -eu
umask 077
mkdir /root/test
cd /root/test
tar -xf -
sh prepare.sh'
echo NETVM_BUILT
remote 'cd /root/test && nohup sh activate.sh {IP} {PORT} </dev/null >log 2>&1 &'
remote 'cd /root/test || exit 1
for i in $(seq 1 25); do
    if test -f failed; then cat log; exit 1; fi
    if test -f ready; then exit 0; fi
    sleep 1
done
exit 1'
echo NETVM_READY
({{ cat <<'LUA'
{source.decode('ascii')}LUA
sleep 35
}} | remote {shlex.quote(observer)}) >/tmp/events &
for i in 1 2 3 4 5 6 7 8 9 10; do
    if grep -q READY /tmp/events; then break; fi
    test "$i" -lt 10 || {{ cat /tmp/events; exit 1; }}
    sleep 1
done
(echo UNEXPECTED; sleep 4) | nc -l {DENIED} 18443 >/tmp/denied &
(echo NETVM_REPLY; sleep 4) | nc -l {REMOTE} 18443 >/tmp/request &
sleep 1
if echo BAD | nc -w 6 -X 5 -x {IP}:{PORT} {DENIED} 18443 >/tmp/unexpected; then
    echo NETVM_DENY_FAILED
    exit 1
fi
test ! -s /tmp/unexpected
(echo NETVM_REQUEST; sleep 2) | nc -w 6 -X 5 -x {IP}:{PORT} {REMOTE} 18443 >/tmp/reply
grep -Fxq NETVM_REPLY /tmp/reply
grep -Fxq NETVM_REQUEST /tmp/request
test ! -s /tmp/denied
echo NETVM_CONNECTED
sleep 1
cat /tmp/events
grep -Fq '"event":"CONNECT"' /tmp/events
grep -Fq '"event":"OK"' /tmp/events
remote 'cd /root/test || exit 1
sh socks_log_dir.sh --check || exit 1
grep -q "^v1 " /var/log/netvm-socks/socks.log.* || exit 1
touch confirmed
for i in $(seq 1 15); do
    if test -f committed; then /etc/rc.d/netvmproxy status; exit $?; fi
    sleep 1
done
exit 1'
echo NETVM_COMMITTED
/sbin/poweroff -nq
"""


def launch(work,server,sockets,kvm):
    args = image._command(kvm,verify=server)
    if not server:
        pos = args.index('-drive')
        args[pos+1]='file=payload.bin,if=virtio,format=raw,readonly=on'
    for i,net in enumerate(sockets):
        netdev=f'socket,id=n{i},fd={net.fileno()}'
        if server:
            args[args.index(f'hubport,id=n{i},hubid={i}')]=netdev
        else:
            args.extend(['-netdev',netdev,'-device',f'virtio-net-pci,netdev=n{i},mac=52:54:00:12:34:0{i}'])
    with (work/('server.log' if server else 'client.log')).open('wb') as out:
        return sp.Popen(args,cwd=work,stdin=sp.DEVNULL,stdout=out,stderr=sp.STDOUT,
                        pass_fds=[s.fileno() for s in sockets])


def check_events(log):
    """A refused connection or timeout alone is not evidence of an ACL decision."""
    events = [json.loads(line) for line in log if line.startswith('{"event":')]
    require(events and events[0]=={'event':'READY'},'Нет подтверждения запуска журнала')
    flows = {}
    for row in events[1:]:
        require(socks_log.valid(row,[(IP,PORT)]) and row['port']==18443,
                'Некорректное событие SOCKS')
        target = row['ip'] or row['domain']
        flows.setdefault((target,row['client_port']),[]).append(row)
    def matching(address,reply,code):
        return any(target==address and len(rows)>=2 and rows[0]['event']=='CONNECT'
                   and rows[1]['event']==reply and rows[1]['code']==code
                   for (target,_),rows in flows.items())
    require(matching(DENIED,'ERROR',2),'Журнал не подтвердил запрет SOCKS с REP=02')
    require(matching(REMOTE,'OK',0),'Журнал не подтвердил разрешённый CONNECT')


def exercise(work,iso,source):
    key = work/'adm'
    sp.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',key],check=True)
    host = image.build(ROOT,work/'disk.qcow2',IP,key.with_suffix('.pub').read_text())
    # Never embed the user's blocklist in a test guest.
    (work/service.socks_blocklist.NAME).write_text(DENIED+'\n')
    with patch.object(service,'ROOT',work):
        payload = service.payload(dict(ip=IP,port=PORT),source)
    require(len(payload)%512==0,'Не выровнен тестовый архив')
    (work/'payload.bin').write_bytes(payload)
    image._media(work,iso,client(key.read_text(),host,len(payload)//512))
    print('[STEP] Две одноразовые NetBSD, SSH, NPF, 3proxy и журнал',flush=True)
    kvm = os.access('/dev/kvm',os.R_OK|os.W_OK)
    lan,wan = socket.socketpair(),socket.socketpair()
    guests = []
    try:
        try:
            for i in range(2):
                guests.append(launch(work,i==0,(lan[i],wan[i]),kvm))
        finally:
            for s in (*lan,*wan):
                s.close()
        result = guests[1].wait(timeout=640)
        log = (work/'client.log').read_text(errors='replace').splitlines()
        for row in log:
            if row.startswith('NETVM_') or row.startswith('{"event":'):
                print(row)
        if result or 'NETVM_COMMITTED' not in log:
            for line in log[-13:]:
                print(ascii(line)[:192],file=sys.stderr)
            raise ValueError('Не подтверждён тест NetBSD')
        check_events(log)
    finally:
        for guest in reversed(guests):
            if guest.poll() is None:
                guest.terminate()
                try:
                    guest.wait(timeout=10)
                except sp.TimeoutExpired:
                    guest.kill()
                    guest.wait()
    print('[OK] SSH, запрет REP=02, разрешённый CONNECT, двусторонняя передача и журнал NetBSD проверены в изоляции.')


def main():
    require(os.geteuid()!=0,'Запускайте тест от обычного пользователя')
    os.umask(0o077)
    releases = ROOT/'build/releases'
    iso,source = (releases/url.split('/')[-1] for url in (image.ISO_URL,service.PROXY_URL))
    for path,digest in ((iso,image.ISO_SHA256),(source,service.PROXY_SHA256)):
        require(path.is_file() and path.resolve()==path and sha256(path)==digest,
                'Нужны проверенные локальные файлы из ./netvm parallel prepare --node sys-netbsd')
    with tempfile.TemporaryDirectory(dir=ROOT/'build',prefix='test-netbsd-') as tmp:
        exercise(Path(tmp),iso,source)


if __name__=='__main__':
    main()
