"""Bounded snapshots of the same private 3proxy journal on every gateway."""
from collections import Counter
from datetime import datetime
from ipaddress import ip_address
import json
import re
import select
import subprocess
import sys
import tempfile
import time

from pci_audit import require

DEFAULT = 30
MAX_ROWS = 5000
MAX_LINE = 256
# Read from newest to oldest, stopping when enough lines have been collected.
# The files belong to the service. No guest text is evaluated or printed raw.
READ = r"""set -eu
export LC_ALL=C PATH=/bin:/usr/bin:/sbin:/usr/sbin
dir=/var/log/netvm-socks
test ! -L "$dir"
if ! test -d "$dir"; then echo MISSING; exit; fi
cd "$dir"
left=$1
set --
for f in socks.log.[0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9]-[0-9][0-9]; do
    test ! -L "$f"
    test -e "$f" || continue
    set -- "$f" "$@"
done
if test "$#" -eq 0; then echo MISSING; exit; fi
seen=0
for f do
    test "$seen" -lt 24 || break
    seen=$((seen+1))
    test -f "$f" && test ! -L "$f" || exit 1
    test "$(stat -f %l "$f")" = 1
    test -s "$f" || continue
    # Keep data as data. Limit even a corrupt file containing no newlines.
    data=$(tail -c "$((256 * left + 256))" "$f")
    test -n "$data" || continue
    chunk=$(printf '%s\n' "$data" | tail -n "$left")
    printf '%s\n' "$chunk" | awk '{line[NR]=$0} END {for(i=NR;i>0;i--) print line[i]}'
    left=$((left - $(printf '%s\n' "$chunk" | wc -l)))
    test "$left" -gt 0 || break
done
echo END
"""


def remote(ssh, command, source, limit, timeout=16):
    """Bound the reply independently of the remote program and SSH server."""
    with tempfile.TemporaryFile() as data:
        data.write(source)
        data.seek(0)
        with subprocess.Popen([*ssh,command],stdin=data,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,bufsize=0) as proc:
            try:
                reply = bytearray()
                deadline = time.monotonic()+timeout
                while True:
                    wait = deadline-time.monotonic()
                    require(wait>0 and select.select([proc.stdout],[],[],wait)[0],
                            'Истекло время ожидания ответа по SSH')
                    chunk = proc.stdout.read(8192)
                    if not chunk:
                        break
                    reply.extend(chunk)
                    require(len(reply)<=limit,'Превышен размер ответа узла')
                return proc.wait(timeout=max(0.1,deadline-time.monotonic())),bytes(reply)
            finally:
                if proc.poll() is None:
                    proc.kill()


def parse(line, target):
    """Native error numbers are not SOCKS5 reply codes. Never infer one from the other."""
    if len(line)>MAX_LINE or not re.fullmatch(rb'[A-Za-z0-9:. -]+',line):
        raise ValueError
    v,ts,kind,listen,code,client,cp,ip,port,tx,rx,ms,action = line.decode('ascii').split(' ')
    if v!='v1' or kind not in ('SOCKS','SOCK4','SOCK5','SOC45') or not re.fullmatch('[0-9]{5}',code):
        raise ValueError
    if action not in ('Accepting','Exiting','Warning:','UNKNOWN','CONNECT','BIND','UDPMAP'):
        raise ValueError
    def number(field, bits):
        if not field.isdecimal() or len(field)>20 or int(field)>=1<<bits:
            raise ValueError
        return int(field)
    if number(listen,16)!=target.ep.port:
        raise ValueError
    client_port = number(cp,16)
    return dict(event='3PROXY',node=target.node,os=target.os,service=target.service,
                ts=number(ts,32)*1000000,proxy=target.ep.ip,proxy_port=target.ep.port,
                client=str(ip_address(client)),client_port=client_port,
                ip=str(ip_address(ip)),port=number(port,16),tx=number(tx,64),
                rx=number(rx,64),ms=number(ms,32),result=int(code),kind=kind,action=action)


def read(ssh,target,count):
    require(1<=count<=MAX_ROWS,'Неверный размер выборки')
    # Avoid opening files in a service-writable directory as root, even if a
    # file is replaced after the symlink check. FreeBSD's service runs as root.
    prefix = {'freebsd':'', 'openbsd':'/usr/sbin/chroot -u _netvmproxy -g _netvmproxy / ',
              'netbsd':'/usr/sbin/chroot -u _netvmproxy -g _netvmproxy -G _netvmproxy / '}[target.os]
    rc,data = remote(ssh,prefix+f'/bin/sh -s -- {count}',READ.encode(),(MAX_LINE+1)*count+32)
    require(rc==0,'Не удалось прочитать закрытый журнал 3proxy по SSH')
    if data==b'MISSING\n':
        return None
    lines = data.split(b'\n')
    require(lines[-2:]==[b'END',b''] and len(lines)<=count+2,'Неполный ответ с журналом 3proxy')
    rows = []
    for line in reversed(lines[:-2]):
        try:
            rows.append(parse(line,target))
        except ValueError:
            continue
    skipped = len(lines)-2-len(rows)
    if skipped:
        print(f'[GAP] {target.label} Пропущено повреждённых или чужих записей: {skipped}',file=sys.stderr)
        require(rows,'Нет пригодных записей 3proxy')
    return rows


def summary(rows):
    requests = [r for r in rows if r['action'] in ('UNKNOWN','CONNECT','BIND','UDPMAP')]
    errors = Counter(f"{r['result']:05d}" for r in requests if r['result'])
    return dict(requests=len(requests),errors=sum(errors.values()),codes=dict(errors),
                warnings=sum(r['action']=='Warning:' for r in rows),
                service_events=len(rows)-len(requests),tx=sum(r['tx'] for r in requests),
                rx=sum(r['rx'] for r in requests),max_ms=max((r['ms'] for r in requests),default=0))


def render(row,target):
    moment = datetime.fromtimestamp(row['ts']//1000000).strftime('%Y-%m-%d %H:%M:%S')
    prefix = f"{moment} {target.label} 3proxy {row['result']:05d} {row['action']}"
    if row['action'] in ('Accepting','Exiting','Warning:'):
        return prefix
    return (f"{prefix} {row['client']}:{row['client_port']} → {row['ip']}:{row['port']} "
            f"{row['ms']} мс ↑{row['tx']} ↓{row['rx']} Б")


def display(ssh,target,opt):
    rows = read(ssh,target,opt.history or opt.summary or DEFAULT)
    if rows is None:
        raise ValueError('История 3proxy отсутствует. Проверьте ./netvm socks logging --all --check')
    if not rows:
        print('[INFO] В журнале 3proxy пока нет записей.',file=sys.stderr)
    if opt.summary:
        s = summary(rows)
        if opt.json:
            print(json.dumps(dict(event='SUMMARY',os=target.os,node=target.node,service=target.service,**s)))
        else:
            codes = ', '.join(f'{k} × {v}' for k,v in sorted(s['codes'].items())) or '—'
            print(f"{target.label} За последние {len(rows)} записей 3proxy "
                  f"запросов {s['requests']}, ошибок {s['errors']} ({codes}), "
                  f"служебных событий {s['service_events']}, предупреждений {s['warnings']}, максимум {s['max_ms']} мс, "
                  f"↑{s['tx']} ↓{s['rx']} Б")
        return
    for row in rows:
        print(json.dumps(row,separators=(',',':')) if opt.json else render(row,target),flush=True)
