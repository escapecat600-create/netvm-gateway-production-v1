#!/usr/bin/python3 -I
"""One runtime-only exception on sys-net. The guest entry point has no argv API."""
from contextlib import contextmanager
import fcntl
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import syslog
import time
from typing import NamedTuple


HELPER = '/usr/local/sbin/netvm-parallel'
ADDRESS = '10.137.2.2'
LOCAL = '10.137.2.1'
SEGMENT = IPv4Network('10.137.2.0/30')
PIN = Path('/etc/netvm-parallel-mac')
MAC = r'52:54:00:(?:[a-f0-9]{2}:){2}[a-f0-9]{2}'
DEVICE = r'eth[1-9][0-9]?'
TTL = 1200
ACTIONS = {
    'preflight': ('absent','pending','committed','expired'),
    'enable': ('pending','committed'),
    'check': ('pending','committed'),
    'commit': ('committed',),
    'disable': ('absent',),
}
ERRORS = {
    'request':'Неверный запрос управления вторым шлюзом',
    'busy':'Alpine уже меняет правила второго шлюза',
    'policy':'Исходные правила Alpine или объекты второго шлюза не совпадают с проверенной политикой',
    'owner':'В Alpine найден чужой набор адресов или несовпадающий токен второго шлюза',
    'changed':'Правила Alpine изменились во время операции. Нужна повторная проверка',
    'timer':'Не подтверждено действие временного разрешения Alpine. Повторите запуск',
    'nft':'Alpine не подтвердила проверку или атомарную загрузку правил nftables',
    'forward':'В Alpine не включена пересылка IPv4',
    'mac':'Офлайн-запись MAC второго интерфейса Alpine не совпадает с профилем',
    'hotplug':'Alpine не увидела дополнительный virtio-интерфейс с закреплённым MAC за 10 секунд',
    'link':'Нужен отдельный проверенный virtio-интерфейс Alpine без посторонних адресов и связей',
    'route':'Конфликт маршрутов с отдельной сетью OpenBSD в Alpine',
    'ipv6':'Не подтверждено отключение IPv6 на дополнительном интерфейсе Alpine',
    'ip':'Ошибка проверки или настройки отдельного интерфейса Alpine',
    'internal':'Ошибка проверки правил второго шлюза в Alpine',
}
# The same conservative IPv4 exclusions as the OpenBSD parallel PF profile.
NONPUBLIC = (
    '0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
    '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16',
    '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4',
)
FILTER = 'inet filter'
NAT = 'ip nat'
FORWARD = FILTER+' forward'
POST = NAT+' postrouting'
BASE = {
    FILTER+' input': (
        'type filter hook input priority 0; policy drop;',
        'iifname "lo" accept',
        'iifname "eth0" ip saddr 10.137.1.2 ip protocol icmp accept',
        'ct state established,related accept',
        'iifname "eth0" ip saddr 10.137.1.2 tcp dport 22 accept',
        'iifname "wlan0" udp sport 67 udp dport 68 accept',
    ),
    FORWARD: (
        'type filter hook forward priority 0; policy drop;',
        'iifname "wlan0" oifname "eth0" ip daddr 10.137.1.2 ct state established,related accept',
        'iifname "eth0" oifname "wlan0" ip saddr 10.137.1.2 ip daddr 0.0.0.0/0 accept',
        'log prefix "[C2-BLOCKED] " drop',
    ),
    FILTER+' output': ('type filter hook output priority 0; policy accept;',),
    POST: (
        'type nat hook postrouting priority 100; policy accept;',
        'oifname "wlan0" ip saddr 10.137.1.2 masquerade',
    ),
}


class Refused(ValueError):
    """Fixed codes only. No raw nft, SSH output, request data or subject names."""


def require(condition, code='policy'):
    if not condition:
        raise Refused(code)


def validate(action, token):
    require(isinstance(action,str) and action in ACTIONS and isinstance(token,str)
            and re.fullmatch('[a-f0-9]{32}',token),'request')


def available(ssh):
    """Unprivileged presence check. No nft or doas call on old images."""
    result = subprocess.run([*ssh,'test -x '+HELPER],stdin=subprocess.DEVNULL,
                            capture_output=True,timeout=20)
    if result.returncode == 1:
        raise ValueError('В Alpine нет помощника второго шлюза. При выключенной sys-net '
                         'выполните ./install.sh --prepare-parallel.')
    if result.returncode or result.stdout:
        raise ValueError('Не удалось проверить наличие помощника Alpine через закреплённый SSH')
    return True


def run(ssh, action, token, mac):
    """Host API. The caller supplies the pinned SSH configuration via -F."""
    validate(action,token)
    require(isinstance(mac,str) and re.fullmatch(MAC,mac),'mac')
    require(isinstance(ssh,list) and len(ssh)>=4 and ssh[0] in ('ssh','/usr/bin/ssh')
            and '-F' in ssh[1:-1] and ssh[-1]=='10.137.1.1','request')
    try:
        if action=='preflight':
            available(ssh)
        result = subprocess.run([*ssh,'/usr/bin/doas -n '+HELPER],capture_output=True,timeout=50,
                                input=f'{action} {token} {mac}\n'.encode('ascii'))
    except (OSError,subprocess.SubprocessError):
        raise ValueError('Ошибка SSH. Состояние разрешения Alpine не подтверждено.') from None
    if result.returncode==0:
        for phase in ACTIONS[action]:
            if result.stdout==f'NETVM_PARALLEL_OK {action} {phase}\n'.encode('ascii'):
                status = {'absent':'правила отсутствуют', 'pending':'правила временные, срок до 20 минут',
                          'committed':'правила активны до отключения или перезагрузки Alpine',
                          'expired':'временный доступ истёк'}[phase]
                print(f'[ALPINE] Второй шлюз {ADDRESS}, {action}, {status}.',flush=True)
                return phase
    for code,reason in ERRORS.items():
        if result.stderr==f'NETVM_PARALLEL_ERROR {code}\n'.encode('ascii'):
            raise ValueError(reason)
    raise ValueError('Нет подтверждения второго шлюза от Alpine. Проверьте SSH, doas и версию помощника.')


def rules(token,dev):
    require(re.fullmatch(DEVICE,dev),'link')
    name = '@nvp_'+token
    external = ' '.join('ip daddr != '+network for network in NONPUBLIC)
    destinations = (
        'ip daddr 9.9.9.9 udp dport 53',
        'ip daddr 9.9.9.9 tcp dport 53',
        external+' tcp dport != 53',
    )
    out = f'iifname "{dev}" oifname "wlan0" ip saddr {name}'
    back = f'iifname "wlan0" oifname "{dev}" ip daddr {name} ct state established,related accept'
    deny = 'drop comment "nvp_'+token+'"'
    # These drops precede the existing, interface-independent established rule.
    # Linux may also receive local packets via interfaces other than the address owner.
    nat = f'oifname "wlan0" ip saddr {name}'
    return {
        FILTER+' input': [f'iifname "{dev}" {deny}',f'ip daddr {LOCAL} {deny}'],
        FILTER+' output': [f'oifname "{dev}" {deny}',f'ip saddr {LOCAL} {deny}'],
        FORWARD: [f'iifname "{dev}" oifname != "wlan0" {deny}',
                  f'oifname "{dev}" iifname != "wlan0" {deny}',
                  back]+[f'{out} {dst} accept' for dst in destinations]+[
                  # Never fall through to the primary route, even with live conntrack
                  # entries after the timed sets have expired and before cleanup.
                  f'iifname "{dev}" {deny}',f'oifname "{dev}" {deny}'],
        POST: [f'{nat} {dst} masquerade' for dst in destinations],
    }


class State(NamedTuple):
    phase: str
    handles: tuple
    baseline: tuple


def lease(lines):
    require(lines[:2]==['type ipv4_addr','flags timeout'] and len(lines) in (2,3))
    if len(lines)==2:
        return 'expired'
    if lines[2]=='elements = { '+ADDRESS+' }':
        return 'committed'
    timed = re.fullmatch(r'elements = \{ 10\.137\.2\.2 timeout (?:20m|1200s) expires ((?:\d+(?:ms|m|s))+) \}',
                         lines[2])
    require(timed)
    remaining = sum(int(n)*{'m':60000,'s':1000,'ms':1}[unit]
                    for n,unit in re.findall(r'(\d+)(ms|m|s)',timed[1]))
    require(0<=remaining<=TTL*1000)
    return 'pending' if remaining>0 else 'expired'


def inspect(raw,token,dev):
    """Parse only the canonical numeric-priority dump of our fixed Alpine image."""
    require(isinstance(raw,str) and 0<len(raw)<65536)
    expected = rules(token,dev)
    name = 'nvp_'+token
    tables, chains, sets = {}, {}, {}
    rule_handles = set()
    table = block = None
    own, baseline = [], []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        if line=='}':
            require(table is not None)
            if block is None:
                table = None
            else:
                block = None
            continue
        entry = re.fullmatch(r'(.+?)\s+# handle ([1-9][0-9]{0,19})',line)
        text,handle = (entry[1],int(entry[2])) if entry else (line,None)
        if table is None:
            require(text in ('table inet filter {','table ip nat {'))
            table = text[6:-2]
            require(table not in tables)
            tables[table] = handle
            baseline.append((table,handle))
        elif block is None:
            if text.startswith('set '):
                require(text=='set '+name+' {' and table not in sets,'owner')
                sets[table] = []
                block = 'set'
                own.append((table,handle))
            else:
                require(text.startswith('chain ') and text.endswith(' {'))
                block = table+' '+text[6:-2]
                require(block in BASE and block not in chains)
                chains[block] = []
                baseline.append((block,handle))
        elif block=='set':
            require(handle is None)
            sets[table].append(text)
        else:
            body = chains[block]
            require((not body and handle is None) or (body and handle and (block,handle) not in rule_handles))
            if handle:
                rule_handles.add((block,handle))
            if text in expected.get(block,()):
                own.append((block,handle))
            else:
                # nft may elide the all-IPv4 prefix when dumping a /0 match.
                if text=='iifname "eth0" oifname "wlan0" ip saddr 10.137.1.2 accept':
                    text = BASE[FORWARD][2]
                if text=='iifname "eth0" ip saddr 10.137.1.2 ip protocol 1 accept':
                    text = BASE[FILTER+' input'][2]
                baseline.append((block,handle))
            body.append(text)
    require(table is None and block is None and set(chains)==set(BASE) and set(tables)=={FILTER,NAT})
    require(not sets or set(sets)==set(tables))
    for chain,original in BASE.items():
        # insert at the head, leaving all existing handles and their order intact.
        extra = expected.get(chain,[]) if sets else []
        require(chains[chain]==[original[0],*extra,*original[1:]])
    phases = {lease(lines) for lines in sets.values()}
    require(len(phases)<=1)
    return State(next(iter(phases),'absent'),tuple(own),tuple(baseline))


def commands(action,token,state,dev):
    """All changes span both tables in one nft transaction. No flush or reload."""
    validate(action,token)
    name = 'nvp_'+token
    lines = []
    if action=='disable' and state.phase!='absent':
        for chain,handle in state.handles:
            if chain in BASE:
                require(type(handle) is int and handle>0)
                lines.append(f'delete rule {chain} handle {handle}')
        lines.extend(f'delete set {table} {name}' for table in (FILTER,NAT))
    elif action=='enable' and state.phase in ('absent','expired'):
        for table in (FILTER,NAT):
            if state.phase=='absent':
                lines.append(f'create set {table} {name} {{ type ipv4_addr; flags timeout; }}')
            lines.append(f'add element {table} {name} {{ {ADDRESS} timeout {TTL}s }}')
        if state.phase=='absent':
            for chain,entries in rules(token,dev).items():
                lines.extend(f'insert rule {chain} {rule}' for rule in reversed(entries))
    elif action=='commit':
        require(state.phase in ('pending','committed'),'timer')
        if state.phase=='pending':
            for table in (FILTER,NAT):
                lines.append(f'delete element {table} {name} {{ {ADDRESS} }}')
                lines.append(f'add element {table} {name} {{ {ADDRESS} }}')
    return ''.join(line+'\n' for line in lines)


def nft(*args,data=None):
    try:
        result = subprocess.run(['/usr/sbin/nft',*args],input=data or '',capture_output=True,text=True,
                                timeout=6,check=True,env={'LC_ALL':'C','PATH':'/usr/sbin:/sbin:/usr/bin:/bin'})
    except (OSError,subprocess.SubprocessError,UnicodeError):
        raise Refused('nft') from None
    require(not result.stderr,'nft')
    return result.stdout


def current(token,dev):
    return inspect(nft('-a','-y','list','ruleset'),token,dev)


def transaction(action,token,dev,before=None):
    validate(action,token)
    if before is None:
        before = current(token,dev)
    batch = commands('enable' if action=='preflight' else action,token,before,dev)
    if batch:
        nft('-c','-f','-',data=batch)
        require(current(token,dev)==before,'changed')
        if action!='preflight':
            nft('-f','-',data=batch)
            after = current(token,dev)
            require(before.baseline==after.baseline,'changed')
            if before.handles and action!='disable':
                require(before.handles==after.handles,'changed')
            require(after.phase=={'enable':'pending','commit':'committed','disable':'absent'}[action])
            return after.phase
    require(before.phase in ACTIONS[action],'timer')
    return before.phase


class Link(NamedTuple):
    name: str
    index: int
    mac: str
    up: bool
    configured: bool
    ipv6_off: bool


def trusted(mac):
    require(isinstance(mac,str) and re.fullmatch(MAC,mac),'mac')
    try:
        with os.fdopen(os.open(PIN,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as pin:
            info = os.fstat(pin.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
                    and stat.S_IMODE(info.st_mode)==0o600 and pin.read(20)==(mac+'\n').encode('ascii'),'mac')
    except OSError:
        raise Refused('mac') from None


def ip(*args):
    try:
        result = subprocess.run(['/sbin/ip',*args],capture_output=True,stdin=subprocess.DEVNULL,
                                timeout=4,check=True,env={'LC_ALL':'C','PATH':'/usr/sbin:/sbin:/usr/bin:/bin'})
        require(not result.stderr,'ip')
        if args[0]=='-j':
            rows = json.loads(result.stdout)
            require(isinstance(rows,list) and all(isinstance(obj,dict) for obj in rows),'ip')
            return rows
    except (OSError,subprocess.SubprocessError,json.JSONDecodeError):
        raise Refused('ip') from None


def ipv6_path(dev):
    require(re.fullmatch(DEVICE,dev),'link')
    return Path('/proc/sys/net/ipv6/conf')/dev/'disable_ipv6'


def hardware(dev,mac,index):
    entry = Path('/sys/class/net')/dev
    require((entry/'device/driver').resolve(strict=True)==Path('/sys/bus/virtio/drivers/virtio_net')
            and (entry/'address').read_text().strip()==mac
            and (entry/'ifindex').read_text().strip()==str(index)
            and not os.path.lexists(entry/'master')
            and not any(entry.glob('upper_*')) and not any(entry.glob('lower_*')),'link')
    node = ipv6_path(dev)
    if not node.parents[2].exists():  # Kernel without IPv6 support.
        return True
    value = node.read_text().strip()
    require(value in ('0','1'),'ipv6')
    return value=='1'


def link(mac):
    trusted(mac)
    rows = ip('-j','address','show')
    found = [row for row in rows if row.get('address')==mac]
    require(found,'hotplug')
    require(len(found)==1 and any(row.get('ifname')=='eth0' and 'UP' in row.get('flags',[])
            and any(a.get('local')=='10.137.1.1' and a.get('prefixlen')==24 for a in row.get('addr_info',[]))
            for row in rows),'link')
    row = found[0]
    dev,index = row.get('ifname'),row.get('ifindex')
    require(isinstance(dev,str) and re.fullmatch(DEVICE,dev) and type(index) is int and index>1
            and row.get('link_type')=='ether' and not row.get('master') and 'link_index' not in row
            and 'BROADCAST' in row.get('flags',[]) and not row.get('promiscuity')
            and not {'MASTER','SLAVE','NOARP','PROMISC','LOOPBACK'}.intersection(row['flags']),'link')
    attributes = row.get('addr_info',[])
    if attributes:
        require(len(attributes)==1 and attributes[0].get('family')=='inet'
                and attributes[0].get('local')==LOCAL and attributes[0].get('prefixlen')==30
                and attributes[0].get('scope')=='global' and attributes[0].get('label')==dev+':nvp','link')
    try:
        off = hardware(dev,mac,index)
    except FileNotFoundError:
        raise Refused('hotplug') from None
    up = 'UP' in row['flags']
    require(not up or (off and attributes),'link')
    return Link(dev,index,mac,up,bool(attributes),off)


def wait_link(mac):
    # libvirt confirms host hotplug before the virtio driver finishes guest discovery.
    deadline = time.monotonic()+10
    while True:
        try:
            return link(mac)
        except Refused as exc:
            if str(exc)!='hotplug' or time.monotonic()>=deadline:
                raise
            time.sleep(0.25)


def routes(nic):
    # Assigning the one address adds a connected kernel route automatically.
    # No route is added or removed explicitly, even during rollback.
    connected = 0
    for item in ip('-j','-4','route','show','table','all'):
        dst = item.get('dst','default')
        if item.get('dev')==nic.name:
            require(nic.configured and dst in (str(SEGMENT),LOCAL,str(SEGMENT.broadcast_address))
                    and item.get('protocol')=='kernel' and not item.get('gateway'),'route')
            if dst==str(SEGMENT):
                require(item.get('table','main') in ('main',254) and item.get('prefsrc')==LOCAL,'route')
                connected += 1
        elif dst not in ('default','0.0.0.0/0'):
            require(not IPv4Network(dst).overlaps(SEGMENT),'route')
    require(not nic.up or connected==1,'route')
    require(all(r.get('dev')!=nic.name for r in ip('-j','-6','route','show','table','all')),'route')


def same(nic):
    now = link(nic.mac)
    require(now[:3]==nic[:3],'link')
    return now


def bring_up(nic):
    dev = nic.name
    now = same(nic)
    if not now.ipv6_off:
        require(not now.up,'ipv6')
        ipv6_path(dev).write_text('1\n')
        now = same(nic)
        require(now.ipv6_off,'ipv6')
    if not now.configured:
        ip('-4','address','add',LOCAL+'/30','dev',dev,'label',dev+':nvp')
        now = same(nic)
    require(now.configured and now.ipv6_off,'link')
    if not now.up:
        ip('link','set','dev',dev,'up')
    require(same(nic).up,'link')


def revoke(token,nic,state):
    # Keep all drops installed until the verified secondary interface is down.
    dev = nic.name
    require(current(token,dev)==state,'changed')
    now = same(nic)
    if state.phase=='absent' and now.configured:
        # A manual filter reload can leave our labelled address behind. The
        # pinned NIC and its kernel routes must still identify only this link.
        require(now.ipv6_off,'ipv6')
        routes(now)
    if now.up:
        ip('link','set','dev',dev,'down')
        now = same(nic)
    require(not now.up,'link')
    if now.configured:
        ip('-4','address','del',LOCAL+'/30','dev',dev)
        now = same(nic)
    require(not now.up and not now.configured,'link')
    if state.phase=='absent':
        require(current(token,dev)==state,'changed')
    return transaction('disable',token,dev,state)


@contextmanager
def locked():
    fd = os.open('/run/netvm-parallel.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    with os.fdopen(fd,'r+') as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and not info.st_mode&0o077)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused('busy') from None
        yield lock.fileno()


def watch(token,nic,state):
    # Kernel set timeouts independently stop packets even if the worker dies.
    # A previous worker cannot tear down a new session or another interface.
    deadline = time.monotonic()+TTL+60
    while time.monotonic()<deadline:
        time.sleep(10)
        try:
            with locked():
                now = current(token,nic.name)
                if now.handles!=state.handles or now.phase=='committed':
                    return
                if now.phase=='expired':
                    revoke(token,nic,now)
                    return
        except Refused as exc:
            if str(exc)!='busy':
                raise
    raise Refused('timer')


def arm(token,nic,state,lockfd):
    # Detach the rollback worker from SSH, including the parent's inherited lock.
    readfd,writefd = os.pipe()
    try:
        pid = os.fork()
        if pid==0:
            try:
                os.setsid()
                os.close(lockfd)
                os.close(readfd)
                null = os.open(os.devnull,os.O_RDWR)
                for target in range(3):
                    os.dup2(null,target)
                os.close(null)
                os.write(writefd,b'+')
                os.close(writefd)
                watch(token,nic,state)
            except BaseException:
                syslog.syslog(syslog.LOG_ERR,'netvm-parallel: rollback worker could not verify secondary interface')
            finally:
                os._exit(0)
        os.close(writefd)
        writefd = None
        require(os.read(readfd,1)==b'+','timer')
    finally:
        os.close(readfd)
        if writefd is not None:
            os.close(writefd)


def apply(action,token,mac,lockfd):
    validate(action,token)
    nic = wait_link(mac) if action=='preflight' else link(mac)
    dev = nic.name
    state = current(token,dev)
    if action=='disable':
        return revoke(token,nic,state)
    if state.phase=='absent':
        require(not nic.up and not nic.configured,'link')
    routes(nic)
    if action=='preflight':
        return transaction(action,token,dev,state)
    if action=='enable':
        phase = transaction(action,token,dev,state)
        active = current(token,dev)
        require(active.phase==phase,'changed')
        try:
            if state.phase in ('absent','expired'):
                arm(token,nic,active,lockfd)
            bring_up(nic)
            routes(same(nic))
            require(current(token,dev)==active,'changed')
            return phase
        except BaseException:
            if state.phase in ('absent','expired'):
                revoke(token,nic,active)
            raise
    require(nic.up and nic.configured and nic.ipv6_off,'link')
    return transaction(action,token,dev,state)


def main():
    try:
        require(len(sys.argv)==1 and os.geteuid()==0,'request')
        signal.alarm(10)
        raw = sys.stdin.buffer.read(80)
        signal.alarm(0)
        parsed = re.fullmatch(rb'([a-z]+) ([a-f0-9]{32}) ([0-9a-f:]{17})\n',raw)
        require(parsed,'request')
        action, token, mac = (field.decode('ascii') for field in parsed.groups())
        validate(action,token)
        if action!='disable':
            require(Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='1','forward')
        with locked() as lockfd:
            phase = apply(action,token,mac,lockfd)
        print(f'NETVM_PARALLEL_OK {action} {phase}')
        return 0
    except Exception as exc:
        code = str(exc) if isinstance(exc,Refused) and str(exc) in ERRORS else 'internal'
        print('NETVM_PARALLEL_ERROR '+code,file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main())
