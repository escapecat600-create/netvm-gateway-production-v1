#!/usr/bin/python3 -I
"""Multi-link Alpine helper. Bundle the unchanged v1 implementation with this file.

The installed Python archive has one doas entry and one root-owned pin file.
Every invocation operates on one MAC/token pair and checks any other rules
against that peer's own pin, interface and policy.
"""
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import zipfile

import parallel_alpine as base

NETWORKS = {'sys-openbsd': '10.137.2.0/30', 'sys-netbsd': '10.137.3.0/30'}
require = base.require


def source():
    """Deterministic zipapp. No PYTHONPATH, unpacking or host zip command."""
    data = io.BytesIO()
    data.write(b'#!/usr/bin/python3 -I\n')
    with zipfile.ZipFile(data,'w') as archive:
        for name,filename in (('parallel_alpine.py',base.__file__),('__main__.py',__file__)):
            path = Path(filename)
            before = path.lstat()
            require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o022 and
                    path.resolve(strict=True)==path and 0<before.st_size<128*1024,'owner')
            content = path.read_bytes()
            after = path.lstat()
            require(before==after and before.st_mtime_ns==after.st_mtime_ns and
                    before.st_ctime_ns==after.st_ctime_ns,'changed')
            compile(content,str(path),'exec')
            entry = zipfile.ZipInfo(name)
            entry.external_attr = (stat.S_IFREG | 0o644)<<16
            archive.writestr(entry,content)
    return data.getvalue()


def pin_bytes(peers):
    """Only these fixed networks are selectable. Profiles supply no guest IPs."""
    require(isinstance(peers,dict) and 'sys-netbsd' in peers and peers.keys()<=NETWORKS.keys(),'mac')
    for peer in peers.values():
        require(isinstance(peer,dict) and peer.keys()=={'mac','token'} and
                isinstance(peer['mac'],str) and re.fullmatch(base.MAC,peer['mac']),'mac')
        base.validate('preflight',peer['token'])
    for key in ('mac','token'):
        require(len({peer[key] for peer in peers.values()})==len(peers),'owner')
    return (json.dumps(peers,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')


def pins():
    try:
        with os.fdopen(os.open(base.PIN,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as pin:
            info = os.fstat(pin.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
                    and stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=512,'mac')
            data = pin.read(513)
        peers = json.loads(data)
        require(data==pin_bytes(peers),'mac')
        return peers
    except (OSError,ValueError):
        raise base.Refused('mac') from None


def engine(node):
    """Give each link its own v1 module namespace, also inherited by its worker."""
    spec = importlib.util.find_spec('parallel_alpine')
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    helper.Refused = base.Refused
    helper.SEGMENT = base.IPv4Network(NETWORKS[node])
    helper.LOCAL,helper.ADDRESS = str(helper.SEGMENT[1]),str(helper.SEGMENT[2])
    return helper


def run(ssh,action,token,mac):
    """Host entry for NetBSD. OpenBSD keeps its existing client."""
    base.validate(action,token)
    require(isinstance(mac,str) and re.fullmatch(base.MAC,mac),'mac')
    require(isinstance(ssh,list) and len(ssh)>=4 and ssh[0] in ('ssh','/usr/bin/ssh')
            and '-F' in ssh[1:-1] and ssh[-1]=='10.137.1.1','request')
    try:
        if action=='preflight':
            base.available(ssh)
        result = subprocess.run([*ssh,'/usr/bin/doas -n '+base.HELPER],capture_output=True,timeout=50,
                                input=f'{action} {token} {mac}\n'.encode('ascii'))
    except (OSError,subprocess.SubprocessError):
        raise ValueError('Ошибка SSH. Состояние разрешения sys-netbsd в Alpine не подтверждено.') from None
    for phase in base.ACTIONS[action]:
        if result.returncode==0 and result.stdout==f'NETVM_PARALLEL_OK {action} {phase}\n'.encode('ascii'):
            status = {'absent':'правила отсутствуют', 'pending':'правила временные, срок до 20 минут',
                      'committed':'правила активны до отключения или перезагрузки Alpine',
                      'expired':'временный доступ истёк'}[phase]
            print(f'[ALPINE] sys-netbsd, {action}, {status}.',flush=True)
            return phase
    for code,reason in base.ERRORS.items():
        if result.stderr==f'NETVM_PARALLEL_ERROR {code}\n'.encode('ascii'):
            hint = {'route':'Конфликт маршрутов с сетью sys-netbsd в Alpine',
                    'mac':'Проверьте офлайн-привязки дополнительных интерфейсов Alpine',
                    'owner':'Нет подтверждения соответствия токена, MAC и политики шлюза',
                    'policy':'Правила Alpine расходятся с проверенной политикой',
                    'busy':'Alpine уже меняет правила дополнительного шлюза',
                    'internal':'Ошибка проверки правил дополнительного шлюза в Alpine',
                    'request':'Неверный запрос управления sys-netbsd'}.get(code,reason)
            raise ValueError(f'sys-netbsd. {hint}')
    raise ValueError('Нет подтверждения sys-netbsd от Alpine. Проверьте SSH, doas и версию помощника.')


def lease(lines,address):
    require(lines[:2]==['type ipv4_addr','flags timeout'] and len(lines) in (2,3))
    if len(lines)==2:
        return 'expired'
    if lines[2]=='elements = { '+address+' }':
        return 'committed'
    timed = re.fullmatch(r'elements = \{ '+re.escape(address)+
                         r' timeout (?:20m|1200s) expires ((?:\d+(?:ms|m|s))+) \}',lines[2])
    require(timed)
    remaining = sum(int(n)*{'m':60000,'s':1000,'ms':1}[unit]
                    for n,unit in re.findall(r'(\d+)(ms|m|s)',timed[1]))
    require(0<=remaining<=base.TTL*1000)
    return 'pending' if remaining>0 else 'expired'


def inspect(raw,token,dev,peers,helpers):
    """Accept whole, contiguous peer policies before the unchanged primary rules.

    Return only the selected peer's handles for removal. Keep the other peer's
    identifiers and handles in the baseline checked across nft transactions.
    """
    require(isinstance(raw,str) and 0<len(raw)<65536)
    systems = {peer['token']:name for name,peer in peers.items()}
    require(token in systems,'owner')
    tables,chains,sets = {},{},{}
    table = block = None
    rule_handles = set()
    own,baseline = [],[]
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
                match = re.fullmatch(r'set nvp_([a-f0-9]{32}) \{',text)
                require(match and match[1] in systems,'owner')
                block = match[1]
                sections = sets.setdefault(block,{})
                require(table not in sections)
                sections[table] = []
                (own if block==token else baseline).append((table,handle))
            else:
                require(text.startswith('chain ') and text.endswith(' {'))
                block = table+' '+text[6:-2]
                require(block in base.BASE and block not in chains)
                chains[block] = []
                baseline.append((block,handle))
        elif block in systems:
            require(handle is None)
            sets[block][table].append(text)
        else:
            body = chains[block]
            require((not body and handle is None) or (body and handle and (block,handle) not in rule_handles))
            if handle:
                rule_handles.add((block,handle))
            if text=='iifname "eth0" oifname "wlan0" ip saddr 10.137.1.2 accept':
                text = base.BASE[base.FORWARD][2]
            if text=='iifname "eth0" ip saddr 10.137.1.2 ip protocol 1 accept':
                text = base.BASE[base.FILTER+' input'][2]
            body.append((text,handle))
    require(table is None and block is None and chains.keys()==base.BASE.keys()
            and tables.keys()=={base.FILTER,base.NAT})

    expected,phases = {},{}
    for owner,sections in sets.items():
        name = systems[owner]
        helper = helpers[name]
        require(sections.keys()==tables.keys())
        phases_for_peer = {lease(lines,helper.ADDRESS) for lines in sections.values()}
        require(len(phases_for_peer)==1)
        phases[owner] = phases_for_peer.pop()
        if owner==token:
            peer_dev = dev
        else:
            # No name guessed from ethN numbering or copied from the nft dump.
            peer = helper.link(peers[name]['mac'])
            require(peer.name!=dev,'link')
            peer_dev = peer.name
            baseline.append((owner,peer,phases[owner]))
        expected[owner] = helper.rules(owner,peer_dev)

    order = None
    for chain,original in base.BASE.items():
        body = chains[chain]
        require(body and body[0]==(original[0],None))
        entries = body[1:]
        names = []
        # Inserts prepend one complete block in each chain in a single transaction.
        while len(names)<len(expected):
            require(entries)
            matches = [owner for owner,rules in expected.items() if rules[chain][0]==entries[0][0]]
            require(len(matches)==1 and matches[0] not in names)
            owner = matches[0]
            names.append(owner)
            rules = expected[owner][chain]
            require([line for line,_ in entries[:len(rules)]]==rules)
            handles = own if owner==token else baseline
            handles.extend((chain,h) for _,h in entries[:len(rules)])
            entries = entries[len(rules):]
        require(order is None or names==order)
        order = names
        require(tuple(line for line,_ in entries)==original[1:])
        baseline.extend((chain,h) for _,h in entries)
    return base.State(phases.get(token,'absent'),tuple(own),tuple(baseline))


def dispatch(action,token,mac,lockfd):
    peers = pins()
    chosen = [name for name,peer in peers.items() if peer=={'token':token,'mac':mac}]
    require(len(chosen)==1,'owner')
    helpers = {name:engine(name) for name in peers}
    for name,helper in helpers.items():
        def trusted(requested,expected=peers[name]['mac']):
            require(requested==expected and pins()==peers,'mac')
        helper.trusted = trusted
    active = helpers[chosen[0]]
    active.inspect = lambda raw,key,dev: inspect(raw,key,dev,peers,helpers)
    return active.apply(action,token,mac,lockfd)


if __name__=='__main__':
    base.apply = dispatch
    sys.exit(base.main())
