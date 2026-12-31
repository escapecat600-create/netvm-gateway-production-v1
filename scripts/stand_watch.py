"""Periodic read-only review of the real deployment. Never start, repair or stop a guest."""
import argparse
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if __name__=='__main__':
    sys.path.insert(0,str(ROOT/'scripts'))

import gateway_nodes as nodes
import pci_sleep
import profiles
import run_log
from pci_audit import require
from state_file import write_json

FOLDER = ROOT/'build/watch'
STATE = FOLDER/'latest.json'
INTERVAL = 60
GUEST_INTERVAL = 300
MAX_AGE = 3*INTERVAL
LOOKBACK = 86400
UNIT = 'netvm-watch-'+hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:12]+'.service'
VIRSH = ['/usr/bin/virsh','-r','-c','qemu:///system']
ALERTS = {
    'disk': r'fsck|needs_recovery|unclean|qcow2|несогласованност|утечк.*кластер',
    'proxy': r'SOCKS|3proxy|status 97\b',
    'ssh': r'SSH|ключ.*хост',
    'link': r'\bARP\b|DHCP|Wi-Fi|wlan0',
    'device': r'PCI|USB|xHCI|IOMMU',
    'permission': r'polkit|авторизаци|Permission denied|firewall-cmd',
    'timeout': r'timed? out|таймаут|время ожидания',
}


def summarize(lines):
    """Only keep fixed labels. Guest output cannot supply BEGIN/END headers."""
    require(lines and ' BEGIN ' in lines[0],'Нет заголовка журнала')
    first = lines[0].partition(' BEGIN ')[2].split(' debug=')[0]
    action = re.match(r'(netvm parallel (?:start|stop|configure|status|repair)|install\.sh --(?:start|dev|prepare-parallel|update-wifi))\b',first)
    if not action:
        return None
    role = next((nodes.ROLES.get(w,w) for w in first.split()
                 if w in nodes.ROLES or w in nodes.ROLES.values()),None)
    events = set()
    seen = set()
    for line in lines[1:]:
        found = re.search(r'\bOUT \[NODE\] ([a-z0-9-]+) ',line)
        if found and found[1] in nodes.ROLES:
            seen.add(nodes.ROLES[found[1]])
        if ' [WAIT] ' in line and 'SSH' in line:
            seen.update(nodes.ROLES[n] for n in nodes.ALIASES.values() if n in line.split())
        if 'Проверка для Blind Host.' in line or 'Активные интерфейсы вне процедуры восстановления' in line:
            continue
        if re.search(r'\[(?:WARN|FAIL|ERROR)\]|(?:UNEXPECTED INCONSISTENCY|panic:)',line,re.I):
            events.update(key for key,pattern in ALERTS.items() if re.search(pattern,line,re.I))
            if not events:
                events.add('other')
    end = re.fullmatch(r'\S+ \+[0-9.]+s END rc=(-?\d+)',lines[-1])
    rc = int(end[1]) if end else None
    if rc==0 and not events and not any(' [NODE] ' in l or ' [STEP] ' in l or ' [OK] ' in l for l in lines):
        return None  # help output is not evidence of a launch
    if '--all' in first.split() or len(seen)>1:
        role = 'all'
    elif not role and seen:
        role = next(iter(seen))
    return dict(action=action[1],role=role,rc=rc,alerts=sorted(events))


def launches(since,until):
    path = run_log.LOGS
    require(path.resolve(strict=True)==path,'Проверьте каталог журналов')
    fd = os.open(path,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    changes = {}
    gaps = 0
    try:
        info = os.fstat(fd)
        require(info.st_uid==os.getuid() and not info.st_mode & 0o077,'Журналы должны быть закрыты')
        for name in sorted(os.listdir(fd)):
            if not run_log.LOG_NAME.fullmatch(name):
                continue
            try:
                stamp = os.stat(name,dir_fd=fd,follow_symlinks=False).st_mtime_ns
                if since*10**9<=stamp<until*10**9:
                    record = summarize(run_log.read_journal(fd,name))
                    if record:
                        changes[name] = record
            except (OSError,ValueError):
                gaps += 1
    finally:
        os.close(fd)
    return changes,gaps


def virsh(*cmd):
    return sp.check_output([*VIRSH,*cmd],text=True,timeout=10,stderr=sp.DEVNULL,
                           env={'LC_ALL':'C','PATH':'/usr/bin:/usr/sbin'}).strip()


def domains():
    active = set(virsh('list','--name').splitlines())
    return {role: ('active' if name in active else 'inactive') for name,role in nodes.ROLES.items()}


def guard():
    uid = virsh('domuuid',nodes.UPLINK)
    bdf = profiles.current_entry()['USB_PCI_BDF']
    pci_sleep.verify(uid,bdf)


def sample(previous, now, *, force=False):
    last = previous.get('until')
    since = max(last,now-LOOKBACK) if last and last<now else (now-1 if last==now else now-LOOKBACK)
    boot = run_log.boot_tag()
    gaps = []
    issues = []
    if last:
        if now<last:
            gaps.append('clock')
        if now-last>MAX_AGE:
            gaps.append('interval')
        if now-last>LOOKBACK:
            gaps.append('history-truncated')
        if boot!=previous.get('boot'):
            gaps.append('boot')
    records = previous.get('runs',{}).copy()
    try:
        changed,missing = launches(since,now)
        if missing:
            gaps.append('unreadable-run')
        records.update(changed)
        for name,event in changed.items():
            if event['rc']!=0 or event['alerts']:
                issues.append('review:'+name)
    except (OSError,ValueError):
        gaps.append('netvm')
    host = None
    try:
        import host_watch
        host = host_watch.collect(since,now)
        if host['gaps']:
            gaps.append('journal-partial')
        issues.extend('host:'+key for key in host['counts']
                      if key.endswith(('_error','_warning')) or key in ('hardware_sync_flood','unclean_journal'))
        for role,events in host['roles'].items():
            issues.extend(role+':'+key for key in events if key not in ('start','stop'))
    except Exception:
        gaps.append('journal')
    guests = {}
    try:
        states = domains()
    except (OSError,sp.SubprocessError,ValueError):
        states = {}
        gaps.append('libvirt')
    sampled = {}
    old = previous['history'][-1]['data'] if last else {}
    for role,state in states.items():
        if state!='active':
            continue
        if role=='uplink':
            try:
                guard()
            except Exception:
                issues.append('sleep-guard-unconfirmed')
        stamp = previous.get('sampled',{}).get(role)
        reuse = (not force and stamp and 0<=now-stamp<GUEST_INTERVAL
                 and boot==previous.get('boot') and 'interval' not in gaps
                 and old.get('states',{}).get(role)=='active'
                 and host is not None and not host['roles'].get(role))
        sampled[role] = stamp if reuse else now
        try:
            if reuse:
                record = old['guests'][role]
            else:
                import guest_watch
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    record = guest_watch.collect(role)
            guests[role] = record
            if record['journal']!='ok':
                gaps.append(role+':journal-'+record['journal'])
            if any(record['errors'].values()):
                issues.append(role+':messages')
            if record['proxy'] in ('root','absent','unknown'):
                issues.append(role+':proxy-'+record['proxy'])
        except Exception:
            gaps.append(role+':unavailable')
    if 'active' in states.values():
        try:
            if states!=domains():
                gaps.append('transition')
        except (OSError,sp.SubprocessError,ValueError):
            gaps.append('libvirt-after')
    # Preserve transitions and gaps across service restarts, including a failed last cycle.
    entry = dict(states=states,guests=guests,host=host,gaps=gaps,issues=issues)
    history = previous.get('history',[])[:]
    if (history and history[-1]['data']==entry and host is not None
            and not host['counts'] and not host['roles'] and not set(gaps) & {'boot','clock','interval'}):
        history[-1] = dict(history[-1],until=now)
    else:
        history.append(dict(since=since,until=now,data=entry))
    return dict(until=now,boot=boot,sampled=sampled,history=history[-256:],
                runs={key:records[key] for key in sorted(records)[-128:]})


def recent_runs(saved):
    # Reclassify retained originals when the parser changes, without rewriting history.
    recent = dict(list(saved.items())[-8:])
    if not recent:
        return recent
    try:
        path = run_log.LOGS
        if path.resolve(strict=True)!=path:
            return recent
        fd = os.open(path,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for name in recent:
                try:
                    current = summarize(run_log.read_journal(fd,name))
                    if current and current['rc']==recent[name]['rc']:
                        recent[name] = current
                except (ValueError,OSError):
                    continue
        finally:
            os.close(fd)
    except OSError:
        pass
    return recent


def show(data, *, detail=False):
    age = int(time.time())-data['until']
    stale = age>MAX_AGE or age<0 or data['boot']!=run_log.boot_tag()
    stamp = datetime.fromtimestamp(data['until']).astimezone().isoformat()
    row = data['history'][-1]['data']
    print('[STALE]' if stale else '[SAMPLE]',stamp,
          ' '.join(f'{r}={s}' for r,s in row['states'].items()) or 'libvirt недоступен')
    if row['gaps']:
        print('[GAP]',*row['gaps'])
    if row['issues']:
        print('[REVIEW]',*row['issues'][-10:])
    if detail:
        print(json.dumps(dict(host=row['host'],guests=row['guests'],sampled=data.get('sampled',{})),ensure_ascii=False))
        for name,event in recent_runs(data['runs']).items():
            print(name,event['action'],event['role'] or '-', 'rc='+str(event['rc']) if event['rc'] is not None
                  else 'INCOMPLETE',*event['alerts'])
        print('[REPORT]',STATE)
    return 2 if stale or row['gaps'] else int(bool(row['issues']))


def read():
    if not os.path.lexists(STATE):
        return {}
    require(run_log.private_file(STATE.lstat()),'Недопустимый файл отчёта')
    data = json.loads(STATE.read_text())
    require(isinstance(data,dict) and data.get('history') and type(data.get('until')) is int,
            'Повреждён отчёт наблюдения')
    return data


def prepare():
    for path in (FOLDER.parent,FOLDER):
        path.mkdir(mode=0o700,exist_ok=True)
        require(path.resolve(strict=True)==path and path.stat().st_uid==os.getuid()
                and not path.stat().st_mode & (0o077 if path==FOLDER else 0o022),
                'Проверьте права на каталог наблюдения')


def watch(once):
    fd = os.open(FOLDER/'lock',os.O_NOFOLLOW|os.O_CREAT|os.O_RDWR|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'r+b') as lock:
        require(run_log.private_file(os.fstat(fd)),'Проверьте блокировку наблюдения')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        current = read()
        while True:
            start = time.monotonic()
            current = sample(current,int(time.time()),force=once)
            write_json(STATE,current,ensure_ascii=False)
            rc = show(current,detail=once)
            if once:
                return rc
            sys.stdout.flush()
            time.sleep(max(1,INTERVAL-(time.monotonic()-start)))


def service(enable):
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+',str(ROOT)), 'Недопустимый путь к проекту для systemd')
    unit = FOLDER/UNIT
    body = f"""[Unit]
Description=NetVM read-only log review
[Service]
Type=exec
ExecStart=/usr/bin/python3 -I -B -u {ROOT}/scripts/stand_watch.py
UMask=0077
NoNewPrivileges=yes
Restart=on-failure
RestartSec=30
[Install]
WantedBy=default.target
"""
    ctl = ['systemctl','--user']
    if enable and not os.path.lexists(unit):
        with os.fdopen(os.open(unit,os.O_EXCL|os.O_WRONLY|os.O_CREAT,0o600),'w') as out:
            out.write(body)
            out.flush()
            os.fsync(out.fileno())
    require(run_log.private_file(unit.lstat()) and unit.read_text()==body,'Проверьте файл службы наблюдения')
    if enable:
        sp.run([*ctl,'enable','--now',str(unit)],check=True,timeout=30)
        sp.run([*ctl,'is-active',UNIT],check=True,timeout=15)
    else:
        installed = sp.check_output([*ctl,'show','-p','FragmentPath','--value',UNIT],text=True,timeout=10)
        require(Path(installed.strip()).resolve(strict=True)==unit,'Не совпадает установленная служба наблюдения')
        sp.run([*ctl,'disable','--now',UNIT],check=True,timeout=30)
    print('[UNIT]',UNIT)


def main(args):
    parser = argparse.ArgumentParser(prog='./netvm logs watch',allow_abbrev=False,
        description='Сверять журналы хоста каждую минуту и работающих гостей раз в пять минут.')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--once',action='store_true',help='один опрос')
    mode.add_argument('--status',action='store_true',help='последний сохранённый результат')
    mode.add_argument('--enable',action='store_true',help='включить наблюдение через systemd пользователя')
    mode.add_argument('--disable',action='store_true',help='выключить службу наблюдения')
    opt = parser.parse_args(args)
    require(os.geteuid()!=0,'Запускайте наблюдатель обычным пользователем')
    prepare()
    if opt.enable or opt.disable:
        return service(opt.enable)
    if opt.status:
        data = read()
        require(data,'Опросов ещё нет')
        return show(data,detail=True)
    return watch(opt.once)


if __name__=='__main__':
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError,OSError,sp.SubprocessError) as error:
        sys.exit('[FAIL] '+str(error))
