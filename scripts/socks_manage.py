"""Compare the deployed SOCKS services and apply just the common logging block."""
import argparse
from contextlib import nullcontext
import io
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import time
from types import SimpleNamespace

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

import development
import firewall_os
import gateway_nodes as nodes
import gateway_service as service
from pci_audit import require
import service_state
import socks_history
import socks_inventory
import socks_log
import transition

SCRIPTS = Path(__file__).resolve().parent
TITLES = {'current':'совпадает','legacy':'нет блока журнала','drift':'отличается от профиля'}


def options(args):
    p = argparse.ArgumentParser(prog='./netvm socks',allow_abbrev=False)
    actions = p.add_subparsers(dest='action',required=True)
    for action in ('status','logging'):
        cmd = actions.add_parser(action,allow_abbrev=False)
        pick = cmd.add_mutually_exclusive_group(required=True)
        pick.add_argument('--all',action='store_true',help='Все шлюзы SOCKS стенда')
        pick.add_argument('--node',type=lambda x: nodes.PRIMARY if x=='primary' else nodes.ALIASES.get(x,x),
                          choices=(nodes.PRIMARY,*nodes.ALIASES.values()),metavar='ROLE')
        if action=='logging':
            mode = cmd.add_mutually_exclusive_group(required=True)
            mode.add_argument('--check',action='store_true',help='Проверить все выбранные узлы без перезапуска')
            mode.add_argument('--apply',action='store_true',help='Добавить журнал и перезапустить только изменённые 3proxy')
        else:
            cmd.add_argument('--plan',action='store_true',help='Ожидаемые версии по профилям без обращения к ВМ')
    return p.parse_args(args)


def selected(opt):
    primary = firewall_os.current()
    systems = {nodes.PRIMARY:primary}
    if primary=='freebsd':
        systems.update((n.name,n.system) for n in nodes.ADDITIONAL if n.service=='socks')
    if opt.node:
        require(opt.node in systems,'Выбранная роль не входит в эту конфигурацию')
        return {opt.node:systems[opt.node]}
    return systems


def bundle():
    # Build exactly once for the complete batch. Never stage the credential-bearing config here.
    worker = SCRIPTS/'socks_log_upgrade.sh'
    require(worker.resolve(strict=True)==worker,'Проверьте сценарий обновления 3proxy')
    files = {'socks_log_dir.sh':service.socks_log_dir(),'socks_log_upgrade.sh':worker.read_bytes(),
             'socks_listener.sh':socks_inventory.listener_script(),'logging.conf':socks_inventory.logging_block()}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as tar:
        for name,content in files.items():
            entry = tarfile.TarInfo(name)
            entry.size,entry.mode = len(content),0o600
            tar.addfile(entry,io.BytesIO(content))
    return buf.getvalue()


def upgrade(ssh,target,payload,apply):
    args = [target.os,target.ep.ip,str(target.ep.port)]
    if not apply:
        args.append('--check')
    script = """set -eu
umask 077
export PATH=/bin:/sbin:/usr/bin:/usr/sbin LC_ALL=C
dir=$(mktemp -d /root/netvm-logging.XXXXXXXXXX)
cd "$dir"
tar -xf -
printf '%s\\n' "$dir"
rc=0
sh socks_log_upgrade.sh """+shlex.join(args)+""" </dev/null || rc=$?
rm -f socks_log_upgrade.sh socks_log_dir.sh socks_listener.sh logging.conf
if test ! -f old-3proxy.cfg; then rmdir "$dir"; fi
exit "$rc"
"""
    # Avoid a multiline remote command: a BSD login shell can be csh.
    command = shlex.join(['/bin/sh','-c','; '.join(script.strip().splitlines())])
    rc,data = socks_history.remote(ssh,command,payload,256,timeout=100)
    reply = re.fullmatch(rb'(/root/netvm-logging\.[a-zA-Z0-9]{10})\n([A-Z_]+)\n',data)
    require(reply is not None,'Нет подтверждения результата от узла. Повторите проверку статуса.')
    directory,code = (x.decode('ascii') for x in reply.groups())
    if apply and code!='UNCHANGED':
        print(f'[INFO] {target.node} Каталог операции на узле {directory}')
    require(code!='ROLLED_BACK','Запуск не удался. Прежняя конфигурация и служба восстановлены.')
    require(rc==0 and code in ('UNCHANGED','APPLIED' if apply else 'READY'),
            'Узел не подтвердил состояние 3proxy. Проверьте владельца, права, конфигурацию и слушатель.')
    return code


def matches(state,system):
    release = service.expected_release(system)
    return (state.running and state.version==service.expected_version(system)
            and state.release.split('-')[0]==release)


def show(target,state):
    release = service.expected_release(target.os)
    version = service.expected_version(target.os)
    print(f'{nodes.ROLES[target.node]}  {target.node}  {target.os} {state.release} (профиль {release})  '
          f'3proxy {state.version} (профиль {version})  {target.ep.ip}:{target.ep.port}  '
          f'слушатель 3proxy {"подтверждён" if state.running else "не подтверждён"}  3proxy.cfg {TITLES[state.configuration]}')


def verify(ssh,target):
    # A previous success in an old file cannot satisfy the post-change test.
    before = socks_history.read(ssh,target,100)
    require(before is not None,'Нет журнала 3proxy после применения')
    transition.probe(target.ep)
    for delay in (.3,.7,1,2):
        time.sleep(delay)
        rows = socks_history.read(ssh,target,100) or []
        if any(r['action']=='CONNECT' and r['client']==socks_log.endpoint.HOST and
               r['port']==443 and r['result']==0 and r not in before for r in rows):
            print(f'[OK] {target.node} HTTPS и новая запись CONNECT подтверждены.')
            return
    raise ValueError('HTTPS доступен, но новая запись CONNECT не подтверждена')


def run(opt):
    systems = selected(opt)
    if getattr(opt,'plan',False):
        for name,system in systems.items():
            print(f'{nodes.ROLES[name]}  {name}  {system} {service.expected_release(system)}  '
                  f'3proxy {service.expected_version(system)}')
        print('Профиль services/socks/profile.json, шаблон services/socks/3proxy.cfg.j2')
        return
    apply = getattr(opt,'apply',False)
    payload = bundle() if opt.action=='logging' else None
    require(os.geteuid()!=0,'Запускайте от обычного пользователя')
    with (development.development() if apply else socks_log.viewer_lock()), \
            (service_state.setup_lock() if apply else nullcontext()):
        checks = []
        errors = []
        for name,system in systems.items():
            try:
                selection = SimpleNamespace(node=name,system=None,service='socks')
                target = socks_log.resolve(selection)
                require(target.os==system,'Сменилась ОС узла')
                with socks_log.connection(selection,target) as ssh:
                    state = socks_inventory.inspect(ssh,target)
                    show(target,state)
                    require(state.running,'Не подтверждён слушатель 3proxy с ожидаемыми владельцем, PID и адресом')
                    require(matches(state,system),'Версия ОС или 3proxy расходится с профилем')
                    if not payload:
                        require(state.configuration=='current','Конфигурация расходится с профилем')
                        continue
                    require(state.configuration in ('legacy','current'),'Обнаружены посторонние изменения конфигурации')
                    code = upgrade(ssh,target,payload,False)
                    require((code=='READY')==(state.configuration=='legacy'),'Состояние изменилось во время проверки')
                    print(f'[OK] {name} '+('готов к обновлению' if code=='READY' else 'журнал уже включён'))
                    checks.append((selection,target,state))
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
                errors.append(name)
                print(f'[FAIL] {name} {error}',file=sys.stderr)
        require(not errors,'Проверка не пройдена. Изменений нет. Узлы '+', '.join(errors))
        if not apply:
            return
        for selection,target,previous in checks:
            print(f'[STEP] {target.node} Проверка и применение журнала')
            with socks_log.connection(selection,target) as ssh:
                state = socks_inventory.inspect(ssh,target)
                require(state==previous,'Состояние изменилось после проверки. Повторите сверку.')
                if state.configuration!='current':
                    upgrade(ssh,target,payload,True)
                    state = socks_inventory.inspect(ssh,target)
                    require(matches(state,target.os) and state.configuration=='current',
                            'Конфигурация или процесс после обновления не подтверждены')
                verify(ssh,target)


if __name__=='__main__':
    try:
        run(options(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
