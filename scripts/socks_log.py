"""Follow SOCKS5 CONNECT events on the pinned BSD gateway in Development."""
import argparse
from collections import OrderedDict
from contextlib import contextmanager, redirect_stdout
from datetime import datetime
import fcntl
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import select
import shlex
import struct
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

import admin_key
import development
import endpoint
import firewall_os
from gateway_nodes import PRIMARY
import parallel_profile as profiles
from parallel_platform import PLATFORMS
import socks_observer
import socks_history
from pci_audit import require
from socks_process import Processes
import ssh_access as access
import transition

OBSERVER = Path(__file__).with_name('socks_observer.py')
REPLIES = ('успех', 'ошибка сервера', 'отказ по правилам доступа или авторизации', 'сеть недоступна',
           'узел недоступен', 'соединение отклонено', 'истёк TTL',
           'команда не поддерживается', 'тип адреса не поддерживается')
FAILURES = {'listener':'Не подтверждён слушающий сокет 3proxy. Сверьте адрес, порт и состояние службы.',
            'platform':'ОС выбранного шлюза отличается от ожидаемой.',
            'capture':'Не запустилось или прервано наблюдение на LAN шлюза.',
            'libpcap':'Не удалось загрузить системную libpcap OpenBSD.',
            'filter':'tcpdump не смог разобрать фильтр SOCKS.',
            'registers':'Компилятору фильтра tcpdump не хватило регистров BPF.',
            'arguments':'Версия tcpdump не принимает параметры запуска.',
            'permission':'Гостевая ОС запретила запуск захвата tcpdump.',
            'interface':'Недоступен интерфейс LAN выбранного шлюза.',
            'bpf':'Гостевая ОС отклонила открытие BPF или установку фильтра.',
            'invalid':'tcpdump получил ошибку invalid argument.',
            'unavailable':'В гостевой ОС отсутствует утилита или файл наблюдателя.',
            'format':'Неожиданный формат пакетов на LAN шлюза.'}
EVENT_STYLE = {'CONNECT':'1;33', 'OK':'1;32', 'ERROR':'1;31', 'RESET':'1;31', 'FIN':'2'}


def label(node, system, service):
    platform = PLATFORMS[system] if system in PLATFORMS else firewall_os.SYSTEMS[system]
    return f'[{node}/{platform.name}/{service}]'


class Source(NamedTuple):
    node: str
    os: str
    service: str
    ep: endpoint.Endpoint
    uuid: str | None = None
    host_key: str | None = None

    @property
    def label(self):
        return label(self.node,self.os,self.service)


def resolve(opt):
    """Resolve the selected node from its own deployment, never via --listen."""
    primary = firewall_os.current()
    node = opt.node
    if opt.system:
        if opt.system==primary:
            node = PRIMARY
        elif primary=='freebsd':
            node = profiles.for_system(opt.system).NAME
        else:
            raise ValueError('Шлюз с выбранной ОС не настроен')
    if node==PRIMARY:
        return Source(node,primary,opt.service,endpoint.deployed())
    parallel = profiles.for_node(node)
    require(primary=='freebsd' and opt.service==parallel.node.service,f'Служба не настроена на {node}')
    parallel.check_manifest()
    try:
        profile = parallel.load()
        binding = parallel.binding(profile)
        receipt,digest = parallel.receipt(profile)
        configured,_ = firewall_os._read(parallel.DIRECTORY/'configured.json')
    except FileNotFoundError:
        raise ValueError(f'Нет завершённой настройки {node}. См. ./netvm parallel status --node {node}') from None
    require(configured==binding and digest==binding['receipt']
            and access.identity(PRIMARY)==binding['primary_uuid']
            and access.identity('sys-net')==binding['net_uuid'],
            f'Регистрация {node} расходится с текущим стендом')
    return Source(node,parallel.SYSTEM,opt.service,parallel.pair(profile),profile['uuid'],receipt['host_key'])


def compiled_filter(listeners):
    """Compile the same Ethernet filter offline. No interface is opened on Fedora."""
    header = struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,384,1)
    try:
        result = subprocess.run(['tcpdump','-ddd','-nn','-s','384','-r','-',
                                 socks_observer.expression(endpoint.HOST,listeners)],
                                input=header,capture_output=True,timeout=5,check=True)
    except FileNotFoundError:
        raise ValueError('Для журнала OpenBSD нужен tcpdump на Fedora. Выполните ./install.sh --install-tools') from None
    except subprocess.SubprocessError:
        raise ValueError('Не удалось собрать фильтр SOCKS на Fedora') from None
    rows = result.stdout.splitlines()
    require(2<=len(rows)<=513 and rows[0]==str(len(rows)-1).encode(),'Некорректный размер фильтра')
    try:
        return b''.join(struct.pack('<HBBI',*map(int,row.split())) for row in rows[1:])
    except (ValueError,struct.error):
        raise ValueError('Некорректный формат фильтра') from None


def address(value):
    try:
        ip, port = value.split(':')
        if not re.fullmatch('[0-9]{1,5}',port):
            raise ValueError
        return endpoint.validated(ip,int(port))
    except ValueError:
        raise argparse.ArgumentTypeError('Нужен IPv4:порт прокси в LAN NetVM') from None


def options(args):
    p = argparse.ArgumentParser(prog='./netvm logs', allow_abbrev=False,
        description='В Development показывает последние 30 записей 3proxy и затем новые соединения. Ctrl+C для выхода.',
        epilog='Пример ./netvm logs --node gateway-1 --service socks. Журналы запуска доступны через ./netvm logs [--failed|--dev].')
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument('--node',choices=(PRIMARY,*profiles.NODES),action='append',
                        type=lambda name:PRIMARY if name=='primary' else profiles.ALIASES.get(name,name),
                        metavar='ROLE',help='Роль шлюза или имя ВМ в libvirt')
    target.add_argument('--system',choices=tuple(dict.fromkeys((*firewall_os.SYSTEMS,*PLATFORMS))),type=str.lower,action='append',
                        help='Выбор шлюза по ОС')
    service = p.add_mutually_exclusive_group(required=True)
    service.add_argument('--service',choices=('socks',),action='append',help='Служба на выбранном узле')
    service.add_argument('--socks',dest='service',action='append_const',const='socks',help='Сокращение для --service socks')
    p.add_argument('--listen', action='append', type=address, metavar='IP:PORT',
                   help='Порт 3proxy на IP выбранной ВМ. Можно повторить. По умолчанию из её профиля.')
    p.add_argument('--seconds',type=int,help='Остановиться через указанное число секунд после готовности')
    p.add_argument('--json',action='store_true',help='По одному объекту JSON на событие')
    p.add_argument('--color',choices=('auto','always','never'),default='auto',
                   help='Подсветка событий. По умолчанию только в терминале. JSON всегда без цвета.')
    p.add_argument('--no-process',action='store_true',help='Не искать приложение на Fedora')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--history',type=int,metavar='N',help='Только последние N записей 3proxy (1–5000)')
    mode.add_argument('--summary',type=int,metavar='N',help='Сводка по последним N записям 3proxy (1–5000)')
    mode.add_argument('--live',action='store_true',help='Только новые соединения без чтения истории')
    opt = p.parse_args(args)
    for key in ('node','system','service'):
        values = getattr(opt,key)
        if values:
            if len(values)!=1:
                p.error('Выберите один узел и одну службу')
            setattr(opt,key,values[0])
    if opt.seconds is not None and not 1 <= opt.seconds <= 86400:
        p.error('Допустимо от 1 до 86400 секунд')
    if opt.listen and len(opt.listen)>8:
        p.error('До 8 слушателей на один сеанс')
    for count in (opt.history,opt.summary):
        if count is not None:
            if not 1<=count<=socks_history.MAX_ROWS:
                p.error('Размер истории от 1 до 5000 записей')
            if opt.listen or opt.seconds is not None:
                p.error('--listen и --seconds относятся только к живому наблюдению')
    return opt


def valid(row, listeners):
    # The guest is not trusted to supply arbitrary fields or terminal text.
    if not isinstance(row,dict) or row.get('event') not in ('CONNECT','OK','ERROR','FIN','RESET'):
        return False
    if row.keys() - {'event','ts','client','client_port','proxy','proxy_port','domain','ip','port',
                     'code','ms','bind','bind_port','tx_mod32','rx_mod32'}:
        return False
    for field, high in [('client_port',65535),('proxy_port',65535),('port',65535),('bind_port',65535),
                        ('ts',2**53),('code',8),('ms',2**44),('rx_mod32',2**32-1),('tx_mod32',2**32-1)]:
        if field in row and (type(row[field]) is not int or not 0<=row[field]<=high):
            return False
    if not {'client_port','proxy_port','port','ts','domain','ip'}<=row.keys() or not row['client_port']:
        return False
    if row.get('client') != endpoint.HOST or (row.get('proxy'),row['proxy_port']) not in listeners:
        return False
    if row['domain'] is not None and (not isinstance(row['domain'],str) or
            not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,253}',row['domain'])):
        return False
    for key in ('ip','bind'):
        if row.get(key) is not None:
            value = row[key]
            if not isinstance(value,str) or not re.fullmatch('[a-fA-F0-9:.]{1,45}',value):
                return False
            try:
                ip_address(value)
            except ValueError:
                return False
    if not (row['domain'] or row['ip']):
        return False
    event, code = row['event'], row.get('code')
    if (event=='CONNECT') != ('ms' not in row):
        return False
    if event=='CONNECT' and (code is not None or (row['domain'] and row['ip'])):
        return False
    if (event=='OK' and code!=0) or (event=='ERROR' and not code):
        return False
    if ('bind' in row) != (code==0) or ('bind_port' in row) != (code==0):
        return False
    if code==0 and not row['bind']:
        return False
    if 'tx_mod32' in row or 'rx_mod32' in row:
        return event=='FIN' and code==0 and {'tx_mod32','rx_mod32'}<=row.keys()
    return True


def use_color(mode):
    if mode != 'auto':
        return mode == 'always'
    return sys.stdout.isatty() and not os.getenv('NO_COLOR') and os.getenv('TERM') != 'dumb'


def render(row, color=False):
    # 3proxy may also defer rejecting invalid credentials until CONNECT.
    blocked = row['event']=='ERROR' and row.get('code')==2

    def paint(style, text):
        return f'\033[{style}m{text}\033[0m' if color and not blocked else text

    moment = datetime.fromtimestamp(row['ts']/1e6).strftime('%H:%M:%S.%f')[:-3]
    event = 'BLOCKED' if blocked else row['event']
    app = paint('35',f"{row['app']}[{row['pid']}]") if 'app' in row else paint('2','?')
    parts = [paint('2',moment), paint(EVENT_STYLE[row['event']],f'{event:7}'), app,
             paint('2',f"{row['client']}:{row['client_port']}"), '→',
             f"SOCKS {row['proxy']}:{row['proxy_port']}", '→']
    if 'node' in row:
        parts.insert(1,paint('36',label(row['node'],row['os'],row['service'])))
    if row['domain']:
        parts.append(paint('1;36',f"{row['domain']}:{row['port']}"))
        parts.append('→' if row['ip'] else paint('2','(IP ?)'))
    if row['ip']:
        ip = row['ip']
        if ':' in ip:
            ip = f'[{ip}]'
        parts.append(paint('1',f"{ip}:{row['port']}"))
    if 'bind' in row:
        bind = row['bind']
        if ':' in bind:
            bind = f'[{bind}]'
        parts.append(paint('2',f"выход={bind}:{row['bind_port']}"))
    if 'code' in row:
        parts.append(paint('31' if row['code'] else '2',f"REP={row['code']:02x}"))
        if row['code']:
            parts.append(paint('1;31',REPLIES[row['code']]))
    elif event in ('FIN','RESET'):
        parts.append(paint('1;33','ответ SOCKS не зафиксирован'))
    if 'ms' in row:
        parts.append(f"{row['ms']} мс")
    if 'tx_mod32' in row and 'rx_mod32' in row:
        parts.append(f"↑{row['tx_mod32']} ↓{row['rx_mod32']} Б (mod 2³²)")
    line = ' '.join(parts)
    return f'\033[1;31m{line}\033[0m' if color and blocked else line


def follow(proc, listeners, opt, source):
    apps = OrderedDict()
    color = not opt.json and use_color(opt.color)
    processes = None if opt.no_process else Processes()
    buf = bytearray()
    ready = False
    end = time.monotonic()+20
    while True:
        wait = end-time.monotonic() if end is not None else None
        if wait is not None and wait <= 0:
            require(ready,f'Истекло время запуска наблюдателя на {source.node}')
            return
        if not select.select([proc.stdout],[],[],wait)[0]:
            continue
        chunk = os.read(proc.stdout.fileno(),65536)
        require(chunk,f'Поток остановлен. Проверьте SSH и наблюдатель на {source.node}.')
        buf.extend(chunk)
        while b'\n' in buf:
            line, _, buf = buf.partition(b'\n')
            require(len(line)<=1024,'Слишком длинная строка наблюдателя')
            try:
                row = json.loads(line,object_pairs_hook=endpoint.unique_fields)
            except (ValueError,RecursionError):
                raise ValueError('Некорректный ответ наблюдателя') from None
            if isinstance(row,dict) and row.get('event')=='FAIL' and isinstance(row.get('reason'),str):
                raise ValueError(FAILURES.get(row.get('reason'),f'Ошибка наблюдения на {source.node} или проверки сокетов'))
            if not ready:
                require(row=={'event':'READY'},f'Нет подтверждения запуска наблюдателя на {source.node}')
                print(source.label,'Слежение за новыми CONNECT. Ctrl+C для выхода.', file=sys.stderr,flush=True)
                ready = True
                end = time.monotonic()+opt.seconds if opt.seconds else None
                continue
            require(valid(row,listeners),'Отклонены некорректные данные наблюдателя')
            # Only the local, pinned selection may label a connection.
            row.update(node=source.node,os=source.os,service=source.service)
            key = row['client'],row['client_port'],row['proxy'],row['proxy_port']
            if processes and row['event']=='CONNECT':
                apps[key] = processes.lookup(*key)
                apps.move_to_end(key)
                if len(apps)>4096:
                    apps.popitem(last=False)
            if apps.get(key):
                row['app'],row['pid'] = apps[key]
            if row['event'] in ('FIN','RESET'):
                apps.pop(key,None)
            print(json.dumps(row,separators=(',',':')) if opt.json else render(row,color), flush=True)
        require(len(buf)<=1024,'Слишком длинная строка наблюдателя')


def check_access(action):
    task = ('Восстанавливаю доступ к пустому файлу блокировки' if action=='--prepare-lock'
            else 'Проверяю отметки восстановления в закрытом каталоге')
    print(f'[STEP] {task} через sudo. Наблюдатель работает от вашего пользователя.',
          file=sys.stderr,flush=True)
    try:
        development.privileged(action,noninteractive=not sys.stdin.isatty())
    except subprocess.CalledProcessError:
        raise ValueError('Не подтверждён доступ в Development. Проверьте сообщение выше. '
                         'Если sudo требует пароль, повторите команду в терминале.') from None


@contextmanager
def viewer_lock():
    try:
        stream = development.LOCK.open('rb')
    except (FileNotFoundError,PermissionError):
        # Older status checks left a root-only lock. Only the small helper
        # runs as root. Reopen as the caller and take the normal lock below.
        check_access('--prepare-lock')
        stream = development.LOCK.open('rb')
    with stream as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Идёт переключение сети. Дождитесь его завершения.') from None
        try:
            development.check_markers()
        except PermissionError:
            # A completed recovery can leave its protected directory in /run.
            check_access('--check-markers')
        yield


def netbsd_observer(listeners):
    """Read exactly the Lua source from SSH, then reserve stdin for shutdown."""
    endpoints = ','.join(f'["{ip}:{port}"]=true' for ip,port in listeners)
    capture = shlex.join(['/usr/sbin/tcpdump','-p','-nn','-i','vioif0','--immediate-mode','-U',
                          '-s','384','-w','-',socks_observer.expression(endpoint.HOST,listeners)])
    source = (f'local client="{endpoint.HOST}"\nlocal listeners={{{endpoints}}}\n'
              f'local capture=[=[{capture}]=]\n'.encode()
              + OBSERVER.with_name('netbsd_socks_observer.lua').read_bytes())
    # Keep both the SSH command and lua -e small, even with eight listeners.
    launcher = (f'local s=assert(io.read({len(source)})); assert(#s=={len(source)}); '
                'assert(load(s,"observer","t"))()')
    command = f'''test "$(uname -s)" = NetBSD || exit 1
test -x /usr/bin/lua && test -x /usr/bin/sockstat && test -x /usr/sbin/tcpdump || exit 1
exec /usr/bin/lua -E -e {shlex.quote(launcher)}'''
    return shlex.join(['/bin/sh','-c',command]),source


def observer_command(target,listeners):
    if target.os=='netbsd':
        return netbsd_observer(listeners)
    source = OBSERVER.read_bytes()
    launcher = f'import sys;exec(compile(sys.stdin.buffer.read({len(source)}),"<observer>","exec"))'
    if target.os=='openbsd':
        # A separate, length-prefixed binary record follows the Python source.
        program = compiled_filter(listeners)
        source += struct.pack('<H',len(program))+program
    command = shlex.join(['/usr/local/bin/python3','-I','-B','-u','-c',launcher,target.os,endpoint.HOST,
                          *(f'{ip}:{port}' for ip,port in listeners)])
    return command,source


@contextmanager
def connection(opt,target):
    """Use the same pinned SSH identity for reading logs and configuring the service."""
    with tempfile.TemporaryDirectory() as tmp:
        ep = target.ep
        transition.check_proxy_route(ep)
        with redirect_stdout(sys.stderr):
            uuid, _, line = access.pinned(target.node,ep.ip)
            require(line,f'Нужен ранее подтверждённый ключ SSH {target.node}')
            if target.uuid is not None:
                require(uuid==target.uuid and line==f'{ep.ip} {target.host_key}',
                        f'UUID или ключ SSH {target.node} отличается от записи сборки')
            pub = admin_key.prepare()
        pin = Path(tmp)/'known_hosts'
        with pin.open('x') as out:
            pin.chmod(0o600)
            out.write(line+'\n')
        config = Path(tmp)/'ssh.conf'
        access.configure(config,pin,None,ep.ip)
        with admin_key.usable(pub):
            require(access.identity(target.node)==uuid and resolve(opt)==target,
                    'Изменились UUID, ОС или адрес шлюза')
            transition.check_proxy_route(ep)
            yield ['ssh','-T','-F',str(config),'-S','none','-o','ClearAllForwardings=yes',
                   '-o','ForwardAgent=no',ep.ip]


def start(opt):
    with viewer_lock():
        target = resolve(opt)
        listeners = list(dict.fromkeys(opt.listen or [target.ep]))
        require(all(item.ip==target.ep.ip for item in listeners),
                f'Для {target.node} используйте --listen с IP {target.ep.ip}. Другой шлюз выбирается через --node.')
        print(target.label,', '.join(f'{ip}:{port}' for ip,port in listeners),file=sys.stderr)
        with connection(opt,target) as ssh:
            if opt.history or opt.summary:
                return socks_history.display(ssh,target,opt)
            if not (opt.live or opt.listen):
                try:
                    socks_history.display(ssh,target,opt)
                except (ValueError,subprocess.TimeoutExpired) as error:
                    print('[GAP] История недоступна.',error,file=sys.stderr)
            command,source = observer_command(target,listeners)
            with subprocess.Popen([*ssh,command],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(source)
                    proc.stdin.flush()
                    follow(proc,listeners,opt,target)
                finally:
                    proc.stdin.close()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                        print('[WARN] Нет подтверждения остановки наблюдателя',file=sys.stderr)


if __name__=='__main__':
    try:
        start(options(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
