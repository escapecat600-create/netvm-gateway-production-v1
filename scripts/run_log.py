"""Private per-run trace. Never record argv, stdin, environment or guest consoles."""
from collections import deque
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT/'build/logs'
LIMIT = 4*1024*1024
FOOTER = 64*1024
REPORTS = {'--'+name+'-freebsd':name for name in ('review','backup','replace','verify','explain')}
REPORTS['--trace-freebsd-boot'] = 'trace'
REPORTS['--verify-firewall'] = 'verify'
STAGES = ('[STEP]', '[SETUP]', '[PCI]', '[WIFI]', '[LAB]')
LOG_NAME = re.compile(r'[0-9]{8}T[0-9]{6}Z-[a-z0-9_]{8}\.log')
DEV_BEGIN = re.compile(
    rb'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:\+00:00|Z)) \+\d+(?:\.\d+)?s '
    rb'BEGIN install\.sh --dev(?: (?:phase=cli|debug=(?:True|False)|pid=\d+|stdin_tty=(?:True|False)|boot=[0-9a-f]{12}))*\n')
# These commands may display a plan, raw cloud-init, package scripts or a console.
PRIVATE = {'--apply-infra','--replace-freebsd','--diagnose-freebsd','--diagnose-firewall','--install-tools',
           '--apply-host','--review-freebsd','--explain-freebsd','--backup-freebsd'}
SECRET = re.compile(r'(?i)password|passwd|passphrase|psk|ssid|парол|секрет|wpa_pass|secret|token|authorization|cookie|'
                    r'private.key|ssh-(rsa|ed25519)\s|user.data|authorized.keys|://[^/\s]*@|'
                    r'\b(?:key|credential|pin)\s*[:=]|[?&]\w+=')
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')

# Only decorate known labels on the terminal copy. The journal and the
# subprocesses (including those exchanging data over pipes) see original bytes.
LABELS = {
    '1;32': ('[OK]', '[ OK ]', 'OK:', 'ok:', '[WIFI] wlan0 connected'),
    '1;31': ('[FAIL]', '[ERROR]', '[НЕТ]', 'ERROR!', 'fatal:', 'failed:', 'Preflight: FAIL',
             '[WIFI] wlan0 auth timed out', '[WIFI] wlan0 assoc timed out',
             '[WIFI] wlan0 failed to connect'),
    '1;33': ('[WARN]', '[WARNING]:', '[WAIT]', '[PCI]', 'Подтвердить?', 'changed:', '[WIFI] wlan0 disconnected'),
    '1;36': ('[STEP]', '[SETUP]', '[DEV]', '[LAB]', '[TEST]', 'TASK', 'PLAY RECAP', 'PLAY'),
    '1;35': ('[WIFI]', '[SOCKS]', '[SSH]', '[HOST]', '[NIC]', '[ARP]'),
    '36': ('[INFO]', '[LOG]', '[ISO]', '[DISK]', '[BOOT]', '[PLAN]', '[DRIFT]'),
    '2': ('[SKIP]', 'skipping:'),
}
COLORS = {key.encode():code.encode() for code,keys in LABELS.items() for key in keys}
PREFIX = re.compile(rb'^(?:' + b'|'.join(map(re.escape, COLORS)) + rb'|\[\d+/\d+\])(?=\s|$)',re.M)


def use_color(stream):
    mode = os.getenv('NETVM_COLOR')
    if mode in ('always','never'):
        return mode == 'always'
    return stream.isatty() and not os.getenv('NO_COLOR') and os.getenv('TERM') != 'dumb'


def highlight(chunk, continued=False):
    def replace(match):
        if continued and match.start()==0:
            return match[0]
        style = COLORS.get(match[0], b'1;36')  # numbered steps
        return b'\033[' + style + b'm' + match[0] + b'\033[0m'
    return PREFIX.sub(replace,chunk)


def display(message, *, file=None, summary=False):
    stream = sys.stdout if file is None else file
    if use_color(stream):
        head = ''
        if summary:
            fields = message.split(' ',3)
            if len(fields)==4:
                date, elapsed, event, message = fields
                head = f'\033[2m{date} {elapsed}\033[0m '
                if event in ('RESULT','END'):
                    style = 32 if message.split(' ',1)[0]=='rc=0' else 31
                    event = f'\033[1;{style}m{event}\033[0m'
                head += event+' '
        message = head + os.fsdecode(highlight(os.fsencode(message)))
    print(message,file=stream,flush=True)


def clean(line):
    line = ''.join(c for c in ANSI.sub('',line) if c.isprintable())
    # Translate only these complete diagnostics. A prompt or any extra text
    # must still go through the ordinary secret filter below.
    if line == 'sudo: timed out reading password':
        return '[FAIL] sudo не дождался ввода в терминале. Время истекло.'
    if line == 'sudo: a password is required':
        return '[WARN] sudo требует подтверждения в терминале.'
    if SECRET.search(line) or re.fullmatch(r'[A-Za-z0-9+/=]{40,}',line.strip()):
        return '[скрыта чувствительная строка]'
    line = re.sub(r'(?i)\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b','<uuid>',line)
    line = re.sub(r'(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])','<id>',line)
    line = re.sub(r'(?i)\b(?:[\da-f]{2}:){5}[\da-f]{2}\b','<mac>',line)
    return line.replace(str(Path.home())+'/', '~/')[:2048]


def stage_label(msg):
    if msg.startswith(STAGES):
        return msg
    if msg.startswith(('TASK [freebsd_gateway : ','TASK [openbsd_socks : ')) and msg.rstrip(' *').endswith(']'):
        return msg.rstrip(' *')
    return ''


def boot_tag():
    try:
        boot = Path('/proc/sys/kernel/random/boot_id').read_bytes().strip()
    except OSError:
        return ''
    return hashlib.sha256(boot).hexdigest()[:12] if boot else ''


def unfinished(header):
    recorded = re.search(r' boot=([0-9a-f]{12})$',header)
    current = boot_tag()
    if recorded and current:
        if recorded[1]!=current:
            return 'Нет конечной записи. Журнал относится к другой загрузке системы.'
    else:
        try:
            started = datetime.fromisoformat(header.split(' ',1)[0])
            with Path('/proc/stat').open() as stream:
                boot = next(int(line.split()[1]) for line in stream if line.startswith('btime '))
            if started.tzinfo and started.timestamp()<boot:
                return 'Нет конечной записи. По времени начала журнал относится к одной из прошлых загрузок.'
        except (OSError,ValueError,OverflowError,IndexError,StopIteration):
            pass
    return 'Нет конечной записи. Команда ещё выполняется либо была прервана.'


class Journal:
    def __init__(self, directory):
        self.started = time.monotonic()
        self.lock = threading.Lock()
        self.size = 0
        self.disabled = False
        self.truncated = False
        self.tail = deque(maxlen=10)
        self.last_error = ''
        self.error_stage = ''
        self.stage = ''
        self.stage_time = self.started
        self.last_notice = self.started
        self.waiting_for_task = False
        for path in (directory.parent, directory):
            path.mkdir(mode=0o700, exist_ok=True)
            if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o022:
                raise OSError('Unsafe log directory')
        if directory.stat().st_mode & 0o077:
            raise OSError('Expected private logs directory (0700)')
        prefix = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')
        fd, name = tempfile.mkstemp(prefix=prefix,suffix='.log',dir=directory)
        self.path = Path(name)
        self.stream = os.fdopen(fd,'wb',buffering=0)
        try:
            self.point('latest.log')
        except OSError:
            self.stream.close()
            raise

    def point(self, name):
        pointer = self.path.with_suffix('.link')
        pointer.symlink_to(self.path.name)
        pointer.replace(self.path.parent/name)
        directory = os.open(self.path.parent,os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def begin(self, name, action, details):
        boot = boot_tag()
        self.write('BEGIN',f'{name} {action} {details}' + (f' boot={boot}' if boot else ''))
        if name=='install.sh' and action=='--dev' and not self.disabled:
            try:
                self.point('latest-dev.log')
            except OSError as exc:
                display(f'[WARN] latest-dev.log: {exc}',file=sys.stderr)

    def task_progress(self):
        with self.lock:
            now = time.monotonic()
            if not self.waiting_for_task or now < max(self.stage_time,self.last_notice)+60:
                return
            self.last_notice = now
            elapsed = round(now-self.stage_time)
        try:
            display(f'[INFO] Ansible ожидает завершения задачи sys-firewall, прошло {elapsed} с.',file=sys.stderr)
        except OSError as exc:
            self.write('WARN',f'Уведомление в терминале недоступно (errno={exc.errno})')

    def write(self, event, msg):
        with self.lock:
            if self.disabled or self.stream.closed:
                return
            checkpoint = event in ('BEGIN','END')
            if event in ('OUT','ERR'):
                stage = stage_label(msg)
                checkpoint = bool(stage) or msg.startswith(('[FAIL]', '[ERROR]'))
                if stage:
                    self.stage, self.stage_time = stage[:240], time.monotonic()
                    self.waiting_for_task = stage.startswith(('TASK [freebsd_gateway : ','TASK [openbsd_socks : '))
                elif msg.startswith('PLAY RECAP '):
                    # Preserve the last task for failed plays, but never talk
                    # over a subsequent prompt on the controlling terminal.
                    self.waiting_for_task = False
                if msg.startswith(('[FAIL]', '[ERROR]')):
                    self.last_error = msg[:512]
                    self.error_stage = self.stage
            if event == 'RUNNING' and self.stage:
                msg += f' stage_seconds={time.monotonic()-self.stage_time:.1f} {self.stage}'
            now = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
            entry = f'{now} +{time.monotonic()-self.started:.3f}s {event} {msg}\n'.encode('utf-8','replace')
            try:
                # Preserve the last errors and final state even for a noisy build.
                if self.truncated and event in ('OUT','ERR','RUNNING'):
                    if msg and event != 'RUNNING':
                        self.tail.append(entry)
                    return
                if self.size >= LIMIT+FOOTER and event not in ('END','DIFF','REPORT','RESULT'):
                    return
                if event == 'RESULT' and self.tail:
                    self.stream.write(b'[TAIL]\n'+b''.join(self.tail))
                self.stream.write(entry)
                if checkpoint:
                    os.fsync(self.stream.fileno())
                if not self.truncated and self.size+len(entry) >= LIMIT:
                    self.truncated = True
                    self.stream.write(b'[LIMIT] Output truncated at 4 MiB\n')
                self.size += len(entry)
            except OSError as exc:
                self.disabled = True
                display(f'[WARN] Журнал недоступен: {exc}',file=sys.stderr)

    def finish(self, rc):
        label = self.error_stage if rc and self.last_error else self.stage
        stage = f' {label}' if label else ''
        reason = f' {self.last_error}' if rc and self.last_error else ''
        self.write('RESULT',f'rc={rc}{stage}{reason}')
        self.write('END',f'rc={rc}')
        self.stream.close()
        if rc:
            try:
                self.point('last-failed.log')
            except OSError as exc:
                display(f'[WARN] last-failed.log: {exc}',file=sys.stderr)


def rejected(script, action, reason, rc):
    """CLI parsing precedes the journal. Only callers' fixed categories are safe here."""
    try:
        log = Journal(LOGS)
    except OSError as exc:
        display(f'[WARN] Журнал недоступен: {exc}',file=sys.stderr)
        return
    display(f'[LOG] {log.path}',file=sys.stderr)
    name = script.name if script.name in ('install.sh','configure_gateway.sh') else 'other'
    if action not in ('--setup','--setup-wifi','--dev','--wifi','--plan-infra','--review-infra','configure'):
        action = 'other'
    log.begin(name,action,'phase=cli')
    log.write('ERR',f'[FAIL] {clean(reason)}')
    log.finish(rc)


def private_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid()
            and not info.st_mode & 0o077 and info.st_nlink==1)


def read_journal(directory, name, dev=False, header_only=False):
    if not LOG_NAME.fullmatch(name):
        raise ValueError('Недопустимая ссылка на журнал')
    original = os.stat(name,dir_fd=directory,follow_symlinks=False)
    if not private_file(original):
        raise ValueError('Проверьте владельца, тип и права журнала')
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd,'rb') as stream:
        info = os.fstat(fd)
        if not os.path.samestat(original,info) or not private_file(info):
            raise ValueError('Проверьте владельца, тип и права журнала')
        if dev:
            match = DEV_BEGIN.fullmatch(stream.readline(512))
            if not match:
                raise ValueError('Не подтверждён заголовок install.sh --dev')
            started = datetime.fromisoformat(match[1].decode('ascii'))
            if header_only:
                return started
            stream.seek(0)
        return stream.read(LIMIT+4*FOOTER).decode(errors='replace').splitlines()


def previous_dev(directory):
    """Find pre-index runs by their BEGIN time. Never repair pointers while viewing."""
    newest = None
    for name in os.listdir(directory):
        if not LOG_NAME.fullmatch(name):
            continue
        try:
            started = read_journal(directory,name,dev=True,header_only=True)
        except (FileNotFoundError,ValueError):
            continue  # Disappeared, unsafe, or not a development journal.
        if newest is None or (started,name)>newest:
            newest = (started,name)
    if newest is None:
        raise ValueError('Журнал install.sh --dev не найден')
    return newest[1]


def show_logs(args):
    """Read an existing journal without starting a new run or following arbitrary links."""
    if args not in ([], ['--failed'], ['--dev']):
        print('Использование: ./netvm logs [--failed|--dev]',file=sys.stderr)
        return 2
    dev = args==['--dev']
    pointer = 'latest-dev.log' if dev else 'last-failed.log' if args else 'latest.log'
    try:
        if LOGS.resolve(strict=True)!=LOGS:
            raise ValueError('Проверьте путь build/logs')
        directory = os.open(LOGS,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid!=os.getuid() or info.st_mode & 0o077:
                raise ValueError('Проверьте владельца и права build/logs')
            try:
                name = os.readlink(pointer,dir_fd=directory)
            except FileNotFoundError:
                if not dev:
                    raise
                name = previous_dev(directory)
            lines = read_journal(directory,name,dev=dev)
        finally:
            os.close(directory)
    except (OSError,ValueError) as exc:
        display(f'[FAIL] Журнал {pointer} недоступен. {exc}',file=sys.stderr)
        return 1
    display(f'[LOG] {LOGS/name}')
    origin = re.search(r'\bboot=([0-9a-f]{12})\b',lines[0] if lines else '')
    current = boot_tag()
    if origin and current and origin[1]!=current:
        display('[INFO] Журнал относится к другой загрузке хоста. Текущее состояние узлов не проверялось.')
    selected, recent = [], deque(maxlen=5)
    running = None
    last_wait = None
    for i,line in enumerate(lines):
        fields = line.split(' ',3)
        if len(fields)!=4:
            continue
        _, _, event, msg = fields
        if event=='RUNNING':
            running = i
            continue
        if event in ('OUT','ERR'):
            if msg:
                recent.append(i)
            if msg.startswith('[WAIT] '):
                last_wait = i
                continue
            label = stage_label(msg)
            if label:
                lines[i] = ' '.join([*fields[:3],label])
            elif not msg.startswith(('[FAIL]','[WARN]','[ERROR]','[OK]','OK: Development,','OK: Blind Host,',
                                     '[BOOT] sys-openbsd — ','[OPENBSD] ','[NODE] ','[DNS] ')):
                continue
        elif event not in ('BEGIN','NOTICE','REPORT','ERROR','WARN','DIFF','RESULT','END'):
            continue
        selected.append(i)
    finished = bool(lines and re.fullmatch(r'\S+ \S+ END rc=-?\d+',lines[-1]))
    summary = selected[:1]+selected[1:][-24:]
    if last_wait is not None:
        summary.append(last_wait)
    if not finished and running is not None:
        summary.append(running)
    if not finished or (' END rc=0' not in lines[-1] and not any('[FAIL]' in lines[i] for i in summary)):
        summary.extend(recent)
    for i in sorted(set(summary)):
        display(clean(lines[i]),summary=True)
    if not finished:
        display('[INFO] '+unfinished(lines[0] if lines else ''))
    return 0


def text_file(path):
    try:
        return path.read_text().strip()
    except OSError as exc:
        return f'unavailable({exc.errno})'


def link_name(path):
    return path.resolve().name if path.is_symlink() else 'unbound'


def snapshot(log, phase):
    observations = []
    issues = []
    def info(msg):
        msg = clean(msg)
        log.write(phase, msg)
        observations.append(msg)
    if not os.access('/dev/kvm',os.R_OK|os.W_OK):
        issues.append('Нет доступа к KVM в текущем окружении')
    info(f'OS={platform.system()} kernel={platform.release()} arch={platform.machine()} cpu={os.cpu_count()} '
         f'KVM_RW={os.access("/dev/kvm",os.R_OK|os.W_OK)} free_MiB={shutil.disk_usage(ROOT).free//2**20}')
    for row in text_file(Path('/etc/os-release')).splitlines():
        if row.startswith('PRETTY_NAME='):
            info(row)
    for row in text_file(Path('/proc/meminfo')).splitlines():
        if row.startswith(('MemAvailable:', 'SwapFree:')):
            info(row)
    for name in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled',
                 '/run/netvm-transition/pending','/run/netvm-transition/restore'):
        try:
            Path(name).stat()
            state = 'present'
        except FileNotFoundError:
            state = 'absent'
        except OSError as exc:
            state = f'unavailable({exc.errno})'
        info(f'{name}={state}')
    # Report the presence of operational files, never their contents or hashes.
    for name in ('infra/terraform.tfstate','infra/terraform.tfstate.backup',
                 'infra/.terraform.tfstate.lock.info','infra/netvm-endpoint.auto.tfvars.json',
                 'infra/netvm-firewall.auto.tfvars.json','infra/netvm-openbsd.json',
                 'infra/.netvm-state-openbsd-pending.json',
                 'infra/.netvm-socks-enabled','ansible/inventory.yml','build/freebsd-power.json'):
        try:
            metadata = (ROOT/name).lstat()
            state = 'regular' if stat.S_ISREG(metadata.st_mode) else 'unexpected_type'
        except FileNotFoundError:
            state = 'absent'
        except OSError as exc:
            state = f'unavailable({exc.errno})'
        info(f'file={name} state={state}')
    # Do not activate libvirt sockets, request sudo or contact a guest for a snapshot.
    for name in ('sys-firewall', 'sys-net'):
        pid = text_file(Path('/run/libvirt/qemu')/(name+'.pid'))
        if not pid.isdecimal():
            issues.append(f'{name}: PID гостя не подтверждён')
        info(f'VM={name} runtime_pid={pid if pid.isdecimal() else "unconfirmed"}')
    for name in ('netvm-isolated','netvm-wan'):
        info(f'network={name} runtime_xml={(Path("/run/libvirt/network")/(name+".xml")).exists()}')
    for name in ('kvm','kvm_intel','kvm_amd','vfio_pci','xhci_pci','tun','bridge'):
        info(f'module={name} loaded={Path("/sys/module",name).is_dir()}')
    selected = text_file(ROOT/'build/sys-net-selected')
    if re.fullmatch('[a-f0-9]{64}',selected):
        adapter = ROOT/'build/sys-net-stages'/selected/'adapter.info'
        if adapter.is_file() and not adapter.is_symlink() and adapter.stat().st_size < 4096:
            info(f'selected_disk={selected[:12]} adapter={" ".join(text_file(adapter).splitlines())}')
    else:
        info('selected_disk=unconfirmed')
        issues.append('Для новой установки sys-net нет выбранной сборки')
    for link in sorted(Path('/sys/class/net').glob('*')):
        master = (link/'master').resolve().name if (link/'master').is_symlink() else '-'
        info(f'link={link.name} master={master} '+ ' '.join(
            f'{key}={text_file(link/key)}' for key in ('operstate','flags','mtu','statistics/rx_packets','statistics/tx_packets')))
    for dev in sorted(Path('/sys/bus/pci/devices').glob('*')):
        if text_file(dev/'class') != '0x0c0330':
            continue
        peers = sorted(p.name for p in (dev/'iommu_group/devices').glob('*'))
        info(f'xHCI={dev.name} id={text_file(dev/"vendor")}:{text_file(dev/"device")} '
             f'driver={link_name(dev/"driver")} iommu={link_name(dev/"iommu_group")} '
             f'members={peers} reset={text_file(dev/"reset_method")}')
    for dev in sorted(Path('/sys/bus/usb/devices').glob('*:*/modalias')):
        if '-0:' not in dev.parent.name:
            info(f'USB={dev.parent.name} {text_file(dev)} driver={link_name(dev.parent/"driver")} '
                 f'path={dev.parent.resolve()}')
    for family in ('-4','-6'):
        try:
            raw = subprocess.check_output(['ip','-j',family,'route','show','table','all'],
                                          stderr=subprocess.DEVNULL,timeout=2)
            routes = json.loads(raw)
            info(f'{family} route_count={len(routes)}')
            for route in routes:
                if route.get('dst','default') in ('default','0.0.0.0/0','::/0','0.0.0.0/1','128.0.0.0/1',
                                                  '10.137.0.0/24','10.137.1.0/24'):
                    info(f'{family} '+str({k:route[k] for k in ('dst','type','table','dev','metric') if k in route}))
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            info(f'{family} routes unavailable: {exc}')
            issues.append(f'{family}: не удалось прочитать маршруты')
        try:
            rules = json.loads(subprocess.check_output(['ip','-j',family,'rule','show'],
                               stderr=subprocess.DEVNULL,timeout=2))
            info(f'{family} rule_count={len(rules)}')
            for rule in rules:
                # Do not log addresses, local user IDs or marks from policy selectors.
                info(f'{family} rule '+str({k:rule[k] for k in ('priority','table','action','iif','oif') if k in rule}))
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            info(f'{family} rules unavailable: {exc}')
            issues.append(f'{family}: не удалось прочитать правила маршрутизации')
    if phase == 'BEFORE':
        tools = 'tofu virsh qemu-system-x86_64 qemu-img guestfish virt-customize ssh ip nmcli nft firewall-cmd ansible-playbook'
        for name in tools.split():
            info(f'tool={name} path={shutil.which(name) or "missing"}')
        # Query only the local RPM database. Do not initialize providers or daemons.
        if shutil.which('rpm'):
            try:
                packages = ['qemu-kvm','qemu-system-x86-core','libvirt-daemon-driver-qemu',
                            'libguestfs','guestfs-tools','NetworkManager','firewalld','nftables',
                            'openssh-clients','ansible-core','opentofu','iproute']
                result = subprocess.run(['rpm','-q','--qf','%{NAME}=%{VERSION}-%{RELEASE}\n',*packages],
                                        timeout=4, capture_output=True, text=True)
                for line in result.stdout.splitlines():
                    if line.partition('=')[0] in packages:
                        info('rpm '+line)
                if result.returncode:
                    info(f'rpm rc={result.returncode} (версия части пакетов не подтверждена)')
            except (OSError,subprocess.SubprocessError) as exc:
                info(f'rpm unavailable: {exc}')
    for name in ('sys-net-selected','sys-net-build-info.txt','alpine-openrc-results.log'):
        path = ROOT/'build'/name
        if path.is_file():
            info(f'artifact={name} bytes={path.stat().st_size}')
    checks = [('profiles.py',['current']), ('uplink.py',[])]
    if os.path.lexists(ROOT/'infra/terraform.tfstate'):
        checks.append(('endpoint.py',['--uri']))
    elif os.path.lexists(ROOT/'infra/netvm-endpoint.auto.tfvars.json'):
        info('SOCKS planned, no state')
        checks.append(('endpoint.py',['--fields']))
    for script, args in checks:
        try:
            r = subprocess.run([sys.executable,'-B',str(ROOT/'scripts'/script),*args],capture_output=True,
                               text=True,timeout=3)
            if r.returncode:
                detail = next((clean(line) for line in (r.stdout+r.stderr).splitlines()
                               if line.startswith('[FAIL] ')), '')
                scope = 'Blind Host / ' if script=='uplink.py' else ''
                issues.append(f'{scope}{script}: проверка не прошла, код {r.returncode} {detail}'.rstrip())
            elif script == 'profiles.py' and not r.stdout.strip():
                issues.append('Не выбран аппаратный профиль')
            info(f'{script} rc={r.returncode} {(r.stdout+r.stderr).strip() or "empty"}')
        except (OSError,subprocess.SubprocessError) as exc:
            info(f'{script} unavailable: {exc}')
            issues.append(f'{script}: ошибка сбора данных')
    for issue in issues:
        log.write('NOTICE', f'{phase} {issue}')
    return observations, issues


def pump(pipe, target, label, log):
    pending = b''
    discard = False
    pem = False
    color = target is not None and use_color(target)
    continued = False
    while True:
        chunk = os.read(pipe.fileno(),16384)
        if chunk and target is not None:
            try:
                # Never wait for a newline. A prompt may be awaiting input.
                target.buffer.write(highlight(chunk,continued) if color else chunk)
                target.buffer.flush()
                continued = not chunk.endswith(b'\n')
            except OSError:
                target = None
        parts = (pending+chunk).split(b'\n')
        pending = parts.pop() if chunk else b''
        for raw in parts:
            if b'-----BEGIN ' in raw:
                pem = True
                log.write(label, '[скрыт блок ключа]')
            if not discard and not pem:
                log.write(label, clean(raw.decode(errors='replace')))
            if b'-----END ' in raw:
                pem = False
            discard = False
        if len(pending)>32768:
            if not discard:
                log.write(label,'[длинная строка пропущена]')
            discard = True
            pending = b''
        if not chunk:
            return


def main(script, args):
    debug = script.name in ('install.sh','netvm') and args[:1] == ['--debug']
    if debug:
        args = args[1:]
        if not args and script.name == 'install.sh':
            args = ['--diagnostics']
    action = args[0] if args else ('--check' if script.name=='install.sh' else 'run')
    diagnostic = action == '--diagnostics' and script.name == 'install.sh'
    debug |= script.name not in ('install.sh','netvm') or (
        script.name=='install.sh' and action not in ('--help','--check-tools','--check-downloads','--list-adapters'))
    env = dict(os.environ, NETVM_LOG_ACTIVE='1', PYTHONUNBUFFERED='1')
    cmd = ['/bin/bash',str(script),*args]
    try:
        log = Journal(LOGS)
    except OSError as exc:
        display(f'[WARN] Невозможно открыть журнал: {exc}',file=sys.stderr)
        if diagnostic:
            return 1
        os.execve(cmd[0],cmd,env)
    display(f'[LOG] {log.path}',file=sys.stderr)
    tag = action if re.fullmatch(r'--[a-z-]+|run|socks|profile|hardware|parallel',action) else 'other'
    if action=='socks' and args[1:2]==['logging']:
        tag += ' '+args[1]
        for flag in ('--all','--check','--apply'):
            if flag in args[2:]:
                tag += ' '+flag
    if action=='parallel' and len(args)>1 and args[1] in ('prepare','start','configure','status','stop','uri','repair'):
        tag += ' '+args[1]
        if args[1]=='start' and '--trace-boot' in args[2:]:
            tag += ' --trace-boot'
        if args[1]=='repair' and '--from-base' in args[2:]:
            tag += ' --from-base'
        if args[1]=='status' and '--all' in args[2:]:
            tag += ' --all'
        if __name__ == '__main__':
            sys.path.insert(0,str(ROOT/'scripts'))
        from gateway_nodes import ALIASES
        for i,arg in enumerate(args):
            if arg=='--node' and i+1<len(args):
                name = args[i+1]
            elif arg.startswith('--node='):
                name = arg.removeprefix('--node=')
            else:
                continue
            if name in ALIASES or name in ALIASES.values():
                tag += ' '+name
    if action in ('profile','hardware') and len(args)>1 and args[1] in (
            'scan','list','verify','create','select','current','backup','restore','import-legacy'):
        tag += ' '+args[1]
    log.begin(script.name,tag,f'debug={debug} pid={os.getpid()} stdin_tty={sys.stdin.isatty()}')
    report = None
    if script.name == 'install.sh' and action in REPORTS:
        env['NETVM_REPORT_ID'] = log.path.stem.split('-')[-1]
        report = ROOT/'build'/(REPORTS[action]+'-result.'+env['NETVM_REPORT_ID'])
    def collect(phase):
        try:
            return snapshot(log,phase)
        except Exception as exc:
            log.write('WARN',f'{phase} {type(exc).__name__}: {clean(str(exc))}')
            return [], ['Сбор среды не завершён']
    before, notices = [], []
    if debug and script.name != 'disable_gateway.sh' and action!='--restore-services':
        before, notices = collect('BEFORE')
    rc = 1
    try:
        if diagnostic:
            for notice in notices:
                display(f'[INFO] {notice}')
            print('Снимок среды не является разрешением на переключение сети.')
            rc = int(log.disabled or not before)
            return rc
        capture = action not in PRIVATE
        if not capture:
            log.write('INFO','Вывод с потенциально чувствительными данными не копируется.')
        opts = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE) if capture else {}
        try:
            if 'NETVM_INPUT_FD' in env:
                opts['pass_fds'] = (int(env['NETVM_INPUT_FD']),)
            proc = subprocess.Popen(cmd,env=env,**opts)
            for fd in opts.get('pass_fds', ()):
                os.close(fd)
        except OSError as exc:
            log.write('ERROR', clean(str(exc)))
            raise
        def forward(sig, frame):
            if proc.poll() is None:
                proc.send_signal(sig)
        for sig in (signal.SIGHUP,signal.SIGTERM,signal.SIGINT):
            signal.signal(sig,forward)
        threads = []
        if capture:
            for pipe, target, label in ((proc.stdout,sys.stdout,'OUT'),(proc.stderr,sys.stderr,'ERR')):
                t = threading.Thread(target=pump,args=(pipe,target,label,log),daemon=True)
                t.start()
                threads.append(t)
        while True:
            try:
                rc = proc.wait(timeout=30)
                break
            except subprocess.TimeoutExpired:
                log.write('RUNNING',f'pid={proc.pid}')
                if script.name=='install.sh' and action=='--dev' and sys.stderr.isatty():
                    log.task_progress()
        for t in threads:
            t.join(timeout=1)
            if t.is_alive():
                log.write('WARN','Потомок оставил открытый канал вывода.')
        if rc < 0:
            rc = 128-rc
        if debug or rc:
            after, _ = collect('AFTER')
            if before and after:
                def stable(rows):
                    prefixes = ('VM=', 'network=', 'USB=', 'xHCI=', 'file=', 'profiles.py ', 'uplink.py ', 'endpoint.py ',
                                '-4 {', '-6 {', '-4 rule ', '-6 rule ', '/run/', '/etc/', 'selected_disk=')
                    return {row.partition(' statistics/')[0] for row in rows
                            if row.startswith(prefixes+('link=',))}
                old, new = stable(before), stable(after)
                for row in sorted(old-new):
                    log.write('REMOVED',row)
                for row in sorted(new-old):
                    log.write('ADDED',row)
                log.write('DIFF',f'removed={len(old-new)} added={len(new-old)}')
        return rc
    finally:
        if report is not None and report.is_file() and not report.is_symlink():
            log.write('REPORT',f'build/{report.name}')
        log.finish(rc)


if __name__ == '__main__':
    if sys.argv[1:]==['--rejected-options']:
        rejected(Path('install.sh'),'other','Параметры SOCKS или Wi-Fi не поддерживаются этой командой',2)
        sys.exit(2)
    if sys.argv[1:2]==['--logs']:
        sys.exit(show_logs(sys.argv[2:]))
    sys.exit(main(Path(sys.argv[1]),sys.argv[2:]))
