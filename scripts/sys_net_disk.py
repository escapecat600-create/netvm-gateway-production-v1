"""Disk identity across registration, first boot and subsequent shutdowns."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import locations
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

import qcow_recovery as qcow
import wifi_policy
from pci_audit import require

DISK = locations.ALPINE_DISK
STATE = locations.SYSTEM_STATE
RECORD = STATE/'sys-net.json'
WIFI_CONTROL = 'ssh-cli-v1'
WIFI_SHA = 'wifi_helper_sha256'
PARALLEL_SHA = 'parallel_helper_sha256'
PARALLEL_MAC = 'parallel_mac'
PARALLEL_PEERS = 'parallel_peers'
PARALLEL_KEYS = {PARALLEL_SHA,PARALLEL_MAC,PARALLEL_PEERS}
PARALLEL_HELPER = '/usr/local/sbin/netvm-parallel'
MAC_FILE = '/etc/netvm-parallel-mac'
DOAS = '/etc/doas.conf'
DOAS_DIR = '/etc/doas.d'
DOAS_POLICY = DOAS_DIR+'/netvm.conf'
DOAS_WHEEL = DOAS_DIR+'/wheel.conf'
WHEEL_RULE = b'permit nopass :wheel\n'
FIRST_BOOT = ('registered','starting')
WIFI_RULE = b'permit nopass alpine as root cmd /usr/local/sbin/netvm-wifi args\n'
PARALLEL_RULES = WIFI_RULE + f'permit nopass alpine as root cmd {PARALLEL_HELPER} args\n'.encode()
LEGACY_WEB = ('/etc/init.d/wifi-admin', '/etc/runlevels/default/wifi-admin',
              '/usr/local/bin/cgi_httpd.sh', '/var/www/wifi/cgi-bin/wifi_admin.cgi')


@contextmanager
def locked():
    STATE.mkdir(mode=0o700, exist_ok=True)
    require(STATE.resolve(strict=True) == STATE and STATE.stat().st_uid == 0
            and not STATE.stat().st_mode & 0o077, 'Unsafe sys-net state directory')
    with (STATE/'sys-net.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def save(record):
    from state_file import write_json
    write_json(RECORD,record)


def _sha256(value):
    return isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value)


def _mac(value):
    return isinstance(value,str) and re.fullmatch('52:54:00(:[a-f0-9]{2}){3}',value)


def pin_data(mac, peers=None):
    if peers is None:
        require(_mac(mac),'Не подтверждён MAC OpenBSD')
        return (mac+'\n').encode('ascii')
    from parallel_alpine_v2 import pin_bytes
    data = pin_bytes(peers)
    require(peers.get('sys-openbsd',{}).get('mac')==mac,'Не подтверждён MAC OpenBSD в привязке Alpine')
    return data


def _changes_valid(record, changes):
    if set(changes)=={WIFI_SHA}:
        return _sha256(changes[WIFI_SHA])
    if set(changes) not in ({PARALLEL_SHA,PARALLEL_MAC},PARALLEL_KEYS) or not _sha256(changes[PARALLEL_SHA]):
        return False
    mac,peers = changes[PARALLEL_MAC],changes.get(PARALLEL_PEERS)
    if PARALLEL_PEERS in changes and peers is None:
        return False
    try:
        pin_data(mac,peers)
    except ValueError:
        return False
    # Never downgrade, delete a registered link, reassign it or rotate its
    # token during ordinary maintenance. Adding a previously absent link is OK.
    if record.get(PARALLEL_MAC) is not None and record[PARALLEL_MAC]!=mac:
        return False
    return all((peers or {}).get(name)==peer for name,peer in record.get(PARALLEL_PEERS,{}).items())


def parallel_info(record):
    result = dict(uuid=record['uuid'],mac=record[PARALLEL_MAC],sha256=record[PARALLEL_SHA])
    if PARALLEL_PEERS in record:
        result['netbsd_mac'] = record[PARALLEL_PEERS]['sys-netbsd']['mac']
    return result


def read():
    record = json.loads(RECORD.read_text())
    # Never bless an existing disk by adding this marker during resume.
    require(isinstance(record, dict) and record.get('wifi_control') == WIFI_CONTROL
            and _sha256(record.get(WIFI_SHA)),
            'Регистрация sys-net без подтверждения SSH CLI. Возможна старая веб-панель. '
            'Сохраните диск и журнал, см. PCI_RECOVERY.md. Не перезапускайте работающую ВМ')
    parallel = {key:record[key] for key in PARALLEL_KEYS if key in record}
    require(not parallel or (record.get('phase')=='started' and _changes_valid({},parallel)),
            'Повреждена регистрация помощника параллельной ВМ')
    require('first_boot_sha256' not in record or
            (_sha256(record['first_boot_sha256']) and _sha256(record.get('sha256'))),
            'Повреждена регистрация обновления до первого запуска Alpine')
    return record


digest = qcow.digest


def identity(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and path.resolve(strict=True) == path,
            'Expected regular sys-net disk without symlinks')
    return [st.st_dev, st.st_ino]


def ext4_pending(rows):
    """Only routine journal replay is allowed. Never accept a filesystem error."""
    require(rows and rows[0]=='ext4','Корневой раздел Alpine /dev/sda3 не подтверждён как ext4')
    states = [s.partition(':')[2].strip() for s in rows if s.startswith('Filesystem state:')]
    features = [s.partition(':')[2].split() for s in rows if s.startswith('Filesystem features:')]
    errors = [s.partition(':')[2].strip() for s in rows if s.startswith('FS Error count:')]
    require(len(states)==len(features)==1 and features[0], 'Не удалось прочитать состояние суперблока ext4 Alpine')
    state, flags = states[0],features[0]
    journal = 'has_journal' in flags
    pending = 'needs_recovery' in flags
    label = state if state in ('clean','not clean','clean with errors','not clean with errors') else 'unknown'
    print(f'[DISK] Alpine ext4 state={label} has_journal={journal} needs_recovery={pending}',flush=True)
    require(state in ('clean','not clean') and errors in ([],['0']),
            'В ext4 Alpine обнаружены ошибки или неизвестный статус. Автоматический ремонт запрещён.')
    require((pending and journal) or (not pending and state=='clean'),
            'Состояние ext4 Alpine не допускает восстановления только через журнал.')
    return pending


def journal_pending(path):
    rows = subprocess.check_output(
        ['guestfish','--ro','--format=qcow2','-a',str(path),'run',':','vfs-type','/dev/sda3',
         ':','tune2fs-l','/dev/sda3'],env=dict(os.environ,LIBGUESTFS_BACKEND='direct',LC_ALL='C'),
        text=True,timeout=90).splitlines()
    return ext4_pending(rows)


def _guest_rows(path, commands):
    # --ro protects the image with a disposable overlay. Permit journal replay
    # in that overlay so preflight sees the same committed data as the guest.
    try:
        return subprocess.check_output(
            ['guestfish', '--ro', '--format=qcow2', '-a', str(path), '-m', '/dev/sda3:/:ro:ext4'],
            input='\n'.join(commands) + '\n', text=True, timeout=90,
            env=dict(os.environ, LIBGUESTFS_BACKEND='direct')).splitlines()
    except subprocess.SubprocessError as error:
        raise ValueError('Не удалось проверить SSH CLI sys-net на остановленном диске') from error


def check_wifi(path, expected):
    """Offline only. Check the installed helper and reject remnants of the web service."""
    commands = [f'exists {item}' for item in LEGACY_WEB]
    commands += ['is-file /usr/local/sbin/netvm-wifi', 'checksum sha256 /usr/local/sbin/netvm-wifi']
    # Older helpers must still be inspectable during an offline upgrade.
    # Only the new pair may pass the separate handoff gate.
    mode = wifi_policy.mode_for(expected)
    if mode:
        commands += [f'lstatns {name}' for name in (*wifi_policy.WAITER_DIRS,wifi_policy.WAITER)]
        commands.append('checksum sha256 '+wifi_policy.WAITER)
    rows = _guest_rows(path, commands)
    base = ['false'] * len(LEGACY_WEB) + ['true', expected]
    require(rows[:len(base)] == base and (mode or len(rows) == len(base)),
            'В sys-net обнаружена старая веб-панель или не совпадает SSH CLI. Требуется новая сборка')
    if mode:
        wifi_policy.check_waiter(rows[len(base):], {hashlib.sha256(wifi_policy.waiter()).hexdigest()})


def radio_mode(record):
    mode = wifi_policy.mode_for(record[WIFI_SHA])
    require(mode, 'Подготовка MAC wlan0 до запуска WPA не подтверждена. При выключенной sys-net '
                  'выполните ./install.sh --update-wifi и повторите запуск.')
    return mode


def check_doas(path, expected, mac, *, allow_legacy=False, peers=None):
    """Only explicit offline maintenance can accept Alpine's original wheel.conf."""
    entries = _guest_rows(path,[f'ls {DOAS_DIR}'])
    legacy = entries==['wheel.conf']
    if legacy:
        require(allow_legacy, 'В Alpine обнаружен wheel.conf с широкими правами. До запуска выключенной '
                'sys-net выполните ./install.sh --update-wifi или подготовьте параллельную ВМ.')
    else:
        require(entries==['netvm.conf'], 'Неизвестный состав /etc/doas.d. Нужна ручная сверка')
    active = DOAS_WHEEL if legacy else DOAS_POLICY
    directories = ['/etc', '/usr', '/usr/local', '/usr/local/sbin', DOAS_DIR]
    files = {DOAS: 0o600, active: 0o644 if legacy else 0o600, '/usr/local/sbin/netvm-wifi': 0o755}
    if expected is not None:
        require(_sha256(expected), 'Не подтверждён SHA-256 netvm-parallel')
        files[PARALLEL_HELPER] = 0o755
        files[MAC_FILE] = 0o600
    commands = [f'lstatns {name}' for name in [*directories, *files]]
    commands += [f'checksum sha256 {DOAS}',f'checksum sha256 {active}']
    rules = WIFI_RULE if expected is None else PARALLEL_RULES
    checks = [hashlib.sha256(data).hexdigest() for data in (rules,WHEEL_RULE if legacy else rules)]
    if expected is None:
        require(mac is None and peers is None, 'Неизвестная привязка MAC netvm-parallel')
        for item in (PARALLEL_HELPER, MAC_FILE):
            commands += [f'exists {item}', f'is-symlink {item}']
            checks += ['false', 'false']
    else:
        commands += [f'checksum sha256 {PARALLEL_HELPER}',f'checksum sha256 {MAC_FILE}']
        checks += [expected, hashlib.sha256(pin_data(mac,peers)).hexdigest()]
    rows = _guest_rows(path, commands)
    require(rows[-len(checks):] == checks,
            'Не совпадают правила doas, помощник netvm-parallel или привязка MAC')
    # lstat every path component. An upload must never follow a link or
    # install a root command in a directory writable by the alpine account.
    fields = {}
    for key in ('st_mode', 'st_nlink', 'st_uid', 'st_gid'):
        values = [int(s.split(': ', 1)[1]) for s in rows if s.startswith(key + ': ')]
        require(len(values) == len(directories) + len(files), 'Неполные атрибуты doas и помощников Alpine')
        fields[key] = values
    n = len(directories)
    require(not any(fields['st_uid'] + fields['st_gid'])
            and all(stat.S_ISDIR(mode) and not mode & 0o022 for mode in fields['st_mode'][:n])
            and fields['st_mode'][n-1] == stat.S_IFDIR | 0o750 and fields['st_nlink'][n-1]==2
            and fields['st_mode'][n:] == [stat.S_IFREG | mode for mode in files.values()]
            and fields['st_nlink'][n:] == [1] * len(files),
            'Небезопасные права, владелец или ссылки в путях doas и помощников Alpine')
    return legacy


class LeakedClusters(ValueError):
    """Only qemu-img check (never info or guestfish) can signal this."""


def _peer_option(record):
    return dict(peers=record[PARALLEL_PEERS]) if PARALLEL_PEERS in record else {}


def inspect(path, helper_sha256, *, parallel_sha=None, mac=None, allow_legacy=False,peers=None):
    result = json.loads(subprocess.check_output(
        ['qemu-img','info','--output=json','-f','qcow2',str(path)], timeout=30))
    require(result['format']=='qcow2' and not result.get('backing-filename')
            and not result.get('snapshots') and not result.get('encrypted')
            and not result['format-specific']['data'].get('data-file'),
            'Expected standalone QCOW2 without snapshots')
    try:
        subprocess.run(['qemu-img','check','-q','-f','qcow2',str(path)],check=True,timeout=90)
    except subprocess.CalledProcessError as error:
        if error.returncode!=3:
            raise
        raise LeakedClusters(f'Утечки QCOW2 в {path}') from error
    check_wifi(path, helper_sha256)
    options = dict(peers=peers) if peers is not None else {}
    return check_doas(path,parallel_sha,mac,allow_legacy=allow_legacy,**options)


def _inspect_record(path, record, *, allow_legacy=False):
    return inspect(path,record[WIFI_SHA],parallel_sha=record.get(PARALLEL_SHA),
                   mac=record.get(PARALLEL_MAC),allow_legacy=allow_legacy,**_peer_option(record))


def _first_boot_sha(record):
    # Keep sha256 bound to the stage (and adapter) chosen by setup_wifi.
    return record.get('first_boot_sha256',record['sha256'])


def _offline(record, xml_hash):
    qcow.offline('sys-net',record['uuid'],xml_hash)
    require(read()==record, 'Во время восстановления изменилась регистрация sys-net')


def _finish_repair(record, xml_hash, *, maintenance=False):
    """The host may have stopped on either side of the atomic disk rename."""
    pending = record['repair']
    require(isinstance(pending,dict) and pending.get('xml')==xml_hash
            and set(pending)<=({'xml','file','before','after',WIFI_SHA}|PARALLEL_KEYS)
            and isinstance(pending.get('file'),list) and len(pending['file'])==2
            and all(type(n) is int for n in pending['file']) and pending['file']!=record['file']
            and _sha256(pending.get('before')) and _sha256(pending.get('after')),
            'Проверьте журнал восстановления sys-net')
    changes = {key:pending[key] for key in PARALLEL_KEYS|{WIFI_SHA} if key in pending}
    require(not changes or _changes_valid(record,changes),
            'Некорректное обновление помощника sys-net')
    if record['phase'] in FIRST_BOOT:
        require(set(changes)=={WIFI_SHA} and pending['before']==_first_boot_sha(record),
                'Не подтверждён исходный диск до первого запуска Alpine')
    _offline(record,xml_hash)
    before = qcow.stamp(DISK)
    actual = identity(DISK)
    replaced = actual==pending['file']
    require((replaced or actual==record['file'])
            and digest(DISK)==pending['after' if replaced else 'before'],
            'Диск sys-net не совпал с журналом восстановления. Сверьте обе копии по PCI_RECOVERY.md')
    updated = dict(record,file=actual)
    if replaced:
        updated.update(changes)
        if record['phase'] in FIRST_BOOT:
            updated['first_boot_sha256'] = pending['after']
    if replaced or changes:
        _inspect_record(DISK,updated,allow_legacy=maintenance)
    _offline(record,xml_hash)
    require(qcow.stamp(DISK)==before, 'Изменился диск sys-net при завершении восстановления')
    qcow.sync_dir(DISK.parent)
    del updated['repair']
    save(updated)
    print('[OK] Журнал восстановления sys-net сверен с диском.',flush=True)
    return updated, replaced


def _replace_disk(record, xml_hash, *, changes=None, edit=None, maintenance=False):
    original = qcow.stamp(DISK)

    def guard():
        _offline(record,xml_hash)
        require(identity(DISK)==record['file'] and qcow.stamp(DISK)==original,
                'Изменился исходный диск sys-net')

    def prepared(candidate, checksum):
        pending = dict(xml=xml_hash,file=identity(candidate),before=checksum,after=digest(candidate))
        if changes:
            _inspect_record(candidate,{**record, **changes})
            pending.update(changes)
        guard()
        record['repair'] = pending
        save(record)

    guard()
    if not changes:
        check_wifi(DISK,record[WIFI_SHA])
        check_doas(DISK,record.get(PARALLEL_SHA),record.get(PARALLEL_MAC),
                   allow_legacy=maintenance,**_peer_option(record))
        qcow.recover(DISK,None,guard,prepared=prepared)
    else:
        if record['phase'] in FIRST_BOOT:
            require(digest(DISK)==_first_boot_sha(record), 'Изменился диск до первого запуска sys-net')
        legacy = _inspect_record(DISK,record,allow_legacy=True)
        guard()
        if (not legacy and all(record.get(key)==value for key,value in changes.items())
                and not journal_pending(DISK)):
            return record
        qcow.update_standalone(DISK,guard,edit,prepared)
    updated, replaced = _finish_repair(record,xml_hash,maintenance=maintenance)
    require(replaced,'Не подтверждена публикация исправленного диска sys-net')
    return updated


def _update_helper(record, xml, changes, edit):
    """Caller holds locked() and has validated the inactive domain and profile."""
    require((record.get('phase')=='started' or
             (record.get('phase') in FIRST_BOOT and set(changes)=={WIFI_SHA})) and 'repair' not in record
            and _changes_valid(record,changes) and isinstance(xml,str) and xml and callable(edit),
            'Для обновления помощника нужна проверенная регистрация sys-net без незавершённых операций')
    return _replace_disk(dict(record),hashlib.sha256(xml.encode()).hexdigest(),changes=changes,edit=edit)


def resume_update(record, xml):
    """For offline maintenance only. Never return this result to a VM starter."""
    xml_hash = hashlib.sha256(xml.encode()).hexdigest()
    if 'repair' in record:
        return _finish_repair(record,xml_hash,maintenance=True)[0]
    require(record['phase']=='started','Восстановление кластеров до первой загрузки запрещено')
    # Called only after LeakedClusters. qcow.recover rechecks that exact condition.
    return _replace_disk(dict(record),xml_hash,maintenance=True)


def update_wifi(record, xml, new_sha, edit):
    return _update_helper(record,xml,{WIFI_SHA:new_sha},edit)


def update_parallel(record, xml, new_sha, edit, *, mac, peers=None):
    changes = {PARALLEL_SHA:new_sha,PARALLEL_MAC:mac}
    if peers is not None:
        changes[PARALLEL_PEERS] = peers
    return _update_helper(record,xml,changes,edit)


def verified(uuid, config, running=False, reconcile=False, *, recovery_xml=None):
    record = read()
    require(record['config']==config,
            'Аппаратный профиль отличается от регистрации sys-net. Сверьте PCI и XML по PCI_RECOVERY.md')
    require(record['uuid']==uuid and
            (record['phase']=='started' or (not running and record['phase']=='registered')
             or (reconcile and record['phase']=='starting')),
            'Unknown or incomplete sys-net registration')
    can_repair = not running and reconcile and recovery_xml and (
        record['phase']=='started' or 'repair' in record and record['phase'] in FIRST_BOOT)
    if can_repair:
        xml_hash = hashlib.sha256(recovery_xml.encode()).hexdigest()
    if 'repair' in record:
        require(can_repair,'Не завершено восстановление диска sys-net. См. PCI_RECOVERY.md')
        record, replaced = _finish_repair(record,xml_hash)
        if replaced:
            return record
    require(identity(DISK)==record['file'] and DISK.stat().st_nlink == 1,
            'Изменился том, inode или число ссылок диска sys-net. Остановка до сверки по PCI_RECOVERY.md')
    if running:
        return record
    if record['phase'] in FIRST_BOOT:
        require(digest(DISK)==_first_boot_sha(record), 'First boot disk differs from verified build. Сверьте UUID, XML и диск локально. Не удаляйте журнал')
    try:
        _inspect_record(DISK,record)
    except LeakedClusters:
        if not can_repair or record['phase']!='started':
            raise
        return _replace_disk(record,xml_hash)
    return record


def read_public_key():
    # SSH can start before the first-boot key reaches the disk. Each --ro
    # invocation gets a fresh disposable overlay. Allow ext4 journal replay
    # there, while keeping the original image and the mount read-only.
    path = '/etc/ssh/ssh_host_ed25519_key.pub'
    command = ['guestfish','--ro','--format=qcow2','-a',str(DISK),
               '-m','/dev/sda3:/:ro:ext4','cat',path]
    deadline = time.monotonic()+70
    for attempt in range(4):
        remaining = deadline-time.monotonic()
        if remaining <= 0:
            break
        result = subprocess.run(command, env=dict(os.environ,LIBGUESTFS_BACKEND='direct',LC_ALL='C'),
                                capture_output=True,text=True,timeout=remaining)
        if result.returncode == 0:
            if result.stderr:
                print(result.stderr.strip(),file=sys.stderr)
            require(result.stdout.strip(),'Пустой открытый ключ SSH на диске Alpine')
            return result.stdout
        error = result.stderr.strip()
        if not (error.endswith(path+': No such file or directory') and '\n' not in error):
            raise ValueError(f'Чтение открытого ключа Alpine через guestfish, код {result.returncode}. {error}')
        if attempt == 3 or deadline-time.monotonic() <= 5:
            break
        print('[SSH] Ключ ещё не виден на диске Alpine. Повторное чтение через 5 с.',file=sys.stderr,flush=True)
        time.sleep(5)
    raise ValueError('Открытый ключ Alpine пока не виден на диске. Повторите --dev без --adapter с параметрами Wi-Fi')


def host_key(uuid):
    import xml.etree.ElementTree as ET
    from topology import virsh, domain
    record = read()
    require('repair' not in record and record['phase']=='started' and record['uuid']==uuid
            and identity(DISK)==record['file'],
            'Unverified running sys-net disk')
    xml = virsh('dumpxml','sys-net')
    domain(xml,'sys-net',record['config']['USB_PCI_BDF'],live=True)
    require(ET.fromstring(xml).findtext('uuid')==uuid and virsh('domstate',uuid)=='running',
            'Unexpected sys-net identity or state')
    instance = virsh('domid',uuid)
    require(instance.isdecimal(), 'Не подтверждён запущенный экземпляр sys-net')
    key = read_public_key()
    require(virsh('domstate',uuid)=='running' and virsh('domid',uuid)==instance
            and virsh('domuuid','sys-net')==uuid and identity(DISK)==record['file'],
            'Во время чтения ключа изменился экземпляр sys-net или диск')
    domain(virsh('dumpxml',uuid),'sys-net',record['config']['USB_PCI_BDF'],live=True)
    return key


if __name__=='__main__':
    try:
        with locked():
            if sys.argv[1:]==['--phase']:
                print(read()['phase'])
            elif sys.argv[1:]==['--parallel-info']:
                record = read()
                require('repair' not in record and record['phase']=='started'
                        and identity(DISK)==record['file'] and PARALLEL_SHA in record,
                        'Нет подтверждённой регистрации второго интерфейса Alpine')
                print(json.dumps(parallel_info(record)))
            elif sys.argv[1:]==['--resume-info']:
                record = read()
                if 'repair' not in record:
                    radio_mode(record)
                print(json.dumps({key: record[key] for key in ('phase','config','uuid','sha256')}))
            else:
                print(host_key(sys.argv[1]))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}. Ключ не подтверждён. Не перезапускайте sys-net.')
