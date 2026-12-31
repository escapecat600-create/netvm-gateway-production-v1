"""Install Wi-Fi or parallel gateway code on an offline copy of registered Alpine."""
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import development
import profiles
import service_state
import sys_net_disk as disk
import topology
import wifi_policy
from pci_audit import require
from state_file import write_json

SOURCE = Path(__file__).resolve().with_name('netvm_wifi.py')
PARALLEL_SOURCE = SOURCE.with_name('parallel_alpine.py')
HELPER = '/usr/local/sbin/netvm-wifi'
CONFIG = '/etc/wpa_supplicant/wpa_supplicant.conf'
WAITER = wifi_policy.WAITER
# Exact bytes written by the Alpine WAITER heredoc before MAC preparation was introduced.
LEGACY_WAITER_SHA = 'fffe8e04c560a4e771ba93b3df6ae8fbb5e2d31bae36db23c766ca9bcde36437'


def guestfish(path, mode, *args):
    # Only constant guest paths. No guest shell, network or host mount.
    result = subprocess.run(['guestfish', mode, '--format=qcow2', '-a', str(path), *args],
                            env=dict(os.environ, LIBGUESTFS_BACKEND='direct', LC_ALL='C'),
                            timeout=120, text=True, capture_output=True)
    require(result.returncode == 0, f'Ошибка guestfish {mode}, код {result.returncode}')
    return result.stdout.splitlines()


def check_files(path, expected, *, waiters=()):
    extra = []
    if waiters:
        extra.extend((':', 'realpath', WAITER))
        for item in (*wifi_policy.WAITER_DIRS, WAITER):
            extra.extend((':', 'lstatns', item))
        extra.extend((':', 'checksum', 'sha256', WAITER))
    rows = guestfish(path, '--ro', 'run', ':', 'vfs-type', '/dev/sda3',
                     ':', 'tune2fs-l', '/dev/sda3', ':', 'mount-options', 'ro,noload', '/dev/sda3', '/',
                     ':', 'realpath', HELPER, ':', 'lstatns', HELPER, ':', 'checksum', 'sha256', HELPER,
                     ':', 'realpath', CONFIG, ':', 'checksum', 'sha256', CONFIG, *extra)
    if waiters:
        require(rows.count(WAITER) == 1, 'Неверный путь netvm-wlan')
        start = rows.index(WAITER)
        wifi_policy.check_waiter(rows[start+1:], waiters)
        rows = rows[:start]
    require(not disk.ext4_pending(rows),'После проверки остался незавершённый журнал ext4. Замена отменена.')
    require(HELPER in rows and f'st_mode: {stat.S_IFREG | 0o755}' in rows
            and all(s in rows for s in ('st_uid: 0', 'st_gid: 0', 'st_nlink: 1'))
            and rows[-3:-1] == [expected, CONFIG] and re.fullmatch('[0-9a-f]{64}', rows[-1]),
            'Проверьте путь, владельца, права и содержимое помощника Wi-Fi и путь профиля')
    return rows[-1]


def replay_copy(candidate,record):
    if not disk.journal_pending(candidate):
        return None
    require(record['phase']=='started' and candidate.name=='candidate.tmp',
            'Восстановление возможно только на рабочей копии ранее запущенной Alpine')
    backup = candidate.parent/'original.qcow2'
    identity = disk.qcow.stamp(candidate)[:2]
    require(identity!=disk.qcow.stamp(backup)[:2]
            and list(identity)==json.loads(candidate.with_suffix('.json').read_text())
            and disk.digest(candidate)==disk.digest(backup),
            'Не подтверждены резервная копия и временный диск Alpine')
    # Snapshot the effective profile (after journal replay on an ephemeral
    # overlay). Never log or copy its contents or hash outside this process.
    config, = disk._guest_rows(candidate,['checksum sha256 '+CONFIG])
    require(re.fullmatch('[a-f0-9]{64}',config) and disk.qcow.stamp(candidate)[:2]==identity,
            'Не подтверждён профиль Wi-Fi перед восстановлением ext4')
    print('[STEP] Воспроизведение журнала ext4 только на копии Alpine и проверка e2fsck без исправлений',flush=True)
    # ro deliberately permits the kernel to replay the journal on the writable
    # scratch block device. Check the unmounted filesystem with e2fsck -f -n.
    guestfish(candidate,'--rw','run',':','mount-vfs','ro','ext4','/dev/sda3','/',
              ':','umount-all',':','sync',':','e2fsck','/dev/sda3','forceno:true')
    require(disk.qcow.stamp(candidate)[:2]==identity and not disk.journal_pending(candidate),
            'Не удалось подтвердить восстановление ext4 на копии Alpine')
    disk.check_wifi(candidate,record[disk.WIFI_SHA])
    return config


def install_copy(candidate, record, source, *, parallel=False, mac=None, peers=None):
    receipt = candidate.parent/('before-parallel.json' if parallel else 'before-wifi.json')
    if not os.path.lexists(receipt):
        write_json(receipt, record, replace=False)
    disk.qcow.stamp(receipt)
    require(json.loads(receipt.read_text()) == record, 'Изменилась резервная регистрация sys-net')
    print('[STEP] Обновление помощника на отдельной копии и сверка сохранённого профиля', flush=True)
    wifi = record[disk.WIFI_SHA]
    previous = replay_copy(candidate,record)
    if parallel:
        config = check_files(candidate, wifi)
    else:
        waiter = wifi_policy.waiter()
        waiter_sha = hashlib.sha256(waiter).hexdigest()
        config = check_files(candidate, wifi, waiters=(LEGACY_WAITER_SHA, waiter_sha))
    require(previous is None or previous==config,'После восстановления изменился профиль Wi-Fi. Обновление отменено.')
    if parallel:
        changes = {disk.PARALLEL_SHA:hashlib.sha256(source).hexdigest(),disk.PARALLEL_MAC:mac}
        if peers is not None:
            changes[disk.PARALLEL_PEERS] = peers
        require(disk._changes_valid(record,changes),'Изменился MAC или токен дополнительного интерфейса sys-net')
    legacy = disk.check_doas(candidate, record.get(disk.PARALLEL_SHA), record.get(disk.PARALLEL_MAC),
                             allow_legacy=True,**disk._peer_option(record))
    with ExitStack() as stack:
        def upload(path, data, mode):
            helper = stack.enter_context(tempfile.NamedTemporaryFile(dir=candidate.parent))
            helper.write(data)
            helper.flush()
            return ['upload', helper.name, path, ':', 'chown', '0', '0', path,
                    ':', 'chmod', mode, path, ':']
        commands = upload(disk.PARALLEL_HELPER if parallel else HELPER, source, '0755')
        if not parallel:
            commands += upload(WAITER, waiter, '0755')
        if parallel and (disk.PARALLEL_SHA not in record or peers!=record.get(disk.PARALLEL_PEERS)):
            commands += upload(disk.MAC_FILE, disk.pin_data(mac,peers), '0600')
        if legacy:
            print('[STEP] Замена широкого разрешения wheel.conf на точные правила помощников',flush=True)
            commands += ['rm',disk.DOAS_WHEEL,':']
        if legacy or (parallel and disk.PARALLEL_SHA not in record):
            rules = disk.PARALLEL_RULES if parallel or disk.PARALLEL_SHA in record else disk.WIFI_RULE
            commands += upload(disk.DOAS, rules, '0600')
            commands += upload(disk.DOAS_POLICY, rules, '0600')
        guestfish(candidate, '--rw', '-m', '/dev/sda3:/:rw:ext4', *commands, 'sync')
    if parallel:
        after = check_files(candidate, wifi)
    else:
        after = check_files(candidate, hashlib.sha256(source).hexdigest(), waiters=(waiter_sha,))
    require(after == config, 'Сохранённый профиль Wi-Fi изменился, замена отменена')


def _parallel_options(*, verify=False):
    """Keep the original helper for OpenBSD alone. Never enroll an incomplete node."""
    from parallel_profile import NODES
    from parallel_alpine_v2 import NETWORKS
    peers = {}
    for name,gateway in NODES.items():
        if not os.path.lexists(gateway.PROFILE):
            continue
        gateway.check_manifest()
        require(NETWORKS.get(name)==gateway.node.segment and gateway.node.upstream=='sys-net',
                f'Сеть {name} не поддерживается помощником Alpine')
        profile = gateway.load()
        if verify:
            from parallel_image import verify_bundle
            verify_bundle(profile)
        else:
            gateway.receipt(profile)
        peers[name] = dict(mac=gateway.mac(profile['uuid'],'alpine'),token=profile['token'])
    require(peers,'Сначала подготовьте образ дополнительного шлюза')
    options = dict(mac=peers.get('sys-openbsd',{}).get('mac'))
    if 'sys-netbsd' in peers:
        options['peers'] = peers
    disk.pin_data(**options)
    return options


def update(config, *, parallel=False, wifi_mac=None):
    require(wifi_mac is None or (not parallel and wifi_mac in wifi_policy.MODES),
            'Для --update-wifi используйте --wifi-mac random или permanent')
    profiles.validate_profile(config)
    record = disk.read()
    require(record['config'] == config and
            (record['phase']=='started' or not parallel and record['phase'] in disk.FIRST_BOOT),
            'Для --prepare-parallel нужна ранее запущенная sys-net. До первого запуска используйте '
            '--update-wifi с тем же аппаратным профилем')
    require(topology.virsh('domstate', 'sys-net') == 'shut off',
            'sys-net работает. Обновление возможно только после штатного выключения.')
    xml = topology.virsh('dumpxml', 'sys-net', '--inactive')
    topology.domain(xml, 'sys-net', config['USB_PCI_BDF'])
    require(ET.fromstring(xml).findtext('uuid') == record['uuid'], 'Изменился UUID sys-net')
    if 'repair' in record:
        record = disk.resume_update(record,xml)
    if parallel:
        options = _parallel_options()
        require(record.get(disk.PARALLEL_MAC) in (None,options['mac']) and
                all(options.get('peers',{}).get(name)==peer
                    for name,peer in record.get(disk.PARALLEL_PEERS,{}).items()),
                'MAC или токен в регистрации sys-net не совпал с профилем шлюза')
    field = disk.PARALLEL_SHA if parallel else disk.WIFI_SHA
    ports = None
    if parallel and 'peers' in options:
        import parallel_slots
        import parallel_alpine_v2
        source = parallel_alpine_v2.source()
        ports = parallel_slots.prepare(xml,record['uuid'],len(options['peers']),disk.STATE)
    else:
        path,marker = ((PARALLEL_SOURCE,b'NETVM_PARALLEL_OK') if parallel
                       else (SOURCE,b'NETVM_WIFI_OK WPA2 CCMP'))
        before = disk.qcow.stamp(path)
        source = path.read_bytes()
        require(before == disk.qcow.stamp(path) and source.startswith(b'#!/usr/bin/python3 -I\n')
                and marker in source, f'Проверьте версию локального помощника {path.name}')
        if not parallel:
            current_mode = wifi_policy.mode_for(record[field])
            wifi_mac = wifi_mac or current_mode or 'random'
            source = wifi_policy.render(source, wifi_mac)
            print(f'[STEP] MAC wlan0 в Alpine. Текущий режим — {current_mode or "не подтверждён"}. '
                  f'После обновления — {wifi_mac}.', flush=True)
        compile(source, path, 'exec')
    checksum = hashlib.sha256(source).hexdigest()
    if not parallel:
        require(wifi_policy.mode_for(checksum) == wifi_mac, 'Не подтверждён режим MAC нового помощника Wi-Fi')
    print('[STEP] Сверка регистрации и QCOW2 выключенной sys-net', flush=True)
    def publish(current):
        if not parallel:
            return disk.update_wifi(current,xml,checksum,lambda copy: install_copy(copy,current,source))
        def edit(copy):
            install_copy(copy,current,source,parallel=True,**options)
            require(_parallel_options()==options,'Сменился профиль шлюза во время обновления')
        return disk.update_parallel(current,xml,checksum,edit,**options)
    try:
        updated = publish(record)
    except disk.LeakedClusters:
        updated = publish(disk.resume_update(record,xml))
    if parallel:
        require(updated[disk.PARALLEL_MAC]==options['mac'] and
                updated.get(disk.PARALLEL_PEERS)==options.get('peers') and _parallel_options()==options,
                'Не подтверждены привязки интерфейсов Alpine')
    require(updated[field] == checksum and disk.read() == updated,
            'Не подтверждена регистрация новой версии помощника')
    if ports is not None:
        try:
            parallel_slots.reserve(xml,record['uuid'],len(options['peers']),disk.STATE,topology.virsh,backup=ports)
        except Exception as error:
            raise ValueError('Помощник netvm-parallel на диске и его регистрация подтверждены. '
                             'Подготовка портов Q35 не завершена. До запуска Alpine проверьте XML '
                             f'по копии {ports/"sys-net.xml"} и повторите --prepare-parallel. {error}') from error
    name = 'netvm-parallel' if parallel else f'Wi-Fi, netvm-wlan (MAC {wifi_mac})'
    command = '--start' if record['phase']=='started' else '--dev с параметрами Wi-Fi'
    print(f'[OK] Помощник {name} и правила doas проверены. ВМ осталась выключенной. Запуск через ./install.sh {command}')


def main(args):
    parallel = args[:1] == ['--parallel']
    wifi_mac = None
    if parallel:
        args = args[1:]
    elif args[:1] == ['--wifi-mac']:
        require(len(args) >= 2 and args[1] in wifi_policy.MODES, 'Укажите --wifi-mac random или permanent')
        wifi_mac = args[1]
        args = args[2:]
    if args and args[0] == '--offline' and os.geteuid() == 0:
        config = dict(zip(profiles.FIELDS, args[1:], strict=True))
        with disk.locked():
            development.check()
            update(config, parallel=parallel, wifi_mac=wifi_mac)
        return
    action = '--prepare-parallel' if parallel else '--update-wifi'
    require(not args and os.geteuid() != 0 and sys.stdin.isatty() and not os.getenv('SSH_CONNECTION')
            and 'NETVM_INPUT_FD' not in os.environ,
            f'Запустите ./install.sh {action} из локального терминала обычного пользователя')
    with development.development(), service_state.setup_lock(), (profiles.STORE/'lock').open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        config = profiles.current_entry()
        if parallel:
            _parallel_options(verify=True)
        flag = ['--parallel'] if parallel else (['--wifi-mac', wifi_mac] if wifi_mac else [])
        subprocess.run(['sudo', 'python3', '-I', '-B', str(Path(__file__).resolve()), *flag, '--offline',
                        *(config[k] for k in profiles.FIELDS)], check=True)


if __name__ == '__main__':
    try:
        os.umask(0o077)
        main(sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError, SyntaxError, ET.ParseError, subprocess.SubprocessError) as exc:
        if '--parallel' in sys.argv:
            sys.exit(f'[FAIL] Подготовка дополнительных шлюзов не завершена. {exc}. См. NETBSD.md.')
        sys.exit(f'[FAIL] {exc}. Обновление помощника sys-net не подтверждено. См. PCI_RECOVERY.md.')
