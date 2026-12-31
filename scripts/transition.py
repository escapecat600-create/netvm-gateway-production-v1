"""One-shot cutover. No persistent NetworkManager, boot or radio changes."""
import fcntl
import json
import os
from pathlib import Path
from ipaddress import ip_address
import shutil
import signal
import socket
import subprocess
import sys
import uuid
from xml.etree.ElementTree import ParseError

import endpoint
import development
import guard
import recovery
import socks_auth
from guard import run
from pci_audit import require
from recovery import lease_rules, STATE, MARKER, defaults, restore, routing_context, route_fields, HALVES
from topology import verify, live_members
from uplink import check_links

BACKUP = STATE / 'recovery.py'
RECOVERY_SCRIPT = Path(__file__).with_name('recovery.py')


def verify_backup():
    require(BACKUP.is_file() and not BACKUP.is_symlink() and BACKUP.stat().st_size>0
            and BACKUP.read_bytes()==RECOVERY_SCRIPT.read_bytes(),
            'Локальная копия восстановления отсутствует или отличается от текущей редакции')


def require_auth(ep, interface):
    # curl --socks5-basic can still offer method 0. Check that the selected
    # listener refuses this method before sending a request with credentials.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(2)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b'\0')
        conn.connect((ep.ip, ep.port))
        conn.sendall(b'\x05\x01\x00')
        with conn.makefile('rb') as reply:
            require(reply.read(2) == b'\x05\xff',
                    'SOCKS не подтвердил запрет доступа без пароля. Переход запрещён.')


def curl_via_socks(ep, url, credentials, interface='virbr-netvm'):
    args = ('curl', '-q', '--silent', '--show-error', '--fail', '--max-time', '5',
            '--interface', interface, '--max-filesize', '8192',
            '--write-out', '\n%{http_code} %{local_ip} %{remote_ip} %{remote_port}',
            '--noproxy', '', '--proxy', ep.uri)
    if credentials is None:
        return run(*args, url)
    require_auth(ep, interface)
    # Printable ASCII only. JSON quotes the two special characters in curl's
    # double-quoted config format (backslash and quote). No secret in argv.
    pair = credentials['user'] + ':' + credentials['password']
    return run(*args, '--socks5-basic', '--config', '-', url,
               data='proxy-user = ' + json.dumps(pair) + '\n')


def check_proxy_route(ep):
    recovery.endpoint_pair(*ep)
    route, = json.loads(run('ip', '-j', '-4', 'route', 'get', ep.ip))
    require(route.get('dev') == 'virbr-netvm' and route.get('prefsrc') == '10.137.0.2'
            and route.get('dst') == ep.ip and not {'gateway', 'via'} & route.keys(),
            'Unexpected route to SOCKS')


def temporary_proxy_error(error):
    """Only transport failures can be retried while a gateway is booting."""
    cmd = error.cmd
    if not cmd or (cmd if isinstance(cmd,str) else cmd[0])!='curl':
        return False
    return isinstance(error,subprocess.TimeoutExpired) or error.returncode in (7,28,97)


def probe(ep):
    print('[STEP] Проверка маршрута и HTTPS через SOCKS', file=sys.stderr, flush=True)
    check_proxy_route(ep)
    credentials = socks_auth.load(ep)
    trace = True
    try:
        result = curl_via_socks(ep, 'https://www.cloudflare.com/cdn-cgi/trace', credentials)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        # A second endpoint cannot resolve a TLS, authentication or local
        # configuration failure. Do not mask one with a later SOCKS error.
        if not temporary_proxy_error(error) and getattr(error,'returncode',None) not in (6,18,22,52,55,56):
            raise
        print(f'[WARN] {error}. Проверка ipify через тот же SOCKS.', file=sys.stderr)
        trace = False
        result = curl_via_socks(ep, 'https://api.ipify.org', credentials)
    body, _, connection = result.rpartition('\n')
    require(connection == f'200 10.137.0.2 {ep.ip} {ep.port}',
            'Unexpected HTTPS status or SOCKS endpoint')
    addresses = [line[3:] for line in body.splitlines() if line.startswith('ip=')] if trace else [body.strip()]
    require(len(addresses) == 1, 'Expected one external address')
    address = ip_address(addresses[0])
    require(address.is_global and not address.is_multicast, 'Expected public unicast IP')


def links(expected=None):
    run('firewall-cmd', '--zone=drop', '--query-interface=virbr-netvm')
    for bridge in ('virbr-netvm', 'virbr-netwan'):
        link, = json.loads(run('ip', '-j', 'addr', 'show', 'dev', bridge))
        require('UP' in link['flags'], f'{bridge} down')
        addresses = [(a['local'], a['prefixlen']) for a in link['addr_info'] if a['family'] == 'inet']
        require(addresses == ([('10.137.0.2', 24)] if bridge == 'virbr-netvm' else []),
                f'Unexpected addresses on {bridge}')
        require(all(a['family'] == 'inet' or a['scope'] == 'link' for a in link['addr_info']),
                f'Unexpected IPv6 address on {bridge}')

    current = live_members(complete=True)
    require(expected is None or expected==current, 'Сменились UUID работающих ВМ')
    return current


def snapshot():
    check_links()
    profiles = {}
    seen = set()
    for family, route in defaults():
        require(route.get('dst') not in HALVES and family not in seen,
                f'Несколько путей выхода или маршрут /1 для {family}')
        seen.add(family)
        dev = route.get('dev')
        require(dev and not dev.startswith(('virbr', 'lo')) and route.get('table', 'main') in ('main', 254)
                and route.get('type', 'unicast') == 'unicast', f'Unsupported default route {route}')
        if dev not in profiles:
            kind = run('nmcli', '-g', 'GENERAL.TYPE', 'device', 'show', dev)
            require(kind in ('ethernet', 'wifi'), f'Unsupported uplink {dev}: {kind}')
            profile = run('nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', dev)
            uuid.UUID(profile)
            run('nmcli', '-g', 'connection.id', 'connection', 'show', 'uuid', profile)
            profiles[dev] = dict(uuid=profile, families=[], routes={})
        profiles[dev]['families'].append(family)
        profiles[dev]['routes'][family] = route_fields(route)
    require(profiles, 'No recoverable NetworkManager default route')
    for dev, entry in profiles.items():
        entry['families'].sort()
        entry['context'] = routing_context(entry['families'],run)
        for family, info in entry['context'].items():
            route = entry['routes'][family]
            require(all(p['dev']==dev and p['gateway']==route['gateway']
                        and p['table'] in (None,'main',254) for p in info['paths'].values()),
                    'Фактический путь выхода отличается от default')
    return profiles


def check_endpoint(ep):
    require(endpoint.deployed()==ep, 'Адрес или порт SOCKS изменился. Повторите проверку.')


def prepare(config, ep):
    from parallel_profile import NODES
    for node in NODES.values():
        require(not os.path.lexists('/sys/class/net/'+node.BRIDGE),
                f'Для Blind Host сначала остановите маршрут через ./netvm parallel stop --node {node.NAME}')
    for name in ('nmcli', 'systemd-run', 'systemctl', 'nft', 'ip', 'curl', 'virsh', 'firewall-cmd', 'unshare'):
        require(shutil.which(name), f'Missing {name}')
    require(recovery.snapshot_file() is None and not os.path.lexists('/etc/netvm-gateway.enabled'),
            'Есть снимок перехода или маркер прежней версии')
    require(not guard.exists(), 'Existing guard. Inspect before switching.')
    check_links()
    print('[STEP] Проверка PCI, ВМ, мостов и зоны firewalld', file=sys.stderr, flush=True)
    guests = verify(config)
    links(guests)
    profiles = snapshot()
    token = uuid.uuid4().hex
    run('nft', '-c', '-f', '-', data=guard.rules(token,ep)+lease_rules(profiles,token)[0])
    print('[STEP] Репетиция установки и возврата фильтра в отдельном сетевом пространстве',file=sys.stderr)
    guard.rehearse(profiles,token,ep)
    probe(ep)
    links(guests)
    check_endpoint(ep)
    return profiles,guests


def confirm():
    require(input('SOCKS работает. Подтвердите Blind Host за 30 с вводом YES: ') == 'YES', 'Cancelled')


def interrupted(*_):
    raise InterruptedError('Transition interrupted')


def switch(profiles, ep, guests=None):
    token = uuid.uuid4().hex
    unit = 'netvm-rollback-' + token
    print('[STEP] Подготовка локальной копии восстановления и снимка профилей', file=sys.stderr, flush=True)
    shutil.copyfile(RECOVERY_SCRIPT, BACKUP)
    verify_backup()
    (STATE / 'snapshot').write_text(json.dumps(profiles))
    (STATE / 'disconnecting').write_text('[]')
    (STATE / 'token').write_text(token)
    prepared = recovery.record_filter(token,'prepared',ep)
    run('systemd-run', '--wait', '--collect', '--pipe', '/usr/bin/python3', '-I',
        str(BACKUP), '--check')
    print('[STEP] Запуск таймера восстановления на 120 секунд', file=sys.stderr, flush=True)
    run('systemd-run', '--unit=' + unit, '--on-active=120s', '--timer-property=AccuracySec=1s',
        '/usr/bin/python3', '-I', str(BACKUP), token)
    require(run('systemctl', 'is-active', unit + '.timer') == 'active', 'Rollback timer inactive')
    for sig in (signal.SIGALRM, signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupted)
    signal.alarm(60)
    pending = STATE / 'pending'
    try:
        # Timer setup and recovery validation can outlive the previous probe.
        guests = links(guests)
        probe(ep)
        links(guests)
        require(snapshot() == profiles and not guard.exists(), 'Network changed before transition')
        print('[STEP] Проверки завершены. Установка фильтра хоста', file=sys.stderr, flush=True)
        run('nft','-c','-f','-',data=guard.rules(token,ep)+lease_rules(profiles,token)[0])
        require(snapshot()==profiles and not guard.exists(),'Network changed during guard validation')
        verify_backup()
        check_endpoint(ep)
        require(recovery.read_filter()==prepared,'Журнал фильтра изменился до установки')
        (STATE / 'snapshot').rename(pending)
        run('nft', '-f', '-', data=guard.rules(token,ep))
        identity = guard.verify_guard(token,ep)
        guarded = recovery.record_filter(token,'guarded',ep,identity)
        probe(ep)
        links(guests)
        require(snapshot() == profiles, 'Uplink changed after SOCKS probe')
        check_endpoint(ep)
        require(recovery.read_filter()==guarded,'Журнал фильтра изменился до отключения')
        disconnecting = []
        for dev, entry in profiles.items():
            require(run('nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', dev) == entry['uuid'],
                    f'Active profile changed on {dev}')
            # Record intent before nmcli so a killed process can still be recovered.
            disconnecting.append(dev)
            journal = STATE / 'disconnecting.tmp'
            journal.write_text(json.dumps(disconnecting))
            journal.replace(STATE / 'disconnecting')
            print('[STEP] Отключение проверенного подключения NetworkManager', file=sys.stderr, flush=True)
            run('nmcli', '-w', '10', 'device', 'disconnect', dev)
        links(guests)
        require(not defaults(), 'IPv4 or IPv6 default remains')
        probe(ep)
        signal.alarm(30)
        confirm()
        signal.alarm(15)
        require(guard.verify_guard(token,ep)==identity,'Таблица фильтра заменилась')
        require(not defaults(), 'Default route returned')
        probe(ep)
        check_links()
        links(guests)
        check_endpoint(ep)
        require(guard.verify_guard(token,ep)==identity,'Таблица фильтра заменилась')
        require(not defaults(), 'Default route returned during final probe')
        source, saved, affected, receipt = recovery.load_snapshot()
        require(source==pending and saved==profiles and affected==profiles and receipt==guarded,
                'Журнал изменился до подтверждения')
        verify_backup()
        print('[STEP] Финальные проверки прошли. Фиксация Blind Host', file=sys.stderr, flush=True)
        pending.rename(MARKER)
    finally:
        signal.alarm(0)
        if pending.exists():
            print('Переход не завершён. Восстанавливаю Development mode.', file=sys.stderr)
            restore(token)


def status(config, ep):
    require(not os.path.lexists('/etc/netvm-gateway.enabled'),'Найден устаревший маркер')
    source = recovery.snapshot_file()
    if source is not None:
        require(source==MARKER,'Возврат не завершён. Проверьте локальный журнал.')
        _, profiles, _, receipt = recovery.load_snapshot()
        require((receipt['ip'],receipt['port'])==ep,'Адрес или порт SOCKS не соответствует переходу')
        require(guard.verify_guard(receipt['token'],ep)==receipt['handle'],'Заменена таблица фильтра')
        require(not defaults(),'Unexpected default route')
        print('[OK] Фильтр соответствует переходу. Маршрутов по умолчанию нет.')
        verify_backup()
        recovery.check_profiles(profiles,profiles)
        print('[OK] Снимок, профили и локальная копия восстановления проверены.')
    else:
        require(not guard.exists(),'Unexpected guard')
    guests = verify(config)
    links(guests)
    probe(ep)
    links(guests)
    check_endpoint(ep)
    if source:
        require(recovery.read_filter()==receipt and guard.verify_guard(receipt['token'],ep)==receipt['handle']
                and not defaults(),
                'Фильтр или маршруты изменились во время проверки')
    print('OK:', 'Blind Host, SOCKS доступен' if source else 'Development, SOCKS доступен')


def main():
    os.environ['LC_ALL'] = 'C'
    os.umask(0o077)
    action = sys.argv[1]
    config = dict(zip(('USB_PCI_BDF','USB_PCI_ID','USB_IOMMU_GROUP','USB_PCI_PATH'), sys.argv[2:], strict=True))
    if action == 'dev-status':
        # The installer already holds a shared Development lock. Never upgrade
        # or release it to run the guest and SOCKS checks.
        with development.LOCK.open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            development.check()
            status(config, endpoint.deployed())
        return
    # Status is a reader, like the live SOCKS viewer. Opening with 'w' or
    # changing permissions here would affect other users even on a failed check.
    with development.LOCK.open('a') as lock:
        mode = fcntl.LOCK_SH if action=='status' else fcntl.LOCK_EX
        fcntl.flock(lock, mode | fcntl.LOCK_NB)
        ep = endpoint.deployed()
        print('[SOCKS]', ep.uri, flush=True)
        if action == 'status':
            status(config,ep)
            return
        profiles, guests = prepare(config,ep)
        if action == '--check':
            print('Проверки до переключения пройдены. Сеть не менялась.')
            return
        require(action == 'enable' and sys.stdin.isatty(), 'Expected local terminal')
        require(input('Локальная консоль и резервная копия готовы. Включить только SOCKS? [YES] ') == 'YES',
                'Cancelled')
        check_endpoint(ep)
        require(prepare(config,ep) == (profiles, guests), 'Network changed during confirmation. Repeat checks.')
        os.fchmod(lock.fileno(),0o600)
        STATE.mkdir(mode=0o700, exist_ok=True)
        switch(profiles,ep,guests)
        print('Blind Host включён. Для возврата используйте scripts/disable_gateway.sh')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, EOFError, ParseError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
