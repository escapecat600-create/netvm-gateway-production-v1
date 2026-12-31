"""Self-contained local rollback, also copied into root-owned /run."""
from contextlib import contextmanager
import fcntl
from ipaddress import IPv4Address, IPv4Network
import os
import json
import re
from pathlib import Path
import subprocess
import sys
import time

STATE = Path('/run/netvm-transition')
MARKER = Path('/run/netvm-gateway.enabled')


def command(*args):
    return subprocess.check_output(args, timeout=40, text=True).strip()


TARGETS = {'-4': ('1.1.1.1','149.112.112.112'),
           '-6': ('2606:4700:4700::1111','2620:fe::fe')}
DEFAULTS = ('default','0.0.0.0/0','::/0')
HALVES = ('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1')


def route_fields(route):
    if (not route.get('dev') or route.get('type','unicast')!='unicast'
            or route.get('nexthops') or route.get('nhid') or route.get('via')):
        raise ValueError(f'Неоднозначный маршрут {route}')
    return {key:route.get(key) for key in ('dev','gateway','table','metric','prefsrc','src','dst')}


def routing_context(families, runner):
    result = {}
    for family in sorted(set(families)):
        rules = json.loads(runner('ip','-j',family,'rule','show'))
        if not isinstance(rules,list) or not rules:
            raise ValueError('Не удалось проверить правила выбора маршрутов')
        paths = {}
        for address in TARGETS[family]:
            route, = json.loads(runner('ip','-j',family,'route','get',address))
            paths[address] = route_fields(route)
        result[family] = dict(rules=rules, paths=paths)
    return result


def defaults():
    return [(family, route) for family in TARGETS
            for route in json.loads(command('ip', '-j', family, 'route', 'show', 'table', 'all'))
            if route.get('dst') in DEFAULTS + HALVES]


def match(left, right):
    return {'match': {'op': '==', 'left': left, 'right': right}}


def payload(proto, field):
    return {'payload': {'protocol': proto, 'field': field}}


def endpoint_pair(ip, port):
    """Local validation also used by the standalone rollback under /run."""
    if (type(ip) is not str or IPv4Address(ip) not in IPv4Network('10.137.0.0/24')
            or ip in ('10.137.0.0','10.137.0.2','10.137.0.255')
            or type(port) is not int or not 1024 < port <= 65535):
        raise ValueError('Недопустимый адрес или порт SOCKS')
    return ip, port


def validate(items, ep, chain_name="output", extra=()):
    ip, port = endpoint_pair(*ep)
    items = [i for i in items if 'metainfo' not in i]
    if [list(i) for i in items] != [['table'], ['chain']] + [['rule']] * (2 + len(extra)):
        raise ValueError('Unexpected guard objects')
    chain = items[1]['chain']
    if (chain['name'], chain['type'], chain['hook'], chain['prio'], chain['policy']) != (
            chain_name, 'filter', 'output', -150, 'drop') or items[0]['table'].get('flags'):
        raise ValueError('Wrong guard chain or table flags')
    oif = {'meta': {'key': 'oifname'}}
    expected = [
        [match(oif, 'lo'), {'accept': None}],
        [match(oif, 'virbr-netvm'), match(payload('ip', 'saddr'), '10.137.0.2'),
         match(payload('ip', 'daddr'), ip),
         match(payload('tcp', 'dport'), port), {'accept': None}]]
    for item, expr in zip(items[2:], expected + list(extra)):
        if item['rule']['chain'] != chain_name or item['rule']['expr'] != expr:
            raise ValueError('Wrong guard rules')


def guard_chain(token):
    if not re.fullmatch('[a-f0-9]{32}',token):
        raise ValueError('Некорректный идентификатор перехода')
    return 'output_'+token


LEASE_SECONDS = 180


def lease_rules(profiles, token):
    """Only disconnected interfaces. The kernel expires access even after SIGKILL."""
    chain = guard_chain(token)
    lines, expressions = [], []
    for family, dev in lease_devices(profiles).items():
        v4 = family == '-4'
        name = 'lease'+family[1:]+'_'+token
        lines.append(f'create set inet netvm_guard {name} {{ type ifname; flags timeout; }}')
        lines.append(f'add element inet netvm_guard {name} {{ "{dev}" timeout {LEASE_SECONDS}s }}')
        proto, sport, dport = ('ipv4',68,67) if v4 else ('ipv6',546,547)
        prefix = f'add rule inet netvm_guard {chain} oifname @{name}'
        iface = match({'meta':{'key':'oifname'}}, '@'+name)
        lines.append(f'{prefix} meta nfproto {proto} udp sport {sport} udp dport {dport} accept')
        expressions.append([iface, match({'meta':{'key':'nfproto'}},proto),
                            match(payload('udp','sport'),sport), match(payload('udp','dport'),dport),
                            {'accept':None}])
        if not v4:
            for n in (131,132,133,135,136,143):
                lines.append(f'{prefix} icmpv6 type {n} accept')
                expressions.append([iface,match(payload('icmpv6','type'),n),{'accept':None}])
    return ''.join(line+'\n' for line in lines), expressions


def lease_devices(profiles):
    devices = {}
    for dev, entry in profiles.items():
        if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', dev):
            raise ValueError(f'Unsupported interface name: {dev!r}')
        for family in entry['families']:
            if family not in TARGETS or family in devices:
                raise ValueError('Неоднозначный интерфейс DHCP')
            devices[family] = dev
    return dict(sorted(devices.items()))


def handle(item):
    value = item.get('handle')
    if type(value) is not int or value <= 0:
        raise ValueError('Не удалось установить handle объекта nft')
    return value


def nft_objects(raw):
    data = json.loads(raw)
    items = data.get('nftables') if isinstance(data,dict) else None
    if not isinstance(items,list) or any(
            not isinstance(item,dict) or len(item)!=1 or not isinstance(next(iter(item.values())),dict)
            for item in items):
        raise ValueError('Неверный формат ответа nft')
    return [item for item in items if 'metainfo' not in item]


def has_guard(raw):
    found = False
    for item in nft_objects(raw):
        table = item.get('table')
        if not table or not all(isinstance(table.get(k),str) and table[k] for k in ('family','name')):
            raise ValueError('Не удалось проверить список таблиц nft')
        if table['name']=='netvm_guard':
            if found or table['family']!='inet':
                raise ValueError('Неоднозначная таблица netvm_guard')
            found = True
    return found


def inspect_guard(profiles, token, ep, *, active=False):
    """Validate the base policy, timeout sets and dependent rules, including after a crash."""
    items = nft_objects(command('nft','-j','-a','-n','list','table','inet','netvm_guard'))
    plain = [i for i in items if 'set' not in i]
    sets = [i['set'] for i in items if 'set' in i]
    devices = lease_devices(profiles)
    allowed = {'lease'+fam[1:]+'_'+token:(fam,dev) for fam,dev in devices.items()}
    enabled = {}
    for spec in sets:
        name = spec['name']
        if (name not in allowed or spec.get('type')!='ifname' or spec.get('flags')!=['timeout']
                or spec.get('family')!='inet' or spec.get('table')!='netvm_guard'):
            raise ValueError('Неожиданный набор DHCP')
        family,dev = allowed.pop(name)
        enabled.setdefault(dev,{'families':[]})['families'].append(family)
        elements = spec.get('elem',[])
        if not elements and not active:
            continue  # An expired set permits no traffic.
        element, = elements
        meta = element['elem']
        if (meta['val']!=dev or meta.get('timeout')!=LEASE_SECONDS or type(meta.get('expires')) is not int
                or not 0 <= meta['expires'] <= LEASE_SECONDS):
            raise ValueError('Неверный интерфейс или срок разрешения DHCP')
        if active and not meta['expires']:
            raise ValueError('Истёк срок разрешения DHCP')
    if active and allowed:
        raise ValueError('Нет ожидаемых наборов DHCP')
    extra = lease_rules(enabled,token)[1]
    validate(plain,ep,guard_chain(token),extra)
    table = plain[0]['table']
    if table.get('name')!='netvm_guard' or table.get('family')!='inet':
        raise ValueError('Неожиданная таблица')
    cleanup = [f"delete rule inet netvm_guard {guard_chain(token)} handle {handle(i['rule'])}"
               for i in plain[4:]]
    cleanup.extend(f"delete set inet netvm_guard {spec['name']}" for spec in sets)
    return handle(table), ''.join(line+'\n' for line in cleanup)


def batch(text):
    subprocess.run(['nft','-f','-'], input=text, text=True, check=True, timeout=15)


def strict_guard(profiles, token, ep, expected=None):
    """Reclaim only our own temporary rules. Never remove the base policy here."""
    current, cleanup = inspect_guard(profiles,token,ep)
    if expected is not None and current!=expected:
        raise RuntimeError('Таблица фильтра заменилась')
    if cleanup:
        batch(cleanup)
        if inspect_guard({},token,ep)!=(current,''):
            raise RuntimeError('Строгий фильтр после DHCP не подтверждён')
    return current


def delete_guard(token, ep, expected):
    if inspect_guard({},token,ep)!=(expected,''):
        raise RuntimeError('Таблица фильтра заменилась перед снятием')
    command('nft','delete','table','inet','handle',str(expected))


def guard_present():
    return has_guard(command('nft', '-j', 'list', 'tables'))


def main_routes():
    return {(family, r.get('dev')) for family, r in defaults()
            if r.get('table', 'main') in ('main', 254) and r.get('type', 'unicast') == 'unicast'}


def selected_profiles(profiles, intended):
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError('Invalid recovery snapshot')
    if (not isinstance(intended, list) or
            any(not isinstance(dev, str) or dev not in profiles for dev in intended) or
            intended != list(profiles)[:len(intended)]):
        raise ValueError('Invalid disconnect journal')
    for dev, entry in profiles.items():
        if (not dev or not isinstance(entry, dict) or not isinstance(entry.get('uuid'), str)
                or not entry['uuid'] or not isinstance(entry.get('families'), list)
                or not entry['families'] or any(f not in ('-4', '-6') for f in entry['families'])):
            raise ValueError('Invalid recovery profile')
    seen = set()
    for dev, entry in profiles.items():
        families = entry['families']
        if (not isinstance(entry.get('context'),dict) or not isinstance(entry.get('routes'),dict)
                or set(families)!=set(entry['context']) or set(families)!=set(entry['routes'])
                or len(families)!=len(set(families)) or seen.intersection(families)):
            raise ValueError('Неполный или неоднозначный снимок маршрутов')
        seen.update(families)
        for family in families:
            ctx = entry['context'][family]
            route = entry['routes'][family]
            if (not isinstance(ctx,dict) or not isinstance(route,dict)
                    or route.get('dev')!=dev or route.get('dst') not in DEFAULTS
                    or not ctx.get('rules') or not isinstance(ctx['rules'],list)
                    or not isinstance(ctx.get('paths'),dict) or set(ctx['paths'])!=set(TARGETS[family])
                    or any(not isinstance(p,dict) or p.get('dev')!=dev or p.get('gateway')!=route.get('gateway')
                           for p in ctx['paths'].values())):
                raise ValueError('Неверные данные пути выхода')
    lease_devices(profiles)
    return {dev: profiles[dev] for dev in intended}


def active_profile(dev):
    return command('nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', dev)


def restore_profiles(profiles, failures, before_up):
    retry = {}
    for dev, entry in profiles.items():
        try:
            active = active_profile(dev)
            if active in ('', '--'):
                before_up()
                command('nmcli', '-w', '30', 'connection', 'up', 'uuid', entry['uuid'], 'ifname', dev)
            elif active != entry['uuid']:
                failures.append(f'Unexpected active profile on {dev}, left unchanged')
        except (OSError, subprocess.SubprocessError) as error:
            print(f'{dev}: {error}', file=sys.stderr)
            retry[dev] = entry
    return retry


def check_connectivity(recovering=True):
    for url in ('https://www.cloudflare.com/cdn-cgi/trace', 'https://api.ipify.org'):
        try:
            status = command('curl', '-q', '--silent', '--show-error', '--fail',
                             '--max-time', '6', '--noproxy', '*', '--proxy', '',
                             '--output', '/dev/null', '--write-out', '%{http_code}', url)
            if status == '200':
                return
            print(f'{url} HTTP {status}', file=sys.stderr)
        except subprocess.SubprocessError as error:
            print(error, file=sys.stderr)
    if not recovering:
        raise RuntimeError('DNS/HTTPS хоста не подтверждены. Остановка до создания LAN или передачи PCI.')
    raise RuntimeError('Guard снят. DNS/HTTPS не подтверждены. Снимок сохранён. Повторите disable_gateway.sh')


def check_profiles(profiles, intended):
    for dev, entry in profiles.items():
        active = active_profile(dev)
        if active != entry['uuid']:
            if dev not in intended or active not in ('','--'):
                raise RuntimeError(f'Unexpected active profile on {dev}, left unchanged')
        # A disconnected device must still have a saved profile to reactivate.
        command('nmcli','-g','connection.id','connection','show','uuid',entry['uuid'])


def check_exits(profiles, complete=False):
    expected = {(family, dev) for dev, entry in profiles.items() for family in entry['families']}
    seen = set()
    for family, row in defaults():
        key = family, row.get('dev')
        if (key not in expected or key in seen or row.get('dst') not in DEFAULTS
                or row.get('table','main') not in ('main',254)):
            raise RuntimeError(f'Неожиданный выход {family} {row}. Проверьте состояние фильтра.')
        route_fields(row)
        seen.add(key)
    if complete and seen != expected:
        raise RuntimeError('Отсутствует исходный маршрут')
    return expected - seen


def compare_paths(profiles):
    expected = {fam: (dev,entry) for dev,entry in profiles.items() for fam in entry['families']}
    rows = defaults()
    if len(rows)!=len(expected) or {fam for fam,_ in rows}!=set(expected):
        raise RuntimeError('Состав маршрутов после восстановления изменился')
    context = routing_context(expected,command)
    for family, row in rows:
        dev, entry = expected[family]
        if (row.get('dst') not in DEFAULTS or row.get('dev')!=dev
                or row.get('table','main') not in ('main',254)):
            raise RuntimeError(f'Неожиданный маршрут {family}')
        previous = entry['context'][family]
        current = context[family]
        if previous['rules']!=current['rules'] or any(
                p['dev']!=dev or p['gateway']!=row.get('gateway') or p['table'] not in (None,'main',254)
                for p in current['paths'].values()):
            raise RuntimeError(f'Изменились правила или путь выхода {family}')
        if entry['routes'][family]!=route_fields(row) or previous!=current:
            print(f'[WARN] {dev} {family} параметры маршрута изменились после подключения. Проверяю связность.',
                  file=sys.stderr)


def record_filter(token, phase, ep, identity=None):
    ip, port = endpoint_pair(*ep)
    receipt = dict(token=token,phase=phase,handle=identity,ip=ip,port=port)
    tmp = STATE/'filter.tmp'
    tmp.write_text(json.dumps(receipt))
    tmp.replace(STATE/'filter.json')
    return receipt


def read_filter():
    def unique_fields(pairs):
        data = dict(pairs)
        if len(data)!=len(pairs):
            raise ValueError('Повторяющиеся поля в журнале фильтра')
        return data

    token = (STATE/'token').read_text()
    guard_chain(token)
    receipt = json.loads((STATE/'filter.json').read_text(),object_pairs_hook=unique_fields)
    if not isinstance(receipt,dict) or set(receipt)!={'token','phase','handle','ip','port'}:
        raise ValueError('Неполный журнал фильтра. Для старого перехода используйте его копию recovery.py')
    endpoint_pair(receipt['ip'],receipt['port'])
    phase = receipt['phase']
    if (receipt['token']!=token or phase not in ('prepared','guarded','open')
            or phase=='prepared' and receipt['handle'] is not None):
        raise ValueError('Несогласованный журнал фильтра')
    if phase!='prepared':
        handle(receipt)
    return receipt


def snapshot_file():
    paths = (STATE/'pending', MARKER, STATE/'restore')
    found = [path for path in paths if os.path.lexists(path)]
    if len(found)>1:
        raise ValueError('Ожидался один снимок восстановления')
    if not found:
        return None
    if found[0].is_symlink() or not found[0].is_file():
        raise ValueError('Повреждён снимок восстановления')
    return found[0]


def load_snapshot():
    source = snapshot_file()
    if source is None:
        raise ValueError('Нет снимка. Проверьте состояние сети локально.')
    profiles = json.loads(source.read_text())
    intended = json.loads((STATE/'disconnecting').read_text())
    affected = selected_profiles(profiles,intended)
    if source == MARKER and intended != list(profiles):
        raise ValueError('Incomplete disconnect journal for committed transition')
    receipt = read_filter()
    phase = receipt['phase']
    if source==MARKER and phase!='guarded' or phase=='prepared' and intended:
        raise ValueError('Несогласованный журнал фильтра')
    return source,profiles,affected,receipt


@contextmanager
def lease_window(affected, token, ep, identity, missing):
    # A connection which is already active with its original routes needs no exception.
    needed = {}
    for dev, entry in affected.items():
        disconnected = active_profile(dev) in ('','--')
        families = [f for f in entry['families'] if disconnected or (f,dev) in missing]
        if families:
            needed[dev] = dict(families=families)
    if not needed:
        yield needed
        return
    try:
        batch(lease_rules(needed,token)[0])
        current,_ = inspect_guard(needed,token,ep,active=True)
        if current!=identity:
            raise RuntimeError('Таблица фильтра заменилась во время подготовки DHCP')
        yield needed
    finally:
        strict_guard(affected,token,ep,identity)


def reconnect(profiles, affected, token, ep, identity, missing):
    failures = []
    with lease_window(affected,token,ep,identity,missing) as needed:
        def before_up():
            check_exits(profiles)
            current,_ = inspect_guard(needed,token,ep,active=True)
            if identity!=current:
                raise RuntimeError('Нет исходного фильтра перед подключением')
        retry = restore_profiles(affected, failures, before_up)
        if retry:
            print('Повторная проверка NetworkManager для', list(retry), file=sys.stderr)
            time.sleep(2)
            for dev in restore_profiles(retry, failures, before_up):
                failures.append(f'NetworkManager recovery failed on {dev}')
        for _ in range(10):
            missing = check_exits(profiles)
            if not missing:
                break
            time.sleep(1)
        if failures or missing:
            raise RuntimeError(f'Recovery incomplete: {failures}, missing routes {missing}. Retry disable_gateway.sh')


def confirm_development(source, profiles):
    """Retire the journal only after positive evidence of an already restored network."""
    if guard_present():
        raise RuntimeError('netvm_guard remains installed')
    print('[STEP] Guard отсутствует. Проверка DNS и прямого HTTPS в Development.', file=sys.stderr)
    check_profiles(profiles,[])
    compare_paths(profiles)
    check_connectivity()
    check_profiles(profiles,[])
    compare_paths(profiles)
    if guard_present():
        raise RuntimeError('netvm_guard returned during recovery')
    if snapshot_file()!=source or json.loads(source.read_text())!=profiles:
        raise RuntimeError('Снимок изменился во время возврата')
    source.unlink()
    print('Guard отсутствует. Профили, маршруты и HTTPS проверены.')


def verify_open():
    if not sys.stdin.isatty() or os.getenv('SSH_CONNECTION'):
        raise ValueError('Нужна локальная консоль')
    source, profiles, _, _ = load_snapshot()
    confirm_development(source,profiles)


def restore(token=None):
    pending = STATE/'pending'
    # Only an uncommitted attempt is owned by systemd. The atomic rename to
    # enabled or restore revokes that authority, even after a manual failure.
    if token is not None and (not pending.exists() or (STATE/'token').read_text()!=token):
        return
    source,profiles,affected,receipt = load_snapshot()
    if token is None and source != STATE/'restore':
        source = source.rename(STATE/'restore')
    key, phase = receipt['token'],receipt['phase']
    ep = receipt['ip'], receipt['port']
    print('[STEP] Проверка NetworkManager и принадлежности фильтра', file=sys.stderr, flush=True)
    for attempt in range(2):
        try:
            check_profiles(profiles,affected)
            break
        except subprocess.SubprocessError as error:
            if attempt:
                raise
            print(f'[WARN] {error}. Повтор проверки NetworkManager.',file=sys.stderr)
            time.sleep(2)
    guarded = guard_present()
    if not guarded:
        print('[WARN] Фильтр отсутствует. Прямой выход может быть открыт.',file=sys.stderr)
    missing = check_exits(profiles)
    if guarded:
        if phase=='open':
            raise RuntimeError('После снятия появился новый фильтр. Изменения запрещены.')
        identity = strict_guard(affected,key,ep,receipt['handle'])
        if phase=='prepared':
            # Interrupted after installing the table but before persisting its handle.
            receipt = record_filter(key,'guarded',ep,identity)
        print('[STEP] Восстановление подключений под фильтром', file=sys.stderr, flush=True)
        reconnect(profiles,affected,key,ep,identity,missing)
    elif phase=='guarded':
        raise RuntimeError('Ожидался активный фильтр. Подключения не изменены. После ручного возврата исходных путей используйте disable_gateway.sh --verify-open.')
    # No activation for a failed install or a retry after successful guard removal.
    check_profiles(profiles,[])
    compare_paths(profiles)
    check_exits(profiles,complete=True)
    if guarded:
        if read_filter()!=receipt:
            raise RuntimeError('Журнал фильтра изменился при возврате')
        print('[WARN] Пути проверены. Открываю выход в Development.', file=sys.stderr,flush=True)
        delete_guard(key,ep,identity)
        record_filter(key,'open',ep,identity)
    confirm_development(source,profiles)


def check_backup():
    if read_filter()['phase']!='prepared':
        raise RuntimeError('Журнал фильтра не подготовлен')
    profiles = json.loads((STATE / 'snapshot').read_text())
    selected_profiles(profiles, [])
    routes = main_routes()
    if guard_present():
        raise RuntimeError('Unexpected guard during recovery check')
    for dev, entry in profiles.items():
        active = command('nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', dev)
        if active != entry['uuid'] or any((f, dev) not in routes for f in entry['families']):
            raise RuntimeError(f'Cannot verify backup for {dev}')


def acquire(lock, seconds=30):
    end = time.monotonic()+seconds
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic()>=end:
                raise RuntimeError('Блокировка перехода занята. Проверьте запущенные операции и повторите возврат.')
            time.sleep(.25)


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--check']:
            check_backup()
        else:
            with open('/run/netvm-transition.lock', 'a') as lock:
                acquire(lock)
                if sys.argv[1:]==['--verify-open']:
                    verify_open()
                else:
                    restore(*sys.argv[1:])
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}. Возврат не подтверждён. Сохраните журнал и проверьте сеть локально.')
