"""Development only. Join one registered additional gateway to the primary and uplink."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from xml.etree import ElementTree as ET

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

import admin_key
import check_freebsd as guest
import development
import endpoint
import firewall_os
import first_setup
from gateway_nodes import ROLES
import locations
import parallel_service
import parallel_link
import parallel_platform
import parallel_alpine as alpine
import parallel_boot
import parallel_disk as disk
import parallel_domain as runtime
import parallel_journal as journal
import parallel_profile as profiles
import parallel_slots
from pci_audit import require
import prepare_lan as lan
import service_state
import socks_auth
import ssh_access as access
from state_file import write_json
import transition
import verify_freebsd as verify

SCRIPTS = profiles.ROOT/'scripts'


def primary_audit():
    subprocess.run([SCRIPTS/'status_audit.sh','--dev'],check=True,timeout=240)


def primary_check():
    primary_audit()
    transition.probe(endpoint.deployed())


def check_helper(ssh, profile, net, *, recovery=False):
    """Check the offline registration before creating any link on the host."""
    alpine.available(ssh)
    registered = json.loads(lan.run('sudo','python3','-B',str(SCRIPTS/'sys_net_disk.py'),'--parallel-info'))
    p = profiles.for_profile(profile)
    expected_mac = p.mac(profile['uuid'],'alpine')
    # During recovery the installed implementation may predate a source update.
    # Its digest is still pinned by the protected registration on the host.
    digest = registered.get('sha256')
    require(isinstance(digest,str) and len(digest)==64 and all(c in '0123456789abcdef' for c in digest),
            'Повреждён хеш помощника Alpine')
    require(parallel_link.registered(p.node,registered,net,expected_mac,digest,recovery),
            f'Для {p.NAME} нужна регистрация в Alpine. Проверьте ./install.sh --prepare-parallel при штатной остановке.')
    require(access.output(*ssh,'sha256sum '+alpine.HELPER).split()==[digest,alpine.HELPER],
            'Версия помощника в работающей Alpine отличается от проверенной копии.')


def report(*parts, file=None):
    """Losing the journal reader must never interrupt resource cleanup."""
    try:
        print(*parts, file=file, flush=True)
    except (OSError,ValueError):
        pass


def policy(ssh, action, profile, mac):
    p = profiles.for_profile(profile)
    port = parallel_link.port(p.node)
    client,busy = port.client,port.busy
    # Only the exact busy response proves that the helper refused the request
    # before dispatch. Never replay a mutation on timeout or lost SSH reply.
    for delay in (0.25,0.5,1,2,None):
        try:
            with redirect_stdout(StringIO()) as output:
                phase = client.run(ssh,action,profile['token'],mac)
        except ValueError as error:
            if str(error)!=busy or delay is None:
                raise
            report(f'[WAIT] {p.NAME}. Блокировка Alpine занята, повтор через {delay} с.')
            time.sleep(delay)
        else:
            if output.getvalue():
                report(output.getvalue().rstrip())
            return phase


def snapshot(before, profile):
    p = profiles.for_profile(profile)
    folder = Path(tempfile.mkdtemp(prefix='before-parallel-',dir=p.ROOT/'build'))
    write_json(folder/'routes.json',before,replace=False)
    for name in ('sys-firewall','sys-net'):
        for options,suffix in (((),''),(('--inactive',),'-inactive')):
            (folder/(name+suffix+'.xml')).write_text(lan.virsh('dumpxml',name,*options))
    for name in (lan.LAN,lan.WAN):
        (folder/(name+'.xml')).write_text(lan.virsh('net-dumpxml',name))
    if runtime.present(profile):
        (folder/(p.NAME+'.xml')).write_text(lan.virsh('dumpxml',p.NAME))
    if runtime.linked(profile):
        (folder/(p.LINK+'.xml')).write_text(lan.virsh('net-dumpxml',p.LINK))
    for source in (p.PROFILE,p.BUNDLE/'receipt.json',p.BINDING,p.CONFIGURED):
        if os.path.lexists(source):
            firewall_os._read(source)
            (folder/source.name).write_bytes(source.read_bytes())
    print('[OK] Снимок сетей, XML и профиля',folder)


def primary_ssh(tmp, primary):
    fw,fw_pin,fw_line = access.pinned('sys-firewall',primary.ip)
    net,net_pin,net_line = access.pinned('sys-net',access.NET)
    require(fw_line and net_line,'Сначала подтвердите ключи обеих ВМ через ./install.sh --start')
    config = tmp/'primary.conf'
    access.configure(config,fw_pin,net_pin,primary.ip)
    return fw,net,['ssh','-F',str(config),access.NET]


def tap_stats(tap):
    """Read only the LAN TAP selected by the verified live filter binding."""
    path = runtime.SYS_NET/tap
    require((path/'master').resolve(strict=True).name==lan.BRIDGE,
            f'Изменился мост интерфейса {tap}')
    fields = ('brport/state','brport/broadcast_flood','statistics/tx_packets',
              'statistics/rx_packets','statistics/tx_dropped')
    return tuple(int((path/name).read_text()) for name in fields)


def wait_key(profile,starting,tap,observe):
    p = profiles.for_profile(profile)
    ep = p.pair(profile)
    if tap:
        _,_,tx0,rx0,drops0 = tap_stats(tap)
        next_report = 0
    deadline = time.monotonic()+(180 if starting else 0)
    while True:
        try:
            return guest.probe(p.mac(profile['uuid'],'lan'),direct_arp=True,host=ep.ip)
        except guest.NotReady as error:
            if observe and observe():
                raise ValueError(f'{p.NAME} остановилась до запуска сети. Консоль запрашивает ручную '
                                 'проверку FFS. После выключения проверьте копию диска.') from error
            now = time.monotonic()
            if tap and (now>=next_report or now>=deadline):
                state,flood,tx,rx,drops = tap_stats(tap)
                print(f'[LAN] {p.NAME} {tap} state={state} broadcast_flood={flood} '
                      f'к ВМ={tx-tx0} от ВМ={rx-rx0} tx_dropped={drops-drops0}',flush=True)
                next_report = now+30
            if now >= deadline:
                raise
            print(f'[WAIT] {p.NAME}. {error}',flush=True)
            time.sleep(3)


def gateway_ssh(tmp, profile, *, starting, tap=None, trace_boot=False):
    p = profiles.for_profile(profile)
    ep = p.pair(profile)
    pin = verify.pin_path(profile['uuid'])
    with (parallel_boot.watch(profile['uuid']) if starting and trace_boot else nullcontext()) as observe:
        line = wait_key(profile,starting,tap,observe)
    verify.compare_keys(line,[p.receipt(profile)[0]['host_key']],ep.ip)
    require(access.identity(p.NAME)==profile['uuid'],f'Изменился UUID {p.NAME}')
    if not verify.accepted(pin,line):
        require(starting,f'Не найден подтверждённый ключ {p.NAME}')
        verify.approve(pin,line,persistent=True)
    config = tmp/'gateway.conf'
    access.configure(config,pin,None,ep.ip)
    ssh = ['ssh','-F',str(config),ep.ip]
    access.output(*ssh,parallel_platform.resolve(p.node).login_checks(ep.ip,node=p.node))
    print(f'[OK] Ключ, ОС, интерфейсы и шлюз {p.NAME} подтверждены.')
    return ssh


def check_free(profile,peers):
    p = profiles.for_profile(profile)
    ep = p.pair(profile)
    guest = ET.fromstring(lan.virsh('dumpxml',peers['net_uuid']))
    require(guest.findtext('uuid')==peers['net_uuid'] and guest.findtext('name')=='sys-net'
            and parallel_slots.free_ports(guest),
            'Нет свободного виртуального PCIe-порта sys-net. При плановой остановке проверьте --prepare-parallel.')
    transition.check_proxy_route(ep)
    require(shutil.which('arping'),'Нужен arping для проверки свободного IP')
    result = subprocess.run(['sudo','arping','-D','-I',lan.BRIDGE,'-c','3','-w','5',ep.ip],timeout=30)
    require(result.returncode==0,'Адрес шлюза занят или проверка ARP завершилась ошибкой')
    addresses = {p.mac(profile['uuid'],side) for side in ('lan','wan','alpine','bridge')}
    require(len(addresses)==4 and peers['lan_peer'] not in addresses,'Конфликт новых MAC')
    for uid in (peers['primary_uuid'],peers['net_uuid']):
        macs = ET.fromstring(lan.virsh('dumpxml',uid)).findall('devices/interface/mac')
        require(not any(m.get('address') in addresses for m in macs),'MAC уже занят основной ВМ')


def check_link(profile):
    p = profiles.for_profile(profile)
    runtime.check_link(profile)
    row, = json.loads(lan.run('ip','-j','address','show','dev',p.BRIDGE))
    require(row['address']==p.mac(profile['uuid'],'bridge') and 'UP' in row['flags']
            and not row.get('master') and not row['addr_info'],
            'На отдельном мосту обнаружен IP Fedora или неожиданные параметры')
    # Use the same terminal sudo session as the primary bridge check. A
    # separate graphical polkit challenge can time out during startup.
    lan.run('sudo','firewall-cmd','--zone=drop','--query-interface='+p.BRIDGE)


def cleanup_record(stage, rollback):
    """A full disk must not prevent rollback of a change already made."""
    try:
        journal.record(stage)
    except (OSError,ValueError) as error:
        if not rollback:
            raise
        report(f'[WARN] Не удалось записать этап отката {stage}.',error,file=sys.stderr)


def remove(profile, binding, ssh, *, revoke=True, owned=None):
    """Stop only a verified transient guest. Never tear down a busy link."""
    p = profiles.for_profile(profile)
    net = binding['net_uuid']
    require(p.load(recovery=True)==profile and p.binding(profile)==binding,'Изменилось состояние выбранного шлюза')
    rollback = owned is not None

    def perform(stage, command, *args):
        cleanup_record(stage,rollback)
        command(*args)
        cleanup_record(stage+'-done',rollback)

    if not rollback or 'create' in owned:
        perform('shutdown',runtime.shutdown,profile)
    elif 'attach' in owned:
        require(not runtime.present(profile),'Нет подтверждения создания ВМ этим запуском')
    if (not rollback or 'attach' in owned) and runtime.attached(profile,net):
        if revoke:
            perform('disable',policy,ssh,'disable',profile,binding['wan_peer'])
        perform('detach',runtime.detach,profile,net)
    if not rollback or 'link' in owned:
        perform('remove',runtime.remove_link,profile)


def routes_ok(before):
    require(lan.unchanged(before,lan.routes()),'Изменились пути выхода Fedora. Проверьте снимок локально.')


def check_primary(primary,fw,before,pub):
    require(socks_auth.load(primary) is None,'Дополнительный маршрут поддерживает только основной стенд iponly')
    require(lan.defaults(before) and lan.paths(before),'Нет проверяемого исходного пути выхода Fedora')
    require(first_setup.existing(pub)==fw,'FreeBSD отличается от сохранённой установки')
    return firewall_os.public_key(pub.read_text())


def configured(p,binding,*,required):
    if os.path.lexists(p.CONFIGURED):
        require(firewall_os._read(p.CONFIGURED)[0]==binding,
                f'Запись настройки {p.NAME} относится к другому диску')
        return True
    require(not required,f'Нет записи настройки {p.NAME}. Выполните ./netvm parallel configure --node {p.NAME}')
    return False


def check_active(profile,binding,ssh):
    p = profiles.for_profile(profile)
    check_link(profile)
    runtime.verify_filters(profile,binding)
    require(policy(ssh,'check',profile,binding['wan_peer'])=='committed',
            f'Незавершённое подключение. Выполните ./netvm parallel stop --node {p.NAME}')


def probe_all(endpoints):
    """Run only the independent HTTPS requests concurrently. No shared SSH or sudo."""
    failures = []
    with ThreadPoolExecutor(max_workers=len(endpoints)) as pool:
        jobs = {name:pool.submit(transition.probe,ep) for name,ep in endpoints.items()}
        for name,job in jobs.items():
            try:
                job.result()
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
                failures.append(name)
                print(f'[FAIL] HTTPS через {name}. {error}',file=sys.stderr)
            else:
                print(f'[OK] HTTPS через {name} {endpoints[name].uri}')
    require(not failures,'Проверка HTTPS не пройдена через '+', '.join(failures))


def status_all(tmp,selected,pub):
    """Require the full deployment on both sides of the concurrent probes."""
    primary = endpoint.deployed()
    fw,net,ssh = primary_ssh(tmp,primary)
    before = lan.routes()
    admin = check_primary(primary,fw,before,pub)
    endpoints = {'sys-firewall':primary}
    for p,profile in selected.items():
        require(profile['admin']==admin and profile['primary']==primary.uri,
                f'Сменился ключ администратора или основной адрес для {p.NAME}')
        endpoints[p.NAME] = p.pair(profile)

    def inspect():
        require(endpoint.deployed()==primary and access.identity('sys-firewall')==fw
                and access.identity('sys-net')==net,'Сменилась основная пара')
        bindings = {}
        for p,profile in selected.items():
            print(f'[STEP] Проверка {p.NAME}',flush=True)
            require(p.load()==profile and runtime.present(profile) and runtime.attached(profile,net),
                    f'Не подтверждён работающий маршрут {p.NAME}')
            peers = disk.machine(profile,fw,net)
            binding = disk.verify(profile,peers,running=True)
            configured(p,binding,required=True)
            check_helper(ssh,profile,net)
            check_active(profile,binding,ssh)
            bindings[p] = binding
        return bindings

    try:
        initial = inspect()
        primary_audit()
        for p,profile in selected.items():
            folder = tmp/p.NAME
            folder.mkdir(mode=0o700)
            gateway_ssh(folder,profile,starting=False)
        routes_ok(before)
        print('[STEP] Одновременная проверка HTTPS через все SOCKS',flush=True)
        probe_all(endpoints)
        require(inspect()==initial,'Изменились регистрации дополнительных ВМ')
        primary_audit()
    finally:
        routes_ok(before)
    print(f'[OK] HTTPS подтверждён через все SOCKS ({len(endpoints)}). Пути выхода Fedora сохранились.')


def probe_start(p, ep, ssh):
    """Alpine only brings up a new WAN after SSH identity checks."""
    diagnostic = parallel_platform.resolve(p.node).dns_diagnostic
    started = time.monotonic()
    for attempt in range(9):
        try:
            transition.probe(ep)
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as error:
            if not transition.temporary_proxy_error(error) or attempt==8 or time.monotonic()-started>=35:
                raise
            if not attempt and diagnostic and getattr(error,'returncode',None)==97:
                # Check the same fallback name on the pinned guest. No DNS on Fedora.
                print(f'[WAIT] {p.NAME}. SOCKS пока не открыл соединение. Проверяю DNS из гостя.',flush=True)
                try:
                    answer = access.output(*ssh,diagnostic,timeout=12)
                except subprocess.TimeoutExpired:
                    print(f'[DNS] {p.NAME}. Истекло время диагностики DNS по SSH.',flush=True)
                else:
                    print(f'[DNS] {p.NAME}. '+('Получен IPv4.' if answer else 'Нет ответа с IPv4.'),flush=True)
            if time.monotonic()-started+4>=35:
                raise
            print(f'[WAIT] {p.NAME}. Следующая проверка SOCKS через 4 с.',flush=True)
            time.sleep(4)
            if time.monotonic()-started>=35:
                raise
        else:
            if attempt:
                print(f'[OK] {p.NAME}. HTTPS прошёл с попытки {attempt+1} за {time.monotonic()-started:.1f} с.')
            return


def launch(action,tmp,profile,peers,ssh,before,*,running,trace_boot=False):
    p = profiles.for_profile(profile)
    ep = p.pair(profile)
    net,fw = peers['net_uuid'],peers['primary_uuid']
    mac = peers['wan_peer']
    starting = action=='start' and not running
    if starting:
        require(not runtime.linked(profile) and not runtime.attached(profile,net),
                f'Остатки предыдущего запуска. Сначала ./netvm parallel stop --node {p.NAME}')
        check_free(profile,peers)
        journal.record('provision')
        binding = disk.provision(profile,peers)
        journal.bind(binding)
        journal.record('provision-done')
    else:
        require(running and runtime.attached(profile,net),f'Сначала запустите ./netvm parallel start --node {p.NAME}')
        binding = disk.verify(profile,peers,running=True)
        journal.bind(binding)
    installed = configured(p,binding,required=running and action!='configure')
    configure = action=='configure' or (starting and not installed)
    if configure:
        source = parallel_service.prepare(p)
    if action!='status':
        snapshot(before,profile)
    def check_policy(command):
        return policy(ssh,command,profile,mac)
    def verify_pair():
        require(p.load()==profile and p.binding(profile)==binding and disk.machine(profile,fw,net)==peers,
                'Изменились параметры маршрута')
        check_link(profile)
        runtime.verify_filters(profile,binding)
        if starting and installed:
            probe_start(p,ep,guest_ssh)
        else:
            transition.probe(ep)
        primary_check()
        routes_ok(before)

    owned = set()
    uncertain = False
    def acquire(stage, command, *args):
        nonlocal uncertain
        # Mark ownership on successful libvirt submission, before XML and
        # filter verification can fail. Refuse existing matching resources.
        journal.record(stage)
        try:
            result = command(*args,acquired=lambda: owned.add(stage))
        except (OSError,subprocess.SubprocessError,KeyboardInterrupt):
            # A timed-out libvirt call may still complete. Do not remove its
            # parent bridge or guess whether this process created the guest.
            uncertain = stage not in owned
            if uncertain:
                report(f'[WARN] Нет подтверждения libvirt на этапе {stage}. '
                       f'Сверьте состояние и выполните ./netvm parallel stop --node {p.NAME}.',file=sys.stderr)
            raise
        owned.add(stage)
        journal.record(stage+'-done')
        return result

    enabled = stale = False
    try:
        if starting:
            routes_ok(before)
            print(f'[STEP] Отдельный сегмент {p.LINK} и временная карта Alpine')
            acquire('link',runtime.ensure_link,profile)
            check_link(profile)
            acquire('attach',runtime.attach,profile,net)
            stale = check_policy('preflight')!='absent'
            require(not stale,f'У Alpine остались правила {p.NAME}. Сохранена карта для проверенной остановки. '
                    f'Выполните ./netvm parallel stop --node {p.NAME}')
            tap = acquire('create',runtime.create,profile,binding)
        else:
            check_active(profile,binding,ssh)
        guest_ssh = gateway_ssh(tmp,profile,starting=starting,tap=tap if starting else None,trace_boot=trace_boot)
        if starting:
            routes_ok(before)
            journal.record('enable')
            enabled = True
            require(check_policy('enable')=='pending','Ожидалось временное разрешение в Alpine')
            journal.record('enable-done')
        if configure:
            journal.record('configure')
            parallel_service.resolve(p.node).apply(tmp/'gateway.conf',guest_ssh,p,profile,peers,source)
            journal.record('configure-done')
        verify_pair()
        if starting:
            require(check_policy('check')=='pending','Истекло временное разрешение Alpine')
            journal.record('commit')
            require(check_policy('commit')=='committed','Alpine не подтвердила активацию')
            journal.record('commit-done')
        require(check_policy('check')=='committed','Alpine не подтвердила правила выбранного маршрута')
        routes_ok(before)
        if configure and not installed:
            journal.record('receipt')
            write_json(p.CONFIGURED,binding,replace=False)
            journal.record('receipt-done')
            routes_ok(before)
    except BaseException:
        if starting and owned and not stale and not uncertain:
            report('[WARN] Ошибка запуска. Убираю только ресурсы выбранного маршрута.',file=sys.stderr)
            try:
                remove(profile,binding,ssh,revoke=enabled,owned=owned)
                cleanup_record('rollback-done',True)
                report(f'[OK] Откат запуска {p.NAME} завершён. Диск сохранён.')
            except Exception as error:
                report(f'[FAIL] Откат не подтверждён. Проверьте ./netvm parallel stop --node {p.NAME}.',error,file=sys.stderr)
        raise
    report(f'[OK] Проверены HTTPS через sys-firewall и {p.NAME} и исходные пути выхода Fedora.')
    report('[SOCKS] Основной шлюз',profile['primary'],p.node.role,ep.uri)


def execute(action,tmp,profile,pub,*,trace_boot=False):
    p = profiles.for_profile(profile)
    primary = endpoint.deployed()
    fw,net,ssh = primary_ssh(tmp,primary)
    running = runtime.present(profile)
    before = lan.routes()
    if action=='stop':
        if not running and not runtime.linked(profile) and not runtime.attached(profile,net):
            print('[OK] Дополнительный маршрут уже остановлен.')
            return
        binding = p.binding(profile)
        require(binding['net_uuid']==net and binding['primary_uuid']==fw,'Изменились UUID основной пары')
        journal.bind(binding)
        if runtime.attached(profile,net):
            check_helper(ssh,profile,net,recovery=True)
        snapshot(before,profile)
        # Recovery must also work if the access point or the Internet is down.
        try:
            remove(profile,binding,ssh)
        finally:
            routes_ok(before)
        report(f'[OK] {p.NAME} выключена, дополнительный интерфейс и временная сеть сняты. Диск сохранён.')
        return
    require(check_primary(primary,fw,before,pub)==profile['admin'],'Сменился ключ администратора')
    if not running and action!='start':
        raise ValueError(f'{p.NAME} выключена. Команда запуска ./netvm parallel start --node {p.NAME}')
    check_helper(ssh,profile,net)
    primary_check()
    peers = disk.machine(profile,fw,net)
    try:
        launch(action,tmp,profile,peers,ssh,before,running=running,trace_boot=trace_boot)
    except BaseException:
        # On success launch already made the final check inside the rollback
        # boundary. On failure report any drift without masking its cause.
        try:
            routes_ok(before)
        except Exception as error:
            report('[FAIL] Повторная проверка маршрутов Fedora.',error,file=sys.stderr)
        raise


def interrupt_handler():
    """The terminal and run_log can both deliver the same interrupt."""
    stopping = False
    def interrupted(*_):
        nonlocal stopping
        if not stopping:
            stopping = True
            # Do not let a transient I/O error handler swallow cancellation.
            raise KeyboardInterrupt('Получен сигнал остановки')
    return interrupted


def options(args):
    parser = argparse.ArgumentParser(prog='./netvm parallel',allow_abbrev=False)
    parser.add_argument('action',choices=('start','configure','stop','status','uri','repair'))
    target = parser.add_mutually_exclusive_group()
    profiles.node_argument(target)
    target.add_argument('--all',action='store_true',help='Проверить все SOCKS одновременно (только status)')
    parser.add_argument('--trace-boot',action='store_true',help='Показать этапы загрузки, если драйвер поддерживает наблюдение')
    parser.add_argument('--from-base',action='store_true',
                        help='Восстановить узел из собственной проверенной базы (только repair)')
    opt = parser.parse_args(args)
    if opt.all and opt.action!='status':
        parser.error('--all поддерживается только для status')
    node = profiles.for_node(opt.node)
    if opt.trace_boot and (opt.action!='start' or not parallel_platform.resolve(node.node).trace_boot):
        parser.error('Для этого действия или узла недоступно наблюдение загрузки')
    if opt.action=='repair' and (not getattr(opt,'_node_selected',False)
                                 or parallel_platform.recovery(node) is None):
        parser.error('Для восстановления явно укажите --node с поддержкой repair')
    if opt.from_base and opt.action!='repair':
        parser.error('--from-base поддерживается только для repair')
    return opt


def main(args):
    opt = options(args)
    require(os.geteuid()!=0,'Запускайте от обычного пользователя')
    if opt.action=='uri':
        p = profiles.for_node(opt.node)
        profile = p.load()
        p.receipt(profile)
        print(p.pair(profile).uri)
        return
    require(sys.stdin.isatty() and not os.getenv('SSH_CONNECTION') and 'NETVM_INPUT_FD' not in os.environ,
            'Нужен локальный терминал')
    with development.development(), service_state.setup_lock():
        if opt.action=='start':
            locations.require_no_exchange()
        targets = profiles.NODES.values() if opt.all else (profiles.for_node(opt.node),)
        selected = {}
        for p in targets:
            if opt.action!='stop':
                p.check_manifest()
            profile = p.load(recovery=opt.action=='stop')
            p.receipt(profile)
            selected[p] = profile
            print(f'[NODE] {p.node.role} [{p.node.service}] → {ROLES[p.node.upstream]}',flush=True)
        if opt.action!='stop':
            for node,profile in selected.items():
                recovery = parallel_platform.recovery(node)
                if opt.action=='repair':
                    require(recovery is not None, 'Не выбран драйвер восстановления')
                    journal.check(node,profile,'repair')
                    return recovery.repair(profile,from_base=opt.from_base)
                if recovery is not None:
                    require(not os.path.lexists(recovery.pending()),
                            f'Незавершённое переключение. Выполните ./netvm parallel repair --node {node.node.role}')
        pub = admin_key.prepare()
        with admin_key.usable(pub), tempfile.TemporaryDirectory() as tmp:
            if opt.all:
                for node, profile in selected.items():
                    journal.check(node, profile, 'status')
                return status_all(Path(tmp),selected,pub)
            (node,profile), = selected.items()
            with journal.operation(node,profile,opt.action):
                execute(opt.action,Path(tmp),profile,pub,trace_boot=opt.trace_boot)


if __name__=='__main__':
    os.umask(0o077)
    interrupted = interrupt_handler()
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig,interrupted)
    try:
        main(sys.argv[1:])
    except (KeyboardInterrupt,OSError,ValueError,TypeError,KeyError,EOFError,RuntimeError,subprocess.SubprocessError,ET.ParseError) as error:
        sys.exit(f'[FAIL] Дополнительный маршрут. {error}')
