"""First Fedora deployment, ending at verified guest access. Never switch egress."""
import json
# DEPRECATED. import http.client
import cli_options
import socks_auth
import socks_blocklist
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

import yaml
import admin_key
import endpoint
import firewall_os
import locations
import backup_freebsd as cold
import service_state
from development import development
from recovery import check_connectivity
import apply_infra as apply
import plan_infra as plan
import prepare_lan as lan
import verify_freebsd as verify
from pci_audit import require

ROOT = plan.ROOT
SCRIPTS = ROOT/'scripts'
STATE = plan.INFRA/'terraform.tfstate'


def run(*args):
    subprocess.run(args,check=True)


def active(unit):
    result = subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True,timeout=10)
    if result.returncode==0 and result.stdout.strip()=='active':
        return True
    require(result.returncode in (3,4) and result.stdout.strip() in ('inactive','unknown'),
            f'Проверьте состояние {unit}: {result.stdout.strip()} {result.stderr.strip()}')
    return False


def services(directory, *, allow_start=True):
    run('sudo','python3','-I',str(SCRIPTS/'check_autostart.py'))
    require(active('NetworkManager.service'),'NetworkManager не активен. Проверьте текущий uplink.')
    legacy = active('libvirtd.socket') or active('libvirtd.service')
    modular = active('virtqemud.socket') or active('virtqemud.service')
    require(not (legacy and modular),'Одновременно активны две модели libvirt')
    units = ['firewalld.service'] if legacy else service_state.UNITS
    states = service_state.inspect(units)
    require(all(v['ActiveState']!='failed' for v in states.values()),'Сбой службы. Проверьте systemctl --failed')
    needed = [u for u,state in states.items() if state['ActiveState']=='inactive']
    if needed:
        require(allow_start, 'В --dev и --start службы Fedora не запускаются. Проверьте ' + ', '.join(needed))
        print('[HOST] Запуск до перезагрузки без изменения автозапуска', *needed)
        print('Запуск firewalld может изменить доступность сети. Нужны локальная консоль и резервная копия.')
        require(input('Подтвердите запуск служб словом SERVICES: ')=='SERVICES','Запуск служб отменён')
        service_state.start(directory,states,needed)
    run('sudo','firewall-cmd','--state')
    run('sudo','firewall-cmd','--zone=drop','--list-interfaces')
    run('virsh','-r','-c','qemu:///system','list','--all')
    capabilities = ET.fromstring(lan.virsh('domcapabilities','--virttype','kvm','--arch','x86_64'))
    require(capabilities.findtext('domain')=='kvm','libvirt не подтвердил KVM')


def existing(pub):
    values, outputs = plan.deployed_resources(apply.TOFU, ROOT, lan.virsh)
    pair = endpoint.deployed()
    if firewall_os.system(ROOT).seed:
        seed = yaml.safe_load(values['libvirt_cloudinit_disk']['user_data'])
        keys = [u.get('ssh_authorized_keys') for u in seed['users'] if isinstance(u,dict) and u.get('name')=='root']
        require(len(keys)==1 and len(keys[0])==1 and keys[0][0].split()[:2]==pub.read_text().split()[:2],
                'Ключ администратора не совпадает с исходным state. Проверьте SSH_PUB_KEY')
        plan.check_network_config(values['libvirt_cloudinit_disk'].get('network_config'),pair)
    else:
        plan.openbsd_record(ROOT,values,outputs,pair,pub.read_text())
    endpoint.check_inventory(values['local_file'].get('content'),endpoint.expected_inventory(ROOT,pair))
    print('[SOCKS]',pair.uri)
    print('[OK] Найдено существующее развёртывание. Создание ресурсов пропущено.')
    return values['libvirt_domain']['id']


def remember(ep, options):
    endpoint.matching(ep, **options.get('address', {}))
    if 'auth' in options:
        saved = socks_auth.load(ep)
        require(not saved or saved == options['auth'],
                'Для смены логина или пароля используйте ./scripts/configure_gateway.sh')
        if not saved:
            socks_auth.save(ep, options['auth'])
        print('[SOCKS] Пара сохранена для последующего применения через ./scripts/configure_gateway.sh')


def deploy(resume, pub, options=None):
    options = options or {}
    if resume:
        uuid = existing(pub)
        if 'auth' in options or 'address' in options:
            remember(endpoint.deployed(), options)
    else:
        print('[SETUP] Подготовка пула, OpenTofu и',firewall_os.system(ROOT).name)
        ep = endpoint.prepare(ROOT, **options.get('address', {}))
        run(str(SCRIPTS/'prepare_infra.sh'))
        plan.inventory()
        remember(ep, options)
        print('[SETUP] Снимок и проверка LAN')
        lan.prepare()
        print('[SETUP] Проверка плана первой установки')
        path, digest = plan.main(final=True)
        try:
            apply.deploy(path,digest,private_display=True)
        finally:
            if STATE.is_file():
                run(str(SCRIPTS/'backup_state.sh'))
    if resume:
        run(str(SCRIPTS/'backup_state.sh'))
    print('[SETUP] Ожидание гостя и проверка SSH')
    if resume:
        verify.main(wait=True, persistent=True, expected_uuid=uuid)
    else:
        verify.main(wait=True, persistent=True)
    print('[OK] Доступ к sys-firewall проверен.')
    if 'wifi' not in options:
        print('Следующий шаг с отдельным адаптером — ./install.sh --setup-wifi --wifi-ssid SSID --wifi-password -')
    print('Передача PCI, применение Ansible и переключение выхода Fedora не выполнялись.')


def dev_stack(options, before, *, firewall_uuid=None, start_only=False):
    """Keep the original user routing context through PCI, Wi-Fi, Ansible and both probes."""
    import setup_wifi
    import ssh_access
    import transition

    ep = endpoint.deployed()
    require(not start_only or not options,'--start использует только существующие настройки')
    if 'wifi' not in options:
        require('sys-net' in lan.virsh('list','--all','--name').splitlines(),
                'Сначала настройте Alpine через ./install.sh --dev --wifi-ssid SSID --wifi-password -')
    if 'auth' not in options:
        socks_auth.load(ep)
    if not start_only:
        # Check service inputs before handing a controller to Alpine.
        import gateway_service
        role = gateway_service.resolve(ROOT,options.get('service','socks'))
        socks_blocklist.load(ROOT)
        gateway_service.prepare_source(ROOT,role)

    def host_check():
        require(lan.unchanged(before,lan.routes()),
                'Изменились пути выхода Fedora или VPN. Проверьте исходную сеть по PCI_RECOVERY.md.')
        check_connectivity(recovering=False)
        require(lan.unchanged(before,lan.routes()),'Во время проверки HTTPS изменился выход Fedora')

    print('[DEV] Исходный выход Fedora сохраняется. Через SOCKS пойдут только настроенные на него приложения.')
    # A bridge without a tap can have no usable route until the first guest starts.
    # verify_freebsd checks the direct route again before probing SSH or handing off PCI.
    if firewall_uuid is None or cold.state(firewall_uuid) != 'shut off':
        transition.check_proxy_route(ep)
    try:
        guests = setup_wifi.provision(options.get('wifi'), adapter=options.get('adapter'), baseline=before,
                                      firewall_uuid=firewall_uuid)
        print('[STEP] Сверка выхода Fedora после проверки Wi-Fi')
        host_check()
        transition.check_endpoint(ep)
        transition.check_proxy_route(ep)
        if not start_only:
            config = {'auth':options.get('auth')}
            if 'service' in options:
                config['service'] = options['service']
            ssh_access.main(['configure'], options=config, expected=guests)
            print('[STEP] Ansible завершён. Если sudo запросит подтверждение, выполните его в этом терминале.',flush=True)
        setup_wifi.routes(before)
        try:
            run(str(SCRIPTS/'status_audit.sh'),'--dev')
        except subprocess.CalledProcessError as error:
            prefix = '' if start_only else 'Роль sys-firewall применена. '
            raise RuntimeError(f'{prefix}Проверка стека завершилась с кодом {error.returncode}. '
                               'Для повтора только проверки выполните ./scripts/status_audit.sh --dev') from error
        print('[STEP] Проверка SOCKS от обычного пользователя')
        transition.check_endpoint(ep)
        transition.probe(ep)
        transition.check_endpoint(ep)
    finally:
        original_error = sys.exc_info()[0] is not None
        # A recovery check must not overwrite the failed step in the run log.
        print('[INFO]' if original_error else '[STEP]',
              'Итоговая проверка маршрутов, DNS и HTTPS Fedora без SOCKS')
        try:
            host_check()
            if original_error:
                print('[OK] После ошибки исходные маршруты, DNS и HTTPS Fedora подтверждены.')
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as error:
            if not original_error:
                raise
            print(f'[FAIL] Дополнительно не подтверждён выход Fedora. {error}',file=sys.stderr)
    print('[OK] Development. Исходные пути выхода сохранены, HTTPS Fedora и через SOCKS проверен.')
    print('[SOCKS]', ep.uri)


def setup(wifi=False, options=None, *, dev=False, start_only=False):
    locations.require_no_exchange()
    options = options or {}
    dev = dev or start_only
    require(not start_only or not options,'--start не принимает параметры установки')
    print('[STEP] Сверка режима, блокировок и локального состояния OpenTofu')
    require(os.geteuid()!=0 and sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'),
            'Нужен локальный запуск обычным пользователем')
    require(platform.machine()=='x86_64' and Path('/dev/kvm').is_char_device(),
            'Требуются x86_64 и доступный /dev/kvm')
    require(not any(os.path.lexists(p) for p in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled',
            plan.INFRA/'.terraform.tfstate.lock.info')),'Требуется Development без блокировки state')
    run('sudo','test','!', '-e','/run/netvm-transition/pending')
    run('sudo','test','!', '-e','/run/netvm-transition/restore')
    require(not STATE.is_symlink() and (not STATE.exists() or STATE.is_file()),'Некорректный state')
    resume = STATE.is_file()
    choice = firewall_os.choose(options.get('firewall_os'),ROOT)
    print('[OS] sys-firewall',firewall_os.SYSTEMS[choice].name,flush=True)
    print('[SETUP] state=' + ('existing' if resume else 'new'),
          'wifi=' + ('enabled' if 'wifi' in options else 'skipped'))
    power = cold.power_record()
    require(power is None or (resume and power['phase']!='applying'),
            'Незавершённая операция FreeBSD. Требуется сверка по STATE_MIGRATION.md.')
    require(not (wifi or dev) or resume, "Сначала выполните ./install.sh --setup")
    require(resume or not os.path.lexists(plan.INFRA/'terraform.tfstate.backup'),
            'Найдена только копия state. См. STATE_MIGRATION.md')
    before = lan.routes()
    require(lan.defaults(before),'Нет исходного маршрута по умолчанию')
    print('[STEP] Подготовка и проверка ключа администратора')
    pub = admin_key.prepare(create=not resume)
    with admin_key.usable(pub):
        backup = Path(tempfile.mkdtemp(prefix='before-services-',dir=ROOT/'build'))
        (backup/'routes.json').write_text(json.dumps(before))
        print('[HOST] Снимок маршрутов',backup)
        check_connectivity(recovering=False)
        print('[STEP] Проверка служб Fedora и возможностей libvirt')
        services(backup, allow_start=not dev)
        after = lan.routes()
        require(lan.unchanged(before,after),
                'Путь выхода изменился после проверки служб. Остановка до создания LAN.')

        check_connectivity(recovering=False)
        print('[OK] Путь выхода и прямая связь после проверки служб подтверждены')
        if dev:
            uuid = existing(pub)
            require(lan.unchanged(before,lan.routes()),'Изменился исходный выход Fedora до запуска стека')
            return dev_stack(options,before,firewall_uuid=uuid,start_only=start_only)
        if wifi:
            from setup_wifi import provision
            return provision(options['wifi'],firewall_uuid=existing(pub))
        if not resume:
            require('sys-firewall' not in lan.virsh('list','--all','--name').splitlines()
                    and lan.WAN not in lan.virsh('net-list','--all','--name').splitlines(),
                    'Есть ресурсы без локального state. См. STATE_MIGRATION.md')
            if 'firewall_os' in options:
                firewall_os.choose(choice,ROOT,save=True)
            print('[SETUP] Проверка и кэширование образа Alpine')
            run('bash',str(SCRIPTS/'alpine_image.sh'))
        deploy(resume,pub,options)
        if 'wifi' in options:
            from setup_wifi import provision
            return provision(options['wifi'],firewall_uuid=existing(pub))


def migrate_autostart():
    from firewall_start import disable_autostart
    require(os.geteuid()!=0 and sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'),
            'Нужна локальная консоль обычного пользователя')
    require(STATE.is_file() and not STATE.is_symlink() and cold.power_record() is None
            and not os.path.lexists(plan.INFRA/'.terraform.tfstate.lock.info'),
            'Требуется исходный state без блокировок и незавершённых операций')
    run('sudo','python3','-I',str(SCRIPTS/'check_autostart.py'),'--allow-existing-freebsd')
    require(active('virtqemud.service') or active('libvirtd.service'),
            'Служба libvirt остановлена. Не запускайте её для миграции без проверки автозапуска.')
    uuid = existing(admin_key.public_key())
    disable_autostart(uuid)


if __name__=='__main__':
    try:
        os.environ['LC_ALL']='C.UTF-8'
        options = cli_options.consume()
        require(len(sys.argv)==2 and sys.argv[1] in ('--setup','--setup-wifi','--dev','--start',
                '--disable-freebsd-autostart'), 'Неизвестный режим установки')
        wifi = sys.argv[1]=='--setup-wifi'
        require(not wifi or 'wifi' in options, 'Укажите --wifi-ssid SSID --wifi-password -')
        with development(), service_state.setup_lock():
            if sys.argv[1]=='--disable-freebsd-autostart':
                require(not options,'Параметры установки не поддерживаются')
                migrate_autostart()
            else:
                setup(wifi,options,dev=sys.argv[1]=='--dev',start_only=sys.argv[1]=='--start')
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,IndexError,EOFError,ET.ParseError,
            subprocess.SubprocessError,yaml.YAMLError) as exc:
        sys.exit(f'[FAIL] {exc}. Установка остановлена. Автоматического удаления ресурсов нет.')
