"""Use the same explicitly pinned VM identities for SSH, Wi-Fi and Ansible."""
import copy
from contextlib import nullcontext
import fcntl
# DEPRECATED. import hashlib
import json
import cli_options
import netvm_wifi
import socks_auth
import socks_blocklist
import yaml
# DEPRECATED. import http.client
import os
import admin_key
import endpoint
import firewall_os
import gateway_service
import service_state
from development import development
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import verify_freebsd as verify
from check_freebsd import parse_scan
from pci_audit import require
from wifi_events import observe_wifi

NET = '10.137.1.1'
ROOT = Path(__file__).resolve().parents[1]


def output(*args, timeout=25):
    return subprocess.check_output(args, text=True, timeout=timeout).strip()


def identity(name):
    return output('virsh','-r','-c','qemu:///system','domuuid',name)


def pinned(name, address):
    uuid = identity(name)
    path = verify.pin_path(uuid)
    require(not path.is_symlink(), 'Ссылка вместо файла ключа')
    if not path.exists():
        return uuid, path, None
    line = path.read_text().strip()
    require(re.fullmatch(re.escape(address)+r' ssh-ed25519 [A-Za-z0-9+/]+=*',line),
            'Некорректная запись known_hosts')
    verify.accepted(path,line)
    return uuid, path, line


def _ssh_config(fw, net, host):
    key = admin_key.public_key()
    require(key.suffix=='.pub' and key.with_suffix('').is_file(), 'Нет парного закрытого ключа')
    key = key.with_suffix('')
    for item in (key,fw) if net is None else (key,fw,net):
        require(item.is_absolute() and re.fullmatch(r'[/\w.\-]+',str(item)), 'Недопустимый путь SSH')
    alpine = '' if net is None else f"""Host {NET}
    User alpine
    UserKnownHostsFile {net}
    ProxyJump root@{host}
"""
    return f"""Host {host}
    User root
    UserKnownHostsFile {fw}
{alpine}Host *
    IdentityFile {key}
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    GlobalKnownHostsFile /dev/null
    UpdateHostKeys no
    HostKeyAlgorithms ssh-ed25519
    BatchMode yes
    ConnectTimeout 8
    ServerAliveInterval 15
    ServerAliveCountMax 2
"""


def configure(path, fw, net, host):
    path.write_text(_ssh_config(fw,net,host))


def inventory_v1():
    return endpoint.inventory_v1(ROOT)


def _parallel_inputs(work, fw_id, net_id, ep, parallel_id):
    from parallel_profile import OPENBSD as p
    profile = p.load()
    binding = p.binding(profile)
    receipt, digest = p.receipt(profile)
    primary = endpoint.deployed(ROOT)
    require(p.pair(profile)==ep and profile['uuid']==parallel_id and profile['primary']==primary.uri
            and binding['primary_uuid']==fw_id and binding['net_uuid']==net_id and binding['receipt']==digest,
            'Регистрация sys-openbsd не совпадает с параметрами запуска')
    pin = verify.pin_path(parallel_id)
    line = f"{ep.ip} {receipt['host_key']}"
    inventory = endpoint.expected_inventory(ROOT,ep)
    inventory['all']['hosts']['sys-firewall'].update(wan_ip=p.WAN,upstream_gw=p.GATEWAY,netvm_parallel=True)
    files = {'parallel.known_hosts': (line+'\n').encode(),
             'parallel-ssh.conf': _ssh_config(work/'parallel.known_hosts',None,ep.ip).encode()}

    def check_parallel():
        require(identity(p.NAME)==parallel_id and p.load()==profile and p.binding(profile)==binding
                and firewall_os.public_key(admin_key.public_key().read_text())==profile['admin'],
                'Изменились ВМ, профиль или ключ администратора sys-openbsd')
        require(verify.accepted(pin,line),'Нужен проверенный PIN sys-openbsd')
        require(socks_auth.load(primary) is None,'Параллельный запуск доступен только в режиме iponly')

    return inventory,files,check_parallel


def playbook(config, inventory, fw_id, net_id, ep, auth=None, *, service='socks', parallel_id=None):
    # Keep managed inventory unchanged. Both runs use one validated snapshot.
    denied = socks_blocklist.load(ROOT)
    source = ROOT/'ansible'
    work = config.parent/'ansible'
    system = firewall_os.system(ROOT)
    parallel = parallel_id is not None
    if parallel:
        require(auth is None and inventory is None and service=='socks' and system==firewall_os.SYSTEMS['freebsd'],
                'Для sys-openbsd требуется отдельный inventory без учётных данных SOCKS')
        inventory,contents,check_parallel = _parallel_inputs(work,fw_id,net_id,ep,parallel_id)
        config = work/'parallel-ssh.conf'
        role_name = 'OpenBSD'
    else:
        inventory = copy.deepcopy(inventory)
        contents = {}
        role_name = system.name
    inventory['all']['hosts']['sys-firewall']['netvm_socks_deny'] = denied
    work.mkdir(mode=0o700)
    contents['inventory.yml'] = yaml.safe_dump(inventory).encode()
    contents.update(gateway_service.snapshot(ROOT,service,os_id='openbsd' if parallel else None))
    for name, data in contents.items():
        path = work/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o400)
    env = {key:value for key,value in os.environ.items() if not key.startswith('ANSIBLE_')}
    env.update(ANSIBLE_CONFIG=str(work/'ansible.cfg'), ANSIBLE_HOME=str(config.parent/'.ansible'),
               ANSIBLE_HOST_KEY_CHECKING='True',
               ANSIBLE_SSH_ARGS=f'-F {config} -o ControlMaster=no -o ControlPath=none -o ControlPersist=no')
    # One role application per checkout, including the detached PF handoff.
    fd = os.open(source,os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        credentials = None if parallel else (auth if auth is not None else socks_auth.load(ep))
        print(f'[STEP] Подготовка роли {role_name}. Режим SOCKS', 'strong' if credentials else 'iponly',
              f'Запретов CONNECT — {len(denied)}.',flush=True)
        variables = []
        if credentials:
            pair = socks_auth.validate(**credentials)
            private = config.parent/'credentials.json'
            encoded = json.dumps({'netvm_socks_'+key:value for key,value in pair.items()})
            with os.fdopen(os.open(private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o400),'w') as stream:
                stream.write(encoded)
            variables = ['--extra-vars','@'+str(private)]
        for extra in (['--syntax-check'],[]):
            require(firewall_os.system(ROOT)==system,'Изменился профиль ОС перед применением роли')
            require(identity('sys-firewall')==fw_id and identity('sys-net')==net_id,'ВМ изменилась')
            if parallel:
                check_parallel()
            require(socks_blocklist.load(ROOT)==denied,'Изменился список запретов SOCKS. Повторите настройку.')
            require(all(not (work/name).is_symlink() and (work/name).read_bytes()==data
                        for name,data in contents.items()), 'Изменился проверяемый снимок Ansible')
            if credentials:
                require(socks_auth.read_private(private)==encoded,'Изменились параметры авторизации Ansible')
            with nullcontext() if parallel else socks_auth.staged(ep, None if extra else auth):
                print('[STEP] Ansible', 'проверка синтаксиса' if extra else f'применение роли {role_name}', flush=True)
                subprocess.run(['ansible-playbook','-i',str(work/'inventory.yml'),'site.yml',
                                '--limit','sys-firewall',*variables,*extra],cwd=work,env=env,check=True)
    except (OSError,ValueError,subprocess.SubprocessError,KeyboardInterrupt):
        if auth is not None:
            print('[WARN] Смена пары не подтверждена. Проверьте состояние sys-firewall и повторите '
                  'configure_gateway.sh с выбранной парой до переключения сети.',file=sys.stderr)
        raise
    finally:
        os.close(fd)


def first_net(ssh, uuid, path, host):
    require(sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'), 'Нужна локальная консоль')
    print('[STEP] Сверка открытого ключа SSH Alpine с диском работающей ВМ',flush=True)
    scan = subprocess.run([*ssh,host,'ssh-keyscan -4 -T 5 -t ed25519 '+NET],
                          capture_output=True,text=True,check=True,timeout=25)
    line = parse_scan(scan,NET)
    rows = output('sudo','python3','-B',str(ROOT/'scripts/sys_net_disk.py'),uuid,timeout=100)
    verify.compare_keys(line, rows.splitlines(), NET)
    require(identity('sys-net')==uuid,'UUID изменился')
    verify.approve(path,line,persistent=True)
    require(verify.accepted(path,line),'Для повторного доступа нужен PIN')


# DEPRECATED. Wi-Fi CGI and SSH forwarding disabled.
# def check_panel(port):
#     conn = http.client.HTTPConnection('127.0.0.1',port,timeout=12)
#     try:
#         conn.request('GET','/cgi-bin/wifi_admin.cgi')
#         response = conn.getresponse()
#         require(response.status==200 and b'<meta name="netvm-radio" content="ready">' in response.read(8192),
#                 'Ответ панели Wi-Fi не подтверждён')
#     finally:
#         conn.close()


# def tunnel(ssh, token, port):
#     require(1 <= port <= 65535, 'Недопустимый порт')
#     runtime = Path('/run/user')/str(os.getuid())
#     require(runtime.is_dir() and runtime.stat().st_uid==os.getuid() and not runtime.stat().st_mode & 0o077,
#             'Нет закрытого каталога пользовательского сеанса')
#     socket = runtime/('netvm-'+token+'-'+str(port)+'.sock')
#     control = [*ssh,'-S',str(socket)]
#     created = not os.path.lexists(socket)
#     if created:
#         # Keep the background master and ProxyJump off the logger's pipes.
#         with tempfile.TemporaryFile() as log:
#             result = subprocess.run([*control,'-M','-fN','-o','ExitOnForwardFailure=yes',
#                                      '-L',f'127.0.0.1:{port}:{NET}:8080',NET],
#                                     stdout=subprocess.DEVNULL,stderr=log,timeout=30)
#             if result.returncode:
#                 log.seek(0)
#                 raise ValueError(log.read(2048).decode(errors='replace'))
#     try:
#         for step in range(2):
#             subprocess.run([*control,'-O','check',NET],check=True,timeout=5)
#             if step==0:
#                 check_panel(port)
#     except BaseException:
#         if created and socket.exists():
#             subprocess.run([*control,'-O','exit',NET],check=True,timeout=5)
#         raise
#     print(f'[OK] Ответ панели получен через SSH. http://127.0.0.1:{port}/cgi-bin/wifi_admin.cgi')


class SavedWifiUnavailable(ValueError):
    """Only a confirmed failure of a read-only saved-network check."""


class LeaseMissing(ValueError):
    """Association succeeded but the guest did not confirm a lease."""


def wifi_request(ssh, network=None, *, wait_saved=False):
    mode = 'apply' if network else 'status'
    strict = network is not None and network.get('security') == netvm_wifi.WPA2_CCMP
    if strict:
        print('[WIFI] Запрошены WPA2 и парный CCMP. Групповой шифр задаёт точка.',flush=True)
    stage = 'Подключение Alpine к выбранной сети' if network else 'Проверка текущей сети Alpine'
    wait_saved = wait_saved and network is None
    budget = 45 if wait_saved else 100
    print(f'[STEP] {stage} через SSH, ожидание до {budget} с.', flush=True)
    payload = (json.dumps(network or {})+'\n').encode()
    started = time.monotonic()
    remaining = budget
    result = None
    timed_out = False
    saw_dhcp = False
    while remaining > 0:
        try:
            result = subprocess.run([*ssh,'-T', NET,'doas -n /usr/local/sbin/netvm-wifi'],
                                    input=payload,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=remaining)
        except subprocess.TimeoutExpired:
            if result is not None:
                # Only read-only checks with an allowlisted transient reply
                # can reach another attempt. Preserve the last confirmed state.
                timed_out = True
                break
            raise ValueError(f'{stage}. Истёк таймаут SSH. Состояние Wi-Fi не подтверждено.') from None
        elapsed = time.monotonic()-started
        if result.returncode == 1 and not result.stdout and result.stderr == b'DHCP lease missing\n':
            saw_dhcp = True
        print(f'[WIFI] mode={mode} ssh_rc={result.returncode} elapsed={elapsed:.1f}s',flush=True)
        # A cold boot exposes the WPA socket before association and DHCP finish.
        if not (wait_saved and result.returncode==1 and not result.stdout and
                result.stderr in (b'Wi-Fi association not confirmed\n', b'DHCP lease missing\n')
                and elapsed+2 < budget):
            break
        print('[WIFI] Ожидание подключения сохранённой сети и DHCP. Повтор проверки через 2 с.',flush=True)
        time.sleep(2)
        remaining = started+budget-time.monotonic()
    # Never relay arbitrary remote text into the host journal.
    if result.returncode:
        require(result.returncode != 255, 'Ошибка SSH при подключении к Alpine. Проверьте доступ и закреплённые ключи.')
        stderr = result.stderr or b''
        require(not stderr.startswith(b'doas:'), 'Alpine отказала в запуске команды Wi-Fi через doas')
        reasons = {
            b'Wi-Fi MAC not confirmed': 'Не совпал MAC или интерфейс Wi-Fi с момента запуска радио Alpine',
            b'WPA control socket unavailable': 'Недоступен управляющий сокет wpa_supplicant на wlan0',
            b'WPA control request failed': 'Нет корректного ответа wpa_supplicant',
            b'WPA control request rejected': 'wpa_supplicant отклонил запрос',
            b'Invalid Wi-Fi request': 'Alpine отклонила формат параметров Wi-Fi',
            b'No saved Wi-Fi profile': 'В Alpine нет сохранённой сети Wi-Fi',
            b'Wi-Fi association not confirmed': 'wpa_supplicant не подтвердил подключение к точке Wi-Fi',
            b'Active Wi-Fi profile mismatch': 'Подключение установлено с другим профилем Wi-Fi',
            b'WPA2 pairwise CCMP not confirmed': 'Не подтверждены WPA2 и парный CCMP',
            b'DHCP lease missing': 'Связь с точкой Wi-Fi подтверждена, аренда DHCP не получена',
            b'Cannot read DHCP lease': 'Невозможно прочитать аренду DHCP',
            b'Malformed DHCP lease': 'В файле аренды DHCP нет корректной пары адреса и шлюза',
            b'Cannot inspect IPv4 configuration': 'Alpine не смогла прочитать настройки IPv4',
            b'IPv4 address does not match DHCP lease': 'IPv4 на wlan0 не совпадает с арендой DHCP',
            b'Expected one default route over wlan0': 'Ожидался один маршрут по умолчанию через wlan0',
            b'Default gateway does not match DHCP lease': 'Шлюз wlan0 не совпадает с арендой DHCP',
            b'Cannot allocate WPA profile': 'Не удалось создать профиль wpa_supplicant',
            b'Cannot save Wi-Fi profile': 'Не удалось записать профиль Wi-Fi на диск Alpine',
            b'Wi-Fi operation already running': 'В Alpine уже выполняется операция Wi-Fi',
            b'Wi-Fi request interrupted': 'Операция Wi-Fi в Alpine прервана',
            b'Association or DHCP not confirmed': 'Не подтверждены подключение к Wi-Fi или DHCP',
            b'No confirmed Wi-Fi association and DHCP lease': 'Нет подключения к Wi-Fi или адреса DHCP',
            b'Previous DHCP lease still active': 'Предыдущая аренда DHCP остаётся активной',
            b'Wi-Fi setup failed and recovery could not be confirmed': 'Сбой Wi-Fi, возврат к предыдущему профилю не подтверждён',
        }
        if strict and stderr.strip() == b'Invalid Wi-Fi request':
            raise ValueError('Alpine отклонила формат --wifi-security. Для прежней версии выполните '
                             './install.sh --update-wifi при выключенной sys-net. Автоповтора нет.')
        reason = reasons.get(stderr.strip(), 'Проверьте SSH, адаптер и версию образа Alpine')
        if timed_out:
            reason = f'Последний ответ Alpine — {reason}. Истёк таймаут повторной проверки SSH'
        elif result.returncode == 1 and not result.stdout and stderr == b'DHCP lease missing\n':
            raise LeaseMissing(f'{stage}. {reason}')
        elif (wait_saved and not saw_dhcp and network is None and result.returncode==1 and not result.stdout
              and stderr in (b'Wi-Fi association not confirmed\n',b'No saved Wi-Fi profile\n')):
            raise SavedWifiUnavailable(f'{stage}. {reason}')
        raise ValueError(f'{stage}. {reason}')
    expected = b'NETVM_WIFI_OK WPA2 CCMP\n' if strict else b'NETVM_WIFI_OK\n'
    require(result.stdout == expected, 'Нет подтверждения запрошенного режима Wi-Fi от Alpine')
    if strict:
        print('[WIFI] Подтверждены WPA2 и парный CCMP.',flush=True)
    print('[OK] Alpine подтвердила подключение Wi-Fi, адрес DHCP и маршрут через wlan0.')


def check_wifi(ssh, network=None, *, wait_saved=False):
    try:
        wifi_request(ssh, network, wait_saved=wait_saved)
    except LeaseMissing:
        import wifi_snapshot
        print('[WIFI] Снимок после завершения запроса. При смене сети уже возможен возврат к прежней точке.',
              flush=True)
        try:
            result = subprocess.run([*ssh,'-T',NET,'/bin/sh -s'],input=wifi_snapshot.SCRIPT.encode(),
                                    capture_output=True,check=True,timeout=12)
            print(wifi_snapshot.describe(wifi_snapshot.parse(result.stdout)),flush=True)
        except (ValueError,OSError,subprocess.SubprocessError) as error:
            print('[WARN] Снимок DHCP не подтверждён.',type(error).__name__,flush=True)
        raise


def wait_for_radio(ssh):
    print('[STEP] Жду появления Wi-Fi адаптера в Alpine и запуска wpa_supplicant, до 145 с.',flush=True)
    # The SSH account cannot traverse the root-only WPA directory.
    # Check the bound socket name; only the restricted helper opens it.
    subprocess.run([*ssh,NET,'''for i in $(seq 1 60); do
                if test -s /run/netvm-radio-error; then cat /run/netvm-radio-error >&2; exit 1; fi
                if test -e /sys/class/net/wlan0/phy80211 &&
                   grep -Eq '[[:space:]](/var)?/run/wpa_supplicant/wlan0$' /proc/net/unix; then
                    if test -s /run/netvm-radio-mac; then
                        echo "[WIFI] wlan0 готов. Проверю MAC, соединение и аренду DHCP."
                    else
                        echo "[WARN] Нет отметки подготовки MAC. Для старой Alpine нужен --update-wifi при выключенной sys-net."
                    fi
                    exit 0
                fi
                case "$i" in
                    10|30|50)
                        set -- /sys/bus/usb/devices/[0-9]*-[1-9]*
                        if ! test -e "$1"; then
                            echo "[PCI] Alpine пока не видит USB-устройств. Вставьте дополнительный Wi-Fi адаптер в тот же порт."
                        else
                            echo "[INFO] Alpine видит USB-устройство. Оставьте его подключённым, жду готовности Wi-Fi."
                        fi ;;
                esac
                sleep 2
            done
            echo "wlan0 or wpa_supplicant missing" >&2; exit 1'''],timeout=145,check=True)


def main(args,wait_radio=False,options=None,*,expected=None,prompt_adapter=False):
    options = options or {}
    require(args and args[0] in ('wifi','alpine','freebsd','configure'), 'Ожидается wifi, alpine, freebsd или configure')
    ep = endpoint.deployed()
    if args[0] in ('wifi','configure'):
        print('[STEP] Сверка адресов, UUID и ключей SSH двух ВМ',flush=True)
    fw_id, fw, fw_line = pinned('sys-firewall', ep.ip)
    require(fw_line, 'Выполните ./install.sh --verify-firewall и выберите PIN после сверки')
    system = firewall_os.system(ROOT)
    if not system.seed:
        record = firewall_os.receipt(ep,admin_key.public_key().read_text(),ROOT)
        verify.compare_keys(fw_line,[record['host_key']],ep.ip)
    net_id, net, net_line = pinned('sys-net', NET)
    require(expected is None or expected=={'sys-firewall':fw_id,'sys-net':net_id},
            'После проверки стека изменились UUID ВМ. SSH отменён.')
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        config = Path(tmp)/'ssh.conf'
        configure(config,fw,net,ep.ip)
        ssh = ['ssh','-F',str(config)]
        if wait_radio:
            print('[STEP] Ожидание SSH Alpine через sys-firewall, до 180 с',flush=True)
            subprocess.run([*ssh,ep.ip,'for i in $(jot 40); do nc -z -w 2 10.137.1.1 22 && exit 0; sleep 2; done; exit 1'],
                           timeout=180,check=True)
        if args[0] in ('wifi','alpine') and not net_line:
            first_net(ssh,net_id,net,ep.ip)
            net_line = net.read_text().strip()
        require(identity('sys-firewall')==fw_id and identity('sys-net')==net_id, 'ВМ изменилась')
        if args[0]=='wifi':
            # DEPRECATED. Wi-Fi CGI and SSH forwarding disabled.
            # token = hashlib.sha256((fw_id+net_id+fw_line+net_line).encode()).hexdigest()[:24]
            # tunnel(ssh,token,int(os.environ.get('LOCAL_PORT','8080')))
            require(net_line and len(args)==1,'Сначала проверьте доступ к Alpine')
            with observe_wifi(ssh,NET):
                if prompt_adapter:
                    print('[PCI] Если порт пуст, СЕЙЧАС вставьте дополнительный Wi-Fi адаптер в тот же порт. '
                          'Если адаптер уже подключён, оставьте его на месте. Дальше скрипт продолжит сам.',flush=True)
                if wait_radio:
                    wait_for_radio(ssh)
                check_wifi(ssh, options.get('wifi'), wait_saved=wait_radio)
        elif args[0]=='configure':
            require(net_line and len(args)==1,'Сначала проверьте доступ к Alpine')
            print('[STEP] Проверка Wi-Fi, адреса DHCP и маршрута Alpine до применения Ansible')
            # DEPRECATED. Wi-Fi CGI and SSH forwarding disabled.
            # # Use Alpine's restricted local forward. Its SSH account cannot read the WPA control socket.
            # page = subprocess.run([*ssh,'-W',NET+':8080',NET],input=b'GET /cgi-bin/wifi_admin.cgi HTTP/1.0\r\n\r\n',
            #                       stdout=subprocess.PIPE,timeout=25,check=True).stdout
            # require(page.startswith(b'HTTP/1.1 200 ') and b'<meta name="netvm-radio" content="ready">' in page
            #         and b'<meta name="netvm-associated" content="yes">' in page,'Нет подтверждения связи с точкой Wi-Fi')
            # subprocess.run([*ssh,NET,'''set -eu
            #     read -r address gateway < /run/netvm-lease
            #     test -n "$address" && test -n "$gateway"
            #     ip -4 -o addr show dev wlan0 scope global | awk -v ip="$address" '{split($4,a,"/"); if (a[1]==ip) ok=1} END {exit !ok}'
            #     ip -4 route show default | awk -v gw="$gateway" '$1=="default" && $2=="via" && $3==gw && $4=="dev" && $5=="wlan0" {ok=1} END {exit !(NR==1 && ok)}'
            #     '''],check=True,timeout=25)
            with observe_wifi(ssh,NET):
                check_wifi(ssh)
            inventory = inventory_v1()
            host = inventory['all']['hosts']['sys-firewall']
            require(host['ansible_host']==ep.ip and host['socks_port']==ep.port,
                    'Изменились адрес или порт sys-firewall при подготовке Ansible')
            service = options.get('service','socks')
            require(firewall_os.system(ROOT)==system,'Изменился профиль ОС перед проверкой службы')
            role = gateway_service.resolve(ROOT,service)
            gateway_service.verify_dns(role,host['upstream_dns'],
                                       lambda cmd:output(*ssh,ep.ip,f'test "$(uname -s)" = {system.name} && {cmd}',timeout=20))
            require(firewall_os.system(ROOT)==system,'Изменился профиль ОС после проверки службы')
            playbook(config,inventory,fw_id,net_id,ep,options.get('auth'),service=service)
        else:
            subprocess.run([*ssh, NET if args[0]=='alpine' else ep.ip,*args[1:]],check=True)


if __name__=='__main__':
    try:
        options = cli_options.consume()
        # first_setup already holds this lock when it calls main() directly.
        locked = len(sys.argv)>1 and sys.argv[1] in ('wifi','configure')
        lock = service_state.setup_lock() if locked else nullcontext()
        with development(), lock, admin_key.usable(admin_key.prepare()):
            main(sys.argv[1:],options=options)
    except (ValueError,OSError,EOFError,KeyError,TypeError,yaml.YAMLError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
