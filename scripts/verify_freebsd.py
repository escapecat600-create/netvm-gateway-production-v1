"""Non-destructive verification of a running sys-firewall, independent of apply."""
from pathlib import Path
import os
import admin_key
import endpoint
import firewall_os
import re
import subprocess
import sys
import tempfile
import backup_freebsd as cold
from development import development
from service_state import setup_lock
from xml.etree import ElementTree as ET

import inspect_freebsd as disk
from replace_freebsd import deploy, lan, plan, require, virsh, guest


def compare_keys(line, rows, host=None):
    if host is None:
        host = endpoint.deployed().ip
    fields = line.split()
    require(len(fields) == 3 and fields[:2] == [host,'ssh-ed25519'],
            'Неожиданный формат SSH-ключа из сети.')
    # guestfish cat can append a newline to an already terminated key.
    rows = [row.strip() for row in rows if row.strip()]
    require(len(rows) == 1, f'На диске ожидался один ключ, непустых строк {len(rows)}.')
    require(rows[0].split()[:2] == fields[1:], 'Ключ с диска отличается от сетевого. Вход отменён.')
    fingerprint = subprocess.check_output(['ssh-keygen','-E','sha256','-lf','-'],
                                          input=rows[0]+'\n',text=True).split()[1]
    print('[OK] Ed25519 с диска ВМ совпадает с ключом из сети.', fingerprint)


def login_checks(host, system, *, parallel=False, node=None):
    wan,mask,gateway = '10.137.1.2','0xffffff00','10[.]137[.]1[.]1'
    identity = ''
    if parallel:
        from parallel_profile import OPENBSD
        node = node if node is not None else OPENBSD.node
        require(system.name=='OpenBSD' and node.system=='openbsd','ОС узла не совпала с проверкой OpenBSD')
        wan,mask,gateway = node.address,hex(int(node.network.netmask)),node.gateway.replace('.','[.]')
        identity = f'test "$(hostname -s)" = {node.name} && '
    return (f'test "$(uname -s)" = {system.name} && test "$(id -u)" = 0 && '
            f'{identity}'
            f'ifconfig {system.lan} | grep -Fq "inet {host} netmask 0xffffff00" && '
            f'ifconfig {system.wan} | grep -Fq "inet {wan} netmask {mask}" && '
            f'route -n get default | grep -Eq "gateway: +{gateway}$" && '
            'test "$(sysctl -n net.inet.ip.forwarding)" = 0')


def login(line):
    host = endpoint.deployed().ip
    system = firewall_os.system()
    require(line.startswith(f'{host} ssh-ed25519 '), 'Адрес SSH не совпадает с текущей конфигурацией sys-firewall')
    pub = admin_key.public_key()
    require(pub.suffix == '.pub' and pub.with_suffix('').is_file(), 'Нет парного закрытого ключа.')
    with tempfile.TemporaryDirectory() as folder:
        hosts = Path(folder)/'known_hosts'
        hosts.write_text(line+'\n')
        subprocess.run(['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','ConnectTimeout=10',
                        '-o','IdentitiesOnly=yes','-i',str(pub.with_suffix('')),
                        '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(hosts),
                        '-o','GlobalKnownHostsFile=/dev/null','-o','UpdateHostKeys=no',
                        '-o','HostKeyAlgorithms=ssh-ed25519','-o','ForwardAgent=no',
                        'root@'+host,login_checks(host,system)],
                       check=True, timeout=35)
    print(f'[OK] Вход root по ключу, {system.name}, LAN/WAN, шлюз и отключённая IPv4-маршрутизация подтверждены.')


def disk_key():
    mount = f'mount-vfs ro,ufstype=ufs2 ufs {disk.root_partition()} /'
    path = '/etc/ssh/ssh_host_ed25519_key.pub'
    exists = disk.fish(mount, 'is-file '+path)
    require(exists in (['true'], ['false']), 'Неожиданный ответ guestfish.')
    if exists == ['false']:
        return None
    return disk.fish(mount, 'cat '+path)


def cold_key(uuid, before, paths):
    name = 'sys-firewall'
    require(not any(Path(p).exists() for p in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled'))
            and 'sys-net' not in virsh('list','--all','--name').splitlines(),
            'Чтение с остановкой доступно только до запуска шлюза.')
    xml = virsh('dumpxml', uuid, '--inactive')
    root = ET.fromstring(xml)
    require(root.findtext('uuid') == uuid and root.findtext('name') == name, 'Изменилась ВМ.')
    disk.verify_disk(root)
    print('[INFO] В образе работающей ВМ файл ключа не виден. Для сверки нужна штатная остановка только sys-firewall.')
    require(input('Введите COLD для выключения через ACPI, чтения ключа и запуска той же ВМ: ') == 'COLD',
            'Отмена. ВМ не выключалась.')
    deploy.postcheck(before, paths)
    require(cold.state(uuid) == 'running' and virsh('dumpxml',uuid,'--inactive') == xml,
            'Состояние ВМ изменилось.')
    with cold.stopped(uuid, xml, 'key'):
        rows = disk_key()
        require(cold.state(uuid) == 'shut off', 'Во время чтения ВМ запустилась.')
        require(rows, 'На выключенной ВМ файл ключа не найден.')
    return rows


def pin_path(uuid):
    require(re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', uuid), 'Некорректный UUID.')
    return Path.home()/'.ssh'/('netvm-'+uuid+'.known_hosts')


def accepted(path, line):
    require(not path.is_symlink(), 'Ссылка вместо файла доверенного ключа.')
    if not path.exists():
        return False
    info = path.stat()
    require(path.is_file() and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            'Проверьте владельца и права файла доверенного ключа.')
    require(path.read_text().strip() == line, 'Ключ ВМ изменился. Автоматическая замена запрещена.')
    print('[OK] Совпал ранее принятый ключ для UUID этой ВМ.')
    return True


def approve(path, line, persistent=False):
    if persistent:
        answer = input('Подтвердите проверенный ключ для этой ВМ словом PIN: ')
        require(answer=='PIN','Ключ не принят')
    else:
        answer = input('PIN — запомнить ключ для этой ВМ, TRUST — принять однократно, Enter — отмена: ')
    require(answer in ('PIN','TRUST'), 'Ключ не принят. Вход не выполнялся.')
    if answer == 'PIN':
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as stream:
            stream.write(line+'\n')
        print('[OK] Ключ сохранён отдельно от основного known_hosts:', path)


def openbsd_key(ep, uuid):
    values, outputs = plan.deployed_resources(deploy.TOFU, plan.ROOT, lan.virsh)
    require(values['libvirt_domain']['id']==uuid,'Изменился UUID OpenBSD до проверки ключа SSH')
    endpoint.check_inventory(values['local_file'].get('content'),endpoint.expected_inventory(plan.ROOT,ep))
    record = plan.openbsd_record(plan.ROOT,values,outputs,ep,admin_key.public_key().read_text())
    return record['host_key']


def main(wait=False, persistent=False, *, expected_uuid=None):
    require(not os.getenv('SSH_CONNECTION'),'Нужен локальный запуск.')
    ep = endpoint.deployed()
    system = firewall_os.system()
    plan.run('sudo','python3','-I',str(plan.ROOT/'scripts/check_autostart.py'))
    before = lan.routes()
    paths = lan.paths(before)
    deploy.postcheck(before,paths)
    uuid = virsh('domuuid','sys-firewall')
    require(expected_uuid is None or uuid==expected_uuid,'UUID sys-firewall отличается от проверенного state')
    if cold.power_record() is not None:
        require(system.seed,'Незавершённое обслуживание FreeBSD несовместимо с OpenBSD')
        require(sys.stdin.isatty(),'Для восстановления после ACPI нужна локальная консоль')
        wait = cold.resume(uuid) or wait
    elif expected_uuid is not None:
        from firewall_start import ensure_running
        wait = ensure_running(uuid,before) or wait
    if wait:
        from replace_freebsd import wait_guest
        line = wait_guest()
    else:
        line = guest.probe(guest.guest(), direct_arp=True)
    require(ep == endpoint.deployed(), 'Изменились адрес или порт sys-firewall')
    disk.verify_disk(ET.fromstring(virsh('dumpxml',uuid)))
    pin = pin_path(uuid)
    require(firewall_os.system()==system,'Изменилась ОС sys-firewall')
    if not system.seed:
        compare_keys(line, [openbsd_key(ep,uuid)], ep.ip)
    if not accepted(pin, line):
        require(sys.stdin.isatty(), 'Первое подтверждение ключа требует локального терминала.')
        if system.seed:
            print('[INFO] Сверяю ключ с диском ВМ через guestfish --ro.')
            rows = disk_key()
            if rows is None:
                subprocess.run([str(plan.ROOT/'scripts/backup_state.sh')],check=True)
                rows = cold_key(uuid, before, paths)
                compare_keys(line, rows, ep.ip)
                from replace_freebsd import wait_guest
                line = wait_guest()
            compare_keys(line, rows, ep.ip)
        require(virsh('domuuid','sys-firewall') == uuid, 'ВМ изменилась.')
        approve(pin, line, persistent=persistent)
        if persistent:
            require(accepted(pin,line), "Для завершения --setup выберите PIN при повторе")
    require(virsh('domuuid','sys-firewall') == uuid, 'ВМ изменилась.')
    require(ep == endpoint.deployed() and firewall_os.system()==system, 'Изменились адрес, порт или ОС sys-firewall')
    login(line)
    deploy.postcheck(before,paths)


if __name__ == '__main__':
    try:
        with development(), setup_lock(), admin_key.usable(admin_key.prepare()):
            main()
    except (ValueError, KeyError, IndexError, OSError, EOFError, ET.ParseError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}. Не повторяйте замену ВМ.')
