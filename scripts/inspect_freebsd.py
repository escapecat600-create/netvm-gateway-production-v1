"""Read selected evidence from the first guest without changing its disk."""
import re
import secrets
import subprocess
import sys
import endpoint
import locations
from xml.etree import ElementTree as ET

from check_freebsd import virsh, require

DISK = str(locations.FREEBSD_DISK)
UFS = '516e7cb6-6ecf-11d6-8ff8-00022d09712b'
FILES = ['/etc/rc.conf', '/etc/rc.conf.local', '/etc/rc.conf.d/network',
         '/etc/ssh/sshd_config', '/usr/libexec/nuageinit',
         '/var/log/nuageinit.log', '/var/log/messages']
MARKERS = ['/firstboot', '/etc/rc.d/nuageinit', '/root/.ssh/authorized_keys',
           '/etc/ssh/ssh_host_ed25519_key.pub']


def fish(*commands):
    result = subprocess.run(
        ['sudo', 'env', 'LIBGUESTFS_BACKEND=direct', 'guestfish',
         '--ro', '--format=qcow2', '-a', DISK],
        input='run\n' + '\n'.join(commands) + '\n', text=True,
        errors='replace', stdout=subprocess.PIPE, timeout=150, check=True)
    return result.stdout.splitlines()


def root_partition():
    parts = fish('list-partitions')
    require(0 < len(parts) <= 32 and all(re.fullmatch('/dev/sda[1-9][0-9]*', p)
                                        for p in parts), 'Неожиданная разметка диска')
    types = fish(*(f'part-get-gpt-type /dev/sda {p[8:]}' for p in parts))
    roots = [p for p, t in zip(parts, types, strict=True) if t.lower() == UFS]
    require(len(roots) == 1, 'Ожидался один раздел FreeBSD UFS в GPT')
    return roots[0]


def report(path, lines):
    log = '\n'.join(lines)
    print(f'[{path}] прочитано строк {len(lines)}')
    if path == '/usr/libexec/nuageinit':
        for term in ('runcmd', 'bootcmd', 'network-config', 'ssh_pwauth', 'ssh_authorized_keys'):
            print(f'  {term}', 'есть в тексте' if term in log else 'нет в просмотренном тексте')
        return
    if path == '/etc/ssh/sshd_config':
        for directive in ('PasswordAuthentication', 'PermitRootLogin', 'UsePAM'):
            for value in re.findall(r'^\s*' + directive + r'\s+(yes|no|prohibit-password)\b', log, re.I | re.M):
                print(f'  {directive} {value} (в файле)')
        return
    if path.startswith('/etc/'):
        for key in ('nuageinit_enable', 'sshd_enable', 'firstboot_pkg_upgrade_enable'):
            for value in re.findall(r'''^\s*''' + key + r'''\s*=\s*["']?(YES|NO)\b''', log, re.I | re.M):
                print(f'  {key} = {value}')
        if re.search(r'^hostname=["\x27]?sys-firewall\b', log, re.M):
            print('  hostname = sys-firewall')
        for key, expected in [('ifconfig_vtnet0', endpoint.current().ip),
                              ('ifconfig_vtnet1', '10.137.1.2'),
                              ('defaultrouter', '10.137.1.1'), ('ifconfig_DEFAULT', '')]:
            for value in re.findall(r'^\s*' + key + r'\s*=([^\n]*)', log, re.M):
                if 'DHCP' in value.upper():
                    status = 'DHCP'
                elif expected and expected in re.findall(r'[0-9.]+', value):
                    status = expected
                else:
                    status = 'другое значение'
                print(f'  {key} = {status}')
        return
    for term in ('nuageinit', 'yaml', 'invalid', 'cannot', 'attempt to', 'nil value',
                 'user-data', 'network-config', 'unsupported', 'not found', 'NoCloud', 'DHCP', 'vtnet0', 'vtnet1', 'runcmd', 'scripts-user',
                 'warning', 'error', 'failed', 'traceback', 'timeout', 'out of swap'):
        count = log.lower().count(term.lower())
        if count:
            print(f'  {term} × {count}')


def verify_disk(xml, *, lookup=None):
    disks = xml.findall("./devices/disk[@device='disk']")
    require(len(disks) == 1, f'Ожидался один системный диск, найдено {len(disks)}')
    disk = disks[0]
    source = disk.find('source')
    driver = disk.find('driver')
    kind = disk.get('type')
    fmt = driver.get('type') if driver is not None else None
    require(source is not None, f'В XML диска {kind!r} отсутствует source')
    attrs = {k: source.get(k) for k in ('file', 'pool', 'volume') if k in source.attrib}
    print(f'[DISK] type={kind!r} format={fmt!r} source={attrs!r}', flush=True)
    require(fmt == 'qcow2', f'Ожидался формат qcow2, получен {fmt!r}')
    if kind == 'volume':
        name = DISK.rsplit('/', 1)[1]
        require(attrs == {'pool': 'default', 'volume': name},
                f'Ожидался том default/{name}')
        path = (lookup or virsh)('vol-path', '--pool', 'default', name)
        require(path == DISK, f'Путь тома {path!r} отличается от {DISK}')
    else:
        require(kind == 'file' and attrs == {'file': DISK},
                f'Ожидался файл {DISK} или соответствующий том default')


def main():
    verify_disk(ET.fromstring(virsh('dumpxml', 'sys-firewall')))
    print('[INFO] Только чтение. Данные работающей ВМ могут изменяться между проверками.', flush=True)
    mount = f'mount-vfs ro,ufstype=ufs2 ufs {root_partition()} /'
    paths = FILES + MARKERS
    flags = fish(mount, *(f'is-file {p} followsymlinks:true' for p in paths))
    require(len(flags) == len(paths) and set(flags) <= {'true', 'false'}, 'Ошибка проверки файлов')
    present = []
    for path, flag in zip(paths, flags):
        print(path, 'найден' if flag == 'true' else 'не найден')
        if flag == 'true' and path in FILES:
            present.append(path)
    require(present, 'Нет доступных файлов диагностики')
    token = secrets.token_hex(16)
    commands = [cmd for p in present for cmd in (f'tail-n 1500 {p}', f'echo {token}')]
    lines = fish(mount, *commands)
    require(lines.count(token) == len(present), 'Неполный вывод guestfish')
    for path in present:
        end = lines.index(token)
        report(path, lines[:end])
        lines = lines[end+1:]


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, ET.ParseError) as error:
        sys.exit(f'[FAIL] {error}')
