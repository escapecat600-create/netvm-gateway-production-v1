"""Review replacement of an existing first boot. Never stop or apply."""
import json
import re
import os
import admin_key
from pathlib import Path
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET

import yaml
import apply_infra as deploy
import plan_infra as plan
import prepare_lan as lan
from check_freebsd import virsh, SEED
from inspect_freebsd import verify_disk, DISK
from pci_audit import require

VM = 'libvirt_domain.freebsd_node["sys-firewall"]'
DISK_ID = 'libvirt_volume.freebsd_disk["sys-firewall"]'
ISO = 'libvirt_cloudinit_disk.freebsd_seed["sys-firewall"]'
REPLACE = (VM, DISK_ID, ISO)
STATE = plan.INFRA / 'terraform.tfstate'


# Never print actual values or arbitrary map keys from state.
FIELDS = set("""
id name type arch machine memory vcpu autostart running emulator qemu_agent
cpu mode console target_port target_type source_host source_service
network_interface addresses network_id network_name hostname mac wait_for_lease
disk volume_id file scsi wwn cloudinit nvram firmware graphics listen_type
bridge dhcp dns enabled forward domain routes mtu pool format base_volume_id
base_volume_name base_volume_pool size source user_data meta_data network_config
filesystem video tpm boot_device cmdline dev kernel initrd description metadata fw_cfg_name
filename content file_permission directory_permission xml xslt uuid
""".split())
MISSING = object()


def shape(value):
    if value is MISSING:
        return 'absent'
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (list, dict, str)) and not value:
        return {list: '[]', dict: '{}', str: 'empty-string'}[type(value)]
    return type(value).__name__


def differences(old, new, path=''):
    if type(old) is type(new) and old == new:
        return
    if isinstance(old, dict) and isinstance(new, dict) and (not path or old and new):
        for field in sorted(old.keys() | new.keys()):
            name = field if field in FIELDS else '<field>'
            yield from differences(old.get(field, MISSING), new.get(field, MISSING),
                                   f'{path}.{name}' if path else name)
    elif isinstance(old, list) and isinstance(new, list) and old and new:
        for i in range(max(len(old), len(new))):
            yield from differences(old[i] if i < len(old) else MISSING,
                                   new[i] if i < len(new) else MISSING, f'{path}[{i}]')
    else:
        yield f'{path or "resource"} ({shape(old)} → {shape(new)})'


EMPTY_BLOCKS = {
    'filesystem': ('devices/filesystem',),
    'video': ('devices/video',),
    'tpm': ('devices/tpm',),
    'cmdline': ('os/cmdline',),
    'boot_device': ('os/boot', 'devices/*/boot'),
}


def empty_block(data, xml_pair):
    """Only accept one absent optional block normalized on this exact domain."""
    drift = data.get('resource_drift') or []
    if len(drift) != 1 or len(xml_pair) != 2:
        return None
    row = drift[0]
    change = row.get('change', {})
    if (row.get('address') != VM or change.get('actions') != ['update']
            or row.get('deposed') or row.get('previous_address')):
        return None
    old, new = change.get('before'), change.get('after')
    if not isinstance(old, dict) or not isinstance(new, dict) or not old.get('id'):
        return None
    planned = [r['change'] for r in data['resource_changes'] if r['address'] == VM]
    if len(planned) != 1 or planned[0]['actions'] != ['delete', 'create']:
        return None
    def exact(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    if not exact(planned[0]['before'], new):
        return None
    for field, selectors in EMPTY_BLOCKS.items():
        if old.get(field, MISSING) is not None or not exact(dict(old, **{field: []}), new):
            continue
        if planned[0]['after'].get(field) not in (None, []) or planned[0].get('after_unknown', {}).get(field):
            return None
        for root in xml_pair:
            if (root.findtext('uuid') != old['id'] or root.findtext('name') != 'sys-firewall'
                    or any(root.find(selector) is not None for selector in selectors)):
                return None
        return field
    return None


def summary(data, xml_pair=()):
    issues = []
    if data.get('errored'):
        issues.append('OpenTofu сообщил об ошибке')
    if data.get('complete', True) is not True:
        issues.append('OpenTofu не завершил планирование')
    if data.get('deferred_changes'):
        issues.append(f"Отложено изменений: {len(data['deferred_changes'])}")
    if data.get('resource_drift'):
        field = empty_block(data, xml_pair)
        if field:
            print(f'[INFO] {field}: null → [], блок отсутствует в обоих XML и не задан в плане.')
        else:
            issues.append(f"Расхождений со state: {len(data['resource_drift'])}")
    for section, label in [('resource_drift', 'DRIFT'), ('resource_changes', 'PLAN')]:
        for row in data.get(section) or []:
            addr = row.get('address')
            require(isinstance(row.get('change'), dict), 'Некорректная запись ' + label)
            change = row['change']
            actions = change['actions']
            safe = [a if a in ('no-op', 'create', 'delete', 'update', 'read') else '?' for a in actions]
            print(f'[{label}]', addr if addr in plan.EXPECTED else '<unknown>', ' → '.join(safe))
            if section == 'resource_drift' or (addr not in REPLACE and actions != ['no-op']):
                for item in differences(change.get('before'), change.get('after')):
                    print('  ', item)
    require(not issues, '. '.join(issues))


def report(build, kind, *, success=True):
    latest = build/f'{kind}-freebsd.latest'
    confirmed = build/f'{kind}-freebsd.log'
    if not os.path.lexists(latest):
        # Old releases wrote the last successful receipt as an ordinary file.
        require(not confirmed.is_symlink(), 'Нет ссылки на последнюю проверку FreeBSD')
        return confirmed.read_text()
    target = os.readlink(latest)
    require(re.fullmatch(kind+r'-result[.][a-zA-Z0-9_]{8}',target), 'Некорректный путь отчёта FreeBSD')
    if success:
        require(confirmed.is_symlink() and os.readlink(confirmed)==target,
                f'Последний --{kind}-freebsd не завершён успешно. Старая квитанция не используется.')
    path = build/target
    require(not path.is_symlink() and path.is_file() and path.stat().st_uid==os.getuid()
            and not path.stat().st_mode & 0o077, 'Проверьте права отчёта FreeBSD')
    return path.read_text()


def explain():
    log = report(plan.ROOT/'build','review',success=False)
    matches = re.findall(r'^\[INFO\] Закрытый каталог root (/var/tmp/netvm-review\.[A-Za-z0-9]{8})$', log, re.M)
    require(len(matches) == 1, 'Нужен один каталог из последней проверки.')
    folder = Path(matches[0])
    path = folder/'replacement.tfplan'
    require(plan.run('sudo', 'stat', '-c', '%u:%a', str(folder)) == '0:700',
            'Нужен закрытый каталог root.')
    plan.run('sudo', 'test', '!', '-L', str(path))
    plan.run('sudo', 'test', '-f', str(path))
    print('[INFO] Диагностика сохранённого плана. Текущее состояние ВМ не проверяется.')
    summary(json.loads(plan.run(*deploy.TOFU, 'show', '-json', str(path))))
    print('[INFO] Нет признаков незавершённого плана или дрейфа. Это не разрешение на применение.')


def validate(data, uuid, key, xml_pair=()):
    summary(data, xml_pair)
    rows = data["resource_changes"]
    require(len(rows) == len(plan.EXPECTED) and {r['address'] for r in rows} == plan.EXPECTED,
            'Состав ресурсов отличается от ожидаемых пяти.')
    for row in rows:
        addr = row['address']
        change = row['change']
        expected = ['delete', 'create'] if addr in REPLACE else ['no-op']
        actions = change['actions']
        require(actions == expected and not row.get('previous_address') and not row.get('deposed'),
                f'Недопустимое действие для {addr}.')
        if addr in REPLACE:
            old = change['before']
            if addr == VM:
                require(old['id'] == uuid and old['name'] == 'sys-firewall', 'UUID ВМ отличается от state.')
                require(old.get('autostart') is False,
                        'Автозапуск исходной sys-firewall должен быть выключен. См. STATE_MIGRATION.md.')
            elif addr == DISK_ID:
                require(old['id'] == DISK and old['pool'] == 'default' and old['base_volume_id'] == plan.BASE,
                        'Не совпадает исходный диск или его база.')
            else:
                require(old['id'].split(';')[0] == SEED and old['pool'] == 'default',
                        'Не совпадает старый ISO.')
    plan.check_parameters(data, key)
    cloud = yaml.safe_load(next(r for r in rows if r['address'] == ISO)['change']['after']['user_data'])
    require(not any(' restart' in c for c in cloud['runcmd']), 'В плане остался ранний restart.')


def copy_checked(source, dest):
    plan.run('sudo', 'test', '!', '-L', str(source))
    plan.run('sudo', 'install', '-m', '0600', '--', str(source), str(dest))
    plan.run('sudo', 'cmp', '--', str(source), str(dest))


def review():
    os.umask(0o077)
    require(not any(Path(p).exists() for p in ('/run/netvm-gateway.enabled', '/etc/netvm-gateway.enabled')),
            'Требуется Development mode.')
    require(STATE.is_file() and not STATE.is_symlink() and not (plan.INFRA/'.terraform.tfstate.lock.info').exists(),
            'Нужен существующий незаблокированный state.')
    plan.run('sudo', 'python3', '-I', str(plan.ROOT/'scripts/check_autostart.py'))
    tofu = deploy.TOFU
    require(plan.run(*tofu, 'workspace', 'show') == 'default', 'Проверьте workspace.')
    require(set(plan.run(*tofu, 'state', 'list').splitlines()) == plan.EXPECTED, 'Неожиданный state.')
    key = admin_key.public_key()
    require(key.is_file() and key.suffix == '.pub', 'Нет публичного ключа.')
    plan.run('ssh-keygen', '-lf', str(key))
    before = lan.routes()
    paths = lan.paths(before)
    require(lan.defaults(before), 'Отсутствует исходный маршрут.')
    deploy.postcheck(before, paths)
    uuid = virsh('domuuid', 'sys-firewall')
    require('sys-net' not in virsh('list', '--all', '--name').splitlines(), 'Уже существует sys-net.')
    xml = virsh('dumpxml', 'sys-firewall', '--inactive')
    def read_pair():
        return tuple(ET.fromstring(virsh('dumpxml', 'sys-firewall', *args))
                     for args in [('--inactive',), ()])
    pair = read_pair()
    require(ET.tostring(pair[0]) == ET.tostring(ET.fromstring(xml)), 'Постоянный XML изменился.')
    for root in pair:
        verify_disk(root)
        require(root.findtext('uuid') == uuid and len(root.findall('devices/disk')) == 2 and
                root.find(f"devices/disk[@device='cdrom']/source[@file='{SEED}']") is not None,
                'Не совпадают UUID или ISO в XML.')
    folder = Path(plan.run('sudo', 'mktemp', '-d', '/var/tmp/netvm-review.XXXXXXXX'))
    print('[INFO] Закрытый каталог root', folder, flush=True)
    copy_checked(STATE, folder/'terraform.tfstate')
    copy_checked(SEED, folder/'old.iso')
    with tempfile.TemporaryDirectory() as tmp:
        for name, value in [('domain.xml', xml), ('routes.json', json.dumps(before)),
                            ('lan.xml', virsh('net-dumpxml', lan.LAN, '--inactive')),
                            ('wan.xml', virsh('net-dumpxml', lan.WAN, '--inactive'))]:
            src = Path(tmp)/name
            src.write_text(value)
            copy_checked(src, folder/name)
    print('[INFO] State, ISO и XML сохранены. Диск не копировался. ВМ не останавливалась.')
    path = str(folder/'replacement.tfplan')
    subprocess.run([*tofu, 'validate', '-no-color'], check=True)
    plan.run(*tofu, 'plan', '-no-color', '-input=false', '-out='+path,
             '-var=ssh_public_key_path='+str(key), *['-replace='+a for a in REPLACE])
    data = json.loads(plan.run(*tofu, 'show', '-json', path))
    latest = read_pair()
    require(all(ET.tostring(a) == ET.tostring(b) for a,b in zip(pair, latest)),
            'XML изменился при планировании.')
    validate(data, uuid, key.read_text(), latest)
    plan.run('sudo', 'cmp', '--', str(STATE), str(folder/'terraform.tfstate'))
    deploy.postcheck(before, paths)
    print('[OK] Только план замены sys-firewall, её диска и ISO. Новая ВМ запустится при создании,'
          ' автозапуск останется выключенным. Применения не было.')
    digest = plan.run('sudo', 'sha256sum', path).split()[0]
    print('SHA-256', digest)
    return folder, digest, uuid, data, before, paths


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ["--explain"]:
            explain()
        else:
            review()
    except subprocess.CalledProcessError as error:
        sys.exit(f'[FAIL] {error.cmd[0]} завершился с кодом {error.returncode}. Применения не было.')
    except yaml.YAMLError:
        sys.exit('[FAIL] Некорректный YAML в плане.')
    except (ValueError, KeyError, TypeError, OSError, ET.ParseError) as error:
        sys.exit(f'[FAIL] {error}')
