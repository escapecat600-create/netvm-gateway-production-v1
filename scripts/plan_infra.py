"""Preview or save a reviewed first-deployment plan. Never apply."""
import json
import os
import admin_key
import endpoint
from pathlib import Path
import subprocess
import sys
import locations
import firewall_os
import tempfile

from pci_audit import require
from topology import LAN, WAN, network

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / 'infra'
BASE = str(locations.FREEBSD_BASE)
EXPECTED = {
    'libvirt_network.netvm_wan',
    'libvirt_volume.freebsd_disk["sys-firewall"]',
    'libvirt_cloudinit_disk.freebsd_seed["sys-firewall"]',
    'libvirt_domain.freebsd_node["sys-firewall"]',
    'local_file.ansible_inventory',
}


def expected_resources(root=None):
    if firewall_os.system(root or ROOT).seed:
        return EXPECTED
    return EXPECTED - {'libvirt_cloudinit_disk.freebsd_seed["sys-firewall"]'}


def base():
    return BASE if firewall_os.system(ROOT).seed else str(locations.OPENBSD_BASE)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def deployed_resources(tofu, root, virsh):
    require(run(*tofu,'workspace','show')=='default','Нужен workspace default')
    state = json.loads(run(*tofu,'show','-json'))['values']
    resources = state['root_module']
    entries = resources['resources']
    expected = expected_resources(root)
    require(not resources.get('child_modules') and len(entries)==len(expected)
            and {r['address'] for r in entries}==expected
            and all(r['address'].split('.')[0]==r['type'] for r in entries),
            'Состав state отличается от v1. Применение запрещено. См. STATE_MIGRATION.md')
    values = {r['type']:r['values'] for r in entries}
    require(values['libvirt_domain']['id']==virsh('domuuid','sys-firewall')
            and values['libvirt_network']['id']==virsh('net-uuid','netvm-wan'),
            'UUID рабочего окружения не совпадают со state')
    return values, state.get('outputs',{})


def openbsd_record(root, values, outputs, ep, admin):
    binding = outputs.get('openbsd_installation_sha256',{}).get('value')
    require(binding and not os.path.lexists(root/firewall_os.PENDING)
            and values['libvirt_volume'].get('base_volume_id')==str(locations.OPENBSD_BASE)
            and not values['libvirt_domain'].get('cloudinit'),
            'Не подтверждены образ и профиль OpenBSD в state')
    return firewall_os.receipt(ep,admin,root,expected_hash=binding)


def inventory(final=False):
    def virsh(*args):
        return run('sudo', 'virsh', '-c', 'qemu:///system', *args)

    run('sudo', 'python3', '-I', str(ROOT/'scripts/check_autostart.py'))
    domains = virsh('list', '--all', '--name').splitlines()
    nets = virsh('net-list', '--all', '--name').splitlines()
    volumes = {line.split()[0] for line in virsh('vol-list', 'default').splitlines() if line.strip()}
    require('sys-firewall' not in domains and WAN not in nets and
            not {'sys-firewall.qcow2', 'sys-firewall-seed.iso'}.intersection(volumes),
            'Уже есть ресурсы OpenTofu. Сначала сверить состояние по STATE_MIGRATION.md.')
    require(virsh('vol-path', '--pool', 'default', Path(base()).name) == base(),
            'Проверьте базовый образ через ./install.sh --prepare-infra')
    if LAN in nets:
        network(virsh('net-dumpxml', LAN), LAN)
    if LAN not in virsh('net-list', '--name').splitlines():
        require(not final, 'LAN не активна. Сначала ./install.sh --prepare-lan')
        print(f'[WARN] {LAN} не активна. Предварительный план возможен, запуск ВМ отложен.')
    if final:
        require(LAN in nets, 'Не удалось подтвердить LAN.')
        network(virsh('net-dumpxml', LAN, '--inactive'), LAN)
        run('sudo', 'firewall-cmd', '--zone=drop', '--query-interface=virbr-netvm')
        require(not Path('/sys/class/net/virbr-netwan').exists(), 'Мост virbr-netwan уже существует.')
    if (ROOT/'ansible/inventory.yml').exists():
        print('[WARN] При будущем применении OpenTofu может перезаписать ansible/inventory.yml. Сохраните локальные изменения.')


def review(plan):
    changes = plan['resource_changes']
    for item in changes:
        print(','.join(item['change']['actions']), item['address'])
    expected = expected_resources()
    require(len(changes) == len(expected) and {i['address'] for i in changes} == expected
            and all(i['change']['actions'] == ['create'] for i in changes),
            'План отличается от ожидаемого состава ресурсов sys-firewall. Нужен ручной разбор.')
    require(not plan.get('errored') and plan.get('complete', True) and not plan.get('deferred_changes'),
            'Неполный план.')
    require(not plan.get('resource_drift'), 'Обнаружено расхождение со state в плане первой установки.')
    print(f'[OK] Создание {len(expected)} ресурсов, изменений 0, удалений 0. Применения не было.')


def check_network_config(raw, ep=None):
    import yaml
    ep = ep or endpoint.current()
    expected = {'version': 2, 'ethernets': {
        'vtnet0': {'addresses': [f'{ep.ip}/24']},
        'vtnet1': {'addresses': ['10.137.1.2/24'], 'gateway4': '10.137.1.1'}}}
    require(isinstance(raw, str) and yaml.safe_load(raw) == expected,
            'Пустой или неверный network-config FreeBSD')


def check_parameters(plan, public_key, *, new=False):
    import yaml
    ep = endpoint.selected(ROOT) if new else endpoint.current(ROOT)
    if new:
        require(plan.get('variables',{}).get('netvm_endpoint',{}).get('value')==ep.variables()['netvm_endpoint'],
                'Параметры адреса и порта в плане отличаются от локальной записи. Повторите --review-infra.')
    changes = {item['type']: item['change'] for item in plan['resource_changes']}
    resources = {kind: change['after'] for kind, change in changes.items()}
    def expect(kind, **fields):
        for key, value in fields.items():
            actual = resources[kind].get(key)
            if isinstance(value, bool):
                unknown = changes[kind].get('after_unknown') or {}
                require(actual is value and isinstance(unknown, dict) and unknown.get(key, False) is False,
                        f'В плане ожидается {kind}.{key} = {str(value).lower()}.')
            else:
                require(actual == value, f'Проверьте {kind}.{key} в плане.')
    expect('libvirt_network', name=WAN, bridge='virbr-netwan', mode='none', autostart=True)
    require(not resources['libvirt_network'].get('addresses'), 'Обнаружены адреса хоста на WAN.')
    expect('libvirt_volume', name='sys-firewall.qcow2', pool='default', format='qcow2',
           base_volume_id=base(), size=8589934592)
    expect('libvirt_domain', name='sys-firewall', memory=512, vcpu=1, running=True, autostart=False)
    vm = resources['libvirt_domain']
    require([i['network_name'] for i in vm['network_interface']] == [LAN, WAN], 'Проверьте порядок NIC.')
    choice = firewall_os.current(ROOT)
    require(plan.get('variables',{}).get('firewall_os',{}).get('value','freebsd') == choice,
            'ОС sys-firewall в плане отличается от выбранной')
    if choice == 'openbsd':
        import prepare_openbsd
        receipt_hash = plan.get('planned_values',{}).get('outputs',{}).get(
            'openbsd_installation_sha256',{}).get('value')
        require(receipt_hash and not os.path.lexists(ROOT/firewall_os.PENDING)
                and not vm.get('cloudinit') and 'libvirt_cloudinit_disk' not in resources
                and not (changes['libvirt_domain'].get('after_unknown') or {}).get('cloudinit'),
                'OpenBSD требует проверенной установки без диска cloud-init.')
        record = firewall_os.receipt(ep,public_key,ROOT,expected_hash=receipt_hash)
        prepare_openbsd.verify_base(record['base_sha256'])
    else:
        expect('libvirt_cloudinit_disk', name='sys-firewall-seed.iso', pool='default')
        check_network_config(resources['libvirt_cloudinit_disk'].get('network_config'),ep)
        cloud = yaml.safe_load(resources['libvirt_cloudinit_disk']['user_data'])
        roots = [u for u in cloud['users'] if isinstance(u,dict) and u.get('name') == 'root']
        require(cloud['ssh_pwauth'] is False and len(roots) == 1 and roots[0].get('lock_passwd') is True
                and roots[0].get('ssh_authorized_keys') == [public_key.strip()], 'Проверьте SSH в cloud-init.')
        commands = cloud['runcmd']
        for setting in (f'ifconfig_vtnet0="inet {ep.ip} netmask 255.255.255.0"',
                        'ifconfig_vtnet1="inet 10.137.1.2 netmask 255.255.255.0"',
                        'defaultrouter="10.137.1.1"', 'gateway_enable="NO"'):
            require(any(isinstance(c,str) and setting in c for c in commands), 'Проверьте сеть cloud-init.')
    local = resources['local_file']
    target = ROOT/'ansible/inventory.yml'
    require(not target.is_symlink() and (INFRA/local['filename']).resolve() == target,
            'Неожиданный путь inventory.')
    expected = endpoint.expected_inventory(ROOT,ep)
    endpoint.check_inventory(local['content'],expected)
    require(endpoint.inventory_v1(ROOT, allow_template=new)==expected,'Изменились параметры sys-firewall')
    print('[OS]',firewall_os.system(ROOT).name)
    print('[OK] sys-firewall: 1 vCPU, 512 МиБ, QCOW2 8 ГиБ. Запуск при создании, автозапуск ВМ выключен.')
    print('[OK] netvm-isolated → netvm-wan, mode=none. Адреса, ключ SSH и inventory сверены.')
    print('[SOCKS]', ep.uri)
    return ep


def save_plan(tofu, key):
    folder = run('sudo', 'mktemp', '-d', '/run/netvm-plan.XXXXXXXX')
    path = folder + '/first.tfplan'
    try:
        subprocess.run([*tofu, 'plan', '-no-color', '-input=false', '-out='+path,
                        '-var=ssh_public_key_path='+str(key)], stdout=subprocess.DEVNULL, check=True)
        plan = json.loads(run(*tofu, 'show', '-json', path))
        review(plan)
        check_parameters(plan, key.read_text(),new=True)
        digest = run('sudo', 'sha256sum', path).split()[0]
    except BaseException:
        run('sudo', 'rm', '-f', '--', path)
        run('sudo', 'rmdir', '--', folder)
        raise
    print('[OK] Проверенный план:', path)
    print('SHA-256:', digest)
    return path, digest


def main(final=False):
    import cli_options
    options = cli_options.consume()
    key = admin_key.public_key()
    require(key.is_file() and key.suffix == '.pub', 'Укажите публичный ключ через SSH_PUB_KEY.')
    run('ssh-keygen', '-lf', str(key))
    inventory(final)
    endpoint.prepare(ROOT, **options.get('address', {}))
    tofu = ['sudo', 'tofu', f'-chdir={INFRA}']
    if final:
        return save_plan(tofu, key)
    with tempfile.TemporaryDirectory(prefix='netvm-preview-') as tmp:
        path = str(Path(tmp)/'preview.tfplan')
        # Keep cloud-init, SSH public key and provider details out of the summary.
        subprocess.run([*tofu, 'plan', '-no-color', '-input=false', '-out='+path,
                        '-var=ssh_public_key_path='+str(key)], stdout=subprocess.DEVNULL, check=True)
        data = json.loads(run(*tofu, 'show', '-json', path))
        review(data)
        check_parameters(data,key.read_text(),new=True)


if __name__ == '__main__':
    try:
        from development import development
        from service_state import setup_lock
        with development(), setup_lock():
            main(sys.argv[1:] == ["--save"])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
