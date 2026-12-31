"""One persistent LAN address and SOCKS listener per sys-firewall deployment."""
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
from typing import NamedTuple

if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[1]
PROFILE = Path('infra/netvm-endpoint.auto.tfvars.json')
NETWORK = IPv4Network('10.137.0.0/24')
HOST = '10.137.0.2'


class Endpoint(NamedTuple):
    ip: str
    port: int

    @property
    def uri(self):
        return f'socks5h://{self.ip}:{self.port}'

    def variables(self):
        return {'netvm_endpoint': {'lan_ip': self.ip, 'socks_port': self.port}}


# Baseline in the distribution and deployments predating endpoint selection.
LEGACY = Endpoint('10.137.0.10', 41080)


def validated(ip, port):
    if (type(ip) is not str or IPv4Address(ip) not in NETWORK
            or ip in (HOST, str(NETWORK.network_address), str(NETWORK.broadcast_address))
            or type(port) is not int or not 1024 < port <= 65535):
        raise ValueError('Недопустимый адрес sys-firewall или порт SOCKS')
    return Endpoint(ip, port)


def generate():
    address = secrets.choice([str(a) for a in NETWORK.hosts() if str(a) not in (HOST, LEGACY.ip)])
    # Sample 1025..65534 uniformly, shifting the upper part by one to skip the old port.
    port = 1025 + secrets.randbelow(65535-1025)
    return validated(address, port + (port >= LEGACY.port))


def unique_fields(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError('Повторяющееся поле в параметрах SOCKS')
    return data


def current(root=None, *, required=False):
    """Read without allocating. The installer is the only writer."""
    path = (root or ROOT)/PROFILE
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if required:
            raise ValueError('Нет параметров SOCKS для нового плана. Повторите --review-infra.')
        return LEGACY
    except OSError as exc:
        raise ValueError(f'Нельзя открыть {path}: {exc}') from exc
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        owner = int(os.environ.get('SUDO_UID', '0')) if os.geteuid()==0 else os.geteuid()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022
                or info.st_size > 1024 or path.resolve(strict=True)!=path):
            raise ValueError(f'Проверьте владельца, права и тип {path}')
        try:
            data = json.loads(stream.read(1025), object_pairs_hook=unique_fields)
            fields = data['netvm_endpoint']
            pair = validated(fields['lan_ip'], fields['socks_port'])
            if data != pair.variables():
                raise ValueError('Неожиданные поля')
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f'Неверные параметры в {path}. Восстановите файл из копии.') from exc
    return pair


def matching(pair, *, ip=None, port=None):
    if (ip is not None and ip != pair.ip) or (port is not None and port != pair.port):
        raise ValueError('IP или порт отличаются от сохранённой пары. Автоматическая смена адреса существующей ВМ запрещена.')
    return pair


def prepare(root=None, *, ip=None, port=None):
    """Publish a complete file without replacing a concurrent selection or existing state."""
    root = root or ROOT
    path = root/PROFILE
    if path.parent.resolve(strict=True)!=path.parent:
        raise ValueError('Проверьте путь infra')
    for name in ('terraform.tfstate','terraform.tfstate.backup','.terraform.tfstate.lock.info'):
        if os.path.lexists(path.parent/name):
            raise ValueError('Обнаружен state или блокировка. Выбор новой пары запрещён.')
    inventory_v1(root, allow_template=True)
    if not os.path.lexists(path):
        random_pair = generate()
        pair = validated(random_pair.ip if ip is None else ip, random_pair.port if port is None else port)
        with tempfile.NamedTemporaryFile('w', dir=path.parent, prefix='.netvm-selection-') as tmp:
            json.dump(pair.variables(),tmp)
            tmp.write('\n')
            tmp.flush()
            os.fsync(tmp.fileno())
            try:
                os.link(tmp.name, path)
            except FileExistsError:
                # Another planner already published the selection. Verify the winner.
                return matching(selected(root),ip=ip,port=port)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    return matching(selected(root),ip=ip,port=port)


def selected(root=None):
    return current(root,required=True)


def expected_inventory(root, pair):
    import yaml
    try:
        manifest = yaml.safe_load((root/'PROJECT_MANIFEST.yaml').read_text())
        if 'firewall_guest' in manifest or os.path.lexists(root/'infra/netvm-firewall.auto.tfvars.json'):
            import firewall_os
            firewall_os.check_manifest(root,manifest)
        node = manifest['nodes']['sys-firewall']
        networks = node['interfaces']
        config = manifest['freebsd_endpoint']
        if (config != dict(selection='random_once_per_deployment',file=str(PROFILE),network='isolated',
                           port_min=1025,port_max=65535,legacy=LEGACY.variables()['netvm_endpoint'])
                or networks['lan'] != dict(address='netvm_endpoint.lan_ip',prefix=24,device='vtnet0')
                or node['proxy']['listen_port'] != 'netvm_endpoint.socks_port'
                or manifest['traffic']['application_proxy_uri'] != 'socks5h://{lan_ip}:{socks_port}'
                or manifest['networks']['isolated']['subnet'] != str(NETWORK)
                or manifest['networks']['isolated']['host_ip'] != HOST
                or networks['wan']['gateway'] != '10.137.1.1'):
            raise ValueError('Базовая топология отличается от манифеста')
        return {'all': {
            'vars': {'ansible_user':'root', 'ansible_python_interpreter':'/usr/local/bin/python3'},
            'hosts': {'sys-firewall': {
                'ansible_host':pair.ip, 'lan_ip':pair.ip,
                'wan_ip':str(IPv4Interface(networks['wan']['address']).ip),
                'upstream_gw':networks['wan']['gateway'],
                'upstream_dns':str(IPv4Address(node['dns_forwarder'])),
                'socks_port':pair.port, 'allow_direct_dns':False
            }}
        }}
    except (KeyError,TypeError,yaml.YAMLError) as exc:
        raise ValueError('Проверьте PROJECT_MANIFEST.yaml') from exc


def check_inventory(text, expected):
    import yaml
    try:
        # Keep boolean, numeric and string values distinct.
        if yaml.safe_dump(yaml.safe_load(text)) == yaml.safe_dump(expected):
            return
    except (TypeError,AttributeError,yaml.YAMLError) as exc:
        raise ValueError('Ошибка разбора inventory') from exc
    raise ValueError('Inventory не соответствует выбранным параметрам sys-firewall и SOCKS')


def inventory_v1(root=None, *, allow_template=False):
    root = root or ROOT
    pair = current(root)
    expected = expected_inventory(root, pair)
    path = root/'ansible/inventory.yml'
    template = allow_template and not os.path.lexists(root/'infra/terraform.tfstate')
    if template and not os.path.lexists(path):
        return expected
    if not path.is_file() or path.resolve(strict=True)!=path:
        raise ValueError('Проверьте путь inventory')
    text = path.read_text()
    try:
        check_inventory(text,expected)
    except ValueError:
        if not template:
            raise
        check_inventory(text,expected_inventory(root,LEGACY))
    return expected


def deployed(root=None):
    host = inventory_v1(root)['all']['hosts']['sys-firewall']
    return validated(host['lan_ip'],host['socks_port'])


if __name__=='__main__':
    try:
        if sys.argv[1:]==['--fields']:
            print(*(deployed() if os.path.lexists(ROOT/'infra/terraform.tfstate') else current()))
        elif sys.argv[1:]==['--check-profile']:
            selected()
        elif sys.argv[1:]==['--uri']:
            if not (ROOT/'infra/terraform.tfstate').is_file():
                raise ValueError('Пока нет развёрнутого шлюза. Адрес плана выводится при подготовке.')
            print(deployed().uri)
        else:
            sys.exit(2)
    except (OSError,ValueError) as error:
        sys.exit(f'[FAIL] {error}')
