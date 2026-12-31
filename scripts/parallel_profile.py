"""Local identities of independent gateways. Never writes primary state."""
import argparse
import os
from pathlib import Path
import re
import secrets
import stat
from uuid import UUID, uuid4, uuid5

import endpoint
import firewall_os
import locations
from gateway_nodes import ADDITIONAL, ALIASES
from pci_audit import require
from state_file import write_json

ROOT = Path(__file__).resolve().parents[1]
SIDES = ('lan','wan','alpine','bridge')


def private_dir(path):
    info = path.lstat()
    owner = int(os.environ.get('SUDO_UID','0')) if os.geteuid()==0 else os.geteuid()
    require(stat.S_ISDIR(info.st_mode) and path.resolve(strict=True)==path
            and info.st_uid==owner and not info.st_mode & 0o077, f'Проверьте владельца и права 0700 на {path}')


def pair(profile):
    return endpoint.validated(profile['ip'],profile['port'])


def mac(uid, side):
    return '52:54:00:' + uuid5(UUID(uid),side).bytes[:3].hex(':')


def addresses(uid):
    return {mac(uid,side) for side in SIDES}


class Gateway:
    mac = staticmethod(mac)
    pair = staticmethod(pair)

    def __init__(self,node,root=ROOT):
        self.node = node
        self.ROOT = root
        self.NAME = node.name
        self.SYSTEM = node.system
        self.WAN = node.address
        self.GATEWAY = node.gateway
        self.LINK = node.link
        self.BRIDGE = node.bridge
        self.ALIAS = 'ua-netvm-'+node.name.removeprefix('sys-')
        self.DIRECTORY = root/node.directory
        self.PROFILE = self.DIRECTORY/'profile.json'
        self.BUNDLE = self.DIRECTORY/'image'
        self.DISK = locations.IMAGES/(node.name+'.qcow2')
        self.BINDING = self.DIRECTORY/'disk.json'
        self.CONFIGURED = self.DIRECTORY/'configured.json'

    def check_manifest(self):
        import yaml
        key = 'parallel_'+self.NAME.removeprefix('sys-')
        try:
            spec = yaml.safe_load((self.ROOT/'PROJECT_MANIFEST.yaml').read_text())[key]
        except (yaml.YAMLError,KeyError,TypeError) as error:
            raise ValueError(f'Проверьте раздел {key} в PROJECT_MANIFEST.yaml') from error
        expected = dict(mode='development_only',default_enabled=False,requires_primary='freebsd',
                        guest=self.NAME,system=self.SYSTEM,service=self.node.service,upstream=self.node.upstream,
                        profile=str(self.PROFILE.relative_to(self.ROOT)),disk=str(self.DISK),lan='netvm-isolated',
                        wan=dict(network=self.LINK,bridge=self.BRIDGE,address=self.WAN+'/30',
                                 alpine=self.GATEWAY,host_ip=False),
                        transient=True,autostart=False,blind_host=False)
        require(self.node.upstream=='sys-net' and isinstance(spec,dict)
                and yaml.safe_dump({k:spec.get(k) for k in expected})==yaml.safe_dump(expected),
                f'Манифест {self.NAME} расходится с реализацией или выбран неподдерживаемый маршрут')

    def metadata(self):
        # The existing OpenBSD receipt hashes its original v1 profile verbatim.
        if self.NAME==ALIASES['gateway-1']:
            return dict(version=1)
        return dict(version=2,node=self.NAME,system=self.SYSTEM,upstream=self.node.upstream)

    def check(self,profile,primary):
        ep = pair(profile)
        meta = self.metadata()
        require(set(profile)==set(meta)|{'uuid','token','primary','ip','port','admin'}
                and type(profile['version']) is int and all(profile[k]==v for k,v in meta.items())
                and isinstance(profile['uuid'],str) and str(UUID(profile['uuid']))==profile['uuid']
                and UUID(profile['uuid']).version==4 and isinstance(profile['token'],str)
                and re.fullmatch('[0-9a-f]{32}',profile['token'])
                and isinstance(profile['admin'],str) and firewall_os.public_key(profile['admin'])==profile['admin']
                and profile['primary']==primary.uri and ep.ip!=primary.ip and ep.port!=primary.port
                and len(addresses(profile['uuid']))==len(SIDES),
                f'Ошибка профиля {self.NAME}. Нужны отдельные IP и порт и исходная FreeBSD.')
        return profile

    def _others(self,primary):
        for node in ADDITIONAL:
            if node.name==self.NAME:
                continue
            other = Gateway(node,self.ROOT)
            if os.path.lexists(other.DIRECTORY):
                private_dir(other.DIRECTORY)
                if os.path.lexists(other.PROFILE):
                    yield other.check(firewall_os._read(other.PROFILE)[0],primary)
                else:
                    require(not any(other.DIRECTORY.iterdir()),f'Есть данные {other.NAME} без профиля')

    def _distinct(self,profile,others):
        for other in others:
            require(all(profile[k]!=other[k] for k in ('uuid','token','ip','port'))
                    and not addresses(profile['uuid']).intersection(addresses(other['uuid'])),
                    f'Конфликт UUID, IP, порта, токена или MAC между {self.NAME} и другим профилем')
        return profile

    def _primary(self):
        require(firewall_os.current(self.ROOT)=='freebsd' and (self.ROOT/'infra/terraform.tfstate').is_file(),
                'Параллельная ВМ требует существующего стенда FreeBSD')
        return endpoint.deployed(self.ROOT)

    def load(self,*,recovery=False):
        private_dir(self.DIRECTORY)
        primary = self._primary()
        profile = self.check(firewall_os._read(self.PROFILE)[0],primary)
        # A broken, unrelated profile must not prevent a verified shutdown.
        return profile if recovery else self._distinct(profile,self._others(primary))

    def select(self,admin,*,ip=None,port=None):
        """Allocate once under setup_lock, including reservations of stopped nodes."""
        primary = self._primary()
        self.DIRECTORY.mkdir(mode=0o700,exist_ok=True)
        private_dir(self.DIRECTORY)
        if not os.path.lexists(self.PROFILE):
            require(not any(self.DIRECTORY.iterdir()),f'Есть данные {self.NAME} без профиля. Восстановите профиль.')
            others = list(self._others(primary))
            used = [primary,*(pair(item) for item in others)]
            for _ in range(128):
                proposal = endpoint.generate()
                if all(proposal.ip!=ep.ip and proposal.port!=ep.port for ep in used):
                    break
            else:
                raise ValueError('Не найдена свободная пара IP и порта')
            record = dict(self.metadata(),uuid=str(uuid4()),token=secrets.token_hex(16),primary=primary.uri,
                          ip=proposal.ip if ip is None else ip,port=proposal.port if port is None else port,
                          admin=admin)
            self._distinct(self.check(record,primary),others)
            write_json(self.PROFILE,record,replace=False)
        profile = self.load()
        require(profile['admin']==admin,'Изменился открытый ключ администратора')
        endpoint.matching(pair(profile),ip=ip,port=port)
        return profile

    def receipt(self,profile):
        private_dir(self.BUNDLE)
        record,digest = firewall_os._read(self.BUNDLE/'receipt.json')
        require(set(record)=={'profile','host_key','sha256','wan'}
                and record['profile']==profile and record['wan']==self.WAN
                and isinstance(record['host_key'],str) and firewall_os.public_key(record['host_key'])==record['host_key']
                and record['host_key']!=profile['admin'] and isinstance(record['sha256'],str)
                and re.fullmatch('[0-9a-f]{64}',record['sha256']),
                f'Ключ или параметры отдельного образа {self.NAME} не соответствуют профилю')
        return record,digest

    def binding(self,profile):
        record,_ = firewall_os._read(self.BINDING)
        require(set(record)=={'receipt','inode','primary_uuid','net_uuid','lan_peer','wan_peer'}
                and record['receipt']==self.receipt(profile)[1]
                and isinstance(record['inode'],str) and re.fullmatch('[1-9][0-9]*',record['inode'])
                and all(isinstance(record[k],str) and str(UUID(record[k]))==record[k]
                        for k in ('primary_uuid','net_uuid'))
                and len({profile['uuid'],record['primary_uuid'],record['net_uuid']})==3
                and record['wan_peer']==mac(profile['uuid'],'alpine')
                and all(isinstance(record[k],str) and re.fullmatch('[0-9a-f]{2}(:[0-9a-f]{2}){5}',record[k])
                        for k in ('lan_peer','wan_peer')),
                f'Повреждена регистрация рабочего диска {self.NAME}')
        return record


NODES = {node.name:Gateway(node) for node in ADDITIONAL}
OPENBSD = NODES['sys-openbsd']
NETBSD = NODES['sys-netbsd']


class _SelectNode(argparse.Action):
    def __call__(self,parser,namespace,values,option_string=None):
        if getattr(namespace,'_node_selected',False):
            parser.error('Укажите --node только один раз')
        namespace._node_selected = True
        setattr(namespace,self.dest,values)


def node_argument(parser):
    parser.add_argument('--node',choices=tuple(NODES),default=ALIASES['gateway-1'],
                        type=lambda name:ALIASES.get(name,name),action=_SelectNode,
                        metavar='{' + ','.join(ALIASES) + '}', help='Роль шлюза или сохранённый ID домена')


def for_node(name):
    require(isinstance(name,str) and name in NODES,'Неизвестный дополнительный узел')
    return NODES[name]


def for_system(system):
    matches = [p for p in NODES.values() if p.SYSTEM==system]
    require(len(matches)==1,'Выберите конкретный узел через --node')
    return matches[0]


def for_profile(profile):
    if 'node' not in profile:
        require('system' not in profile and profile.get('version',1)==1,'Профиль без имени узла')
        return for_node(ALIASES['gateway-1'])
    p = for_node(profile['node'])
    require(all(profile.get(k)==v for k,v in p.metadata().items()),'ОС или маршрут не совпадают с узлом')
    return p
