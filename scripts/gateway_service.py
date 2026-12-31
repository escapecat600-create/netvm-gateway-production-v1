"""Choose an implementation of a requested service on an already provisioned OS."""
import hashlib
import json
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
from typing import NamedTuple

import firewall_os
from pci_audit import require
from verified_download import fetch


class Role(NamedTuple):
    playbook: str
    directory: str
    files: tuple
    package_host: str
    resolver: str


# Preserve the existing FreeBSD role path and deployment history.
SERVICES = {
    'socks': {
        'freebsd': Role('site.yml', 'freebsd_gateway', ('activate-pf.sh',),
                        'pkg.freebsd.org', 'drill'),
        'openbsd': Role('openbsd.yml', 'openbsd_socks', ('activate.py','netvmproxy','build.sh'),
                        'cdn.openbsd.org', 'dig'),
    },
}
SOCKS_DIR = Path(__file__).resolve().parents[1]/'services/socks'
PROFILE_FILE = SOCKS_DIR/'profile.json'
PACKAGE = Path('build/proxy-lab/3proxy.pkg')


def read_profile(path):
    """Validate all values before inserting any of them into guest shell commands."""
    error = 'Проверьте профиль services/socks/profile.json'
    require(path.resolve(strict=True)==path and path.is_file(),error)
    profile = json.loads(path.read_bytes(),object_pairs_hook=firewall_os._unique)
    require(isinstance(profile,dict) and set(profile)=={'releases','source','freebsd_pkg'}
            and all(isinstance(d,dict) and all(isinstance(v,str) for v in d.values())
                    for d in profile.values()),error)
    releases,source,pkg = profile['releases'],profile['source'],profile['freebsd_pkg']
    require(set(releases)=={'freebsd','openbsd','netbsd'}
            and all(re.fullmatch(r'[0-9]+\.[0-9]+',v) for v in releases.values())
            and set(source)=={'version','url','sha256'}
            and set(pkg)==set(source)|{'packagesite','binary_sha256'}
            and all(re.fullmatch('[a-f0-9]{64}',v)
                    for v in (source['sha256'],pkg['sha256'],pkg['binary_sha256'])),error)
    version = source['version']
    major = releases['freebsd'].split('.')[0]
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',version)
            and source['url']==f'https://github.com/3proxy/3proxy/releases/download/{version}/3proxy-{version}.tar.gz'
            and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(_[0-9]+)?',pkg['version'])
            and re.fullmatch('[ybndrfg8ejkmcpqxot1uwisza345h769]{103}',pkg['packagesite'])
            and pkg['url']==f"https://pkg.freebsd.org/FreeBSD:{major}:amd64/latest/All/Hashed/"
                            f"3proxy-{pkg['version']}~2${pkg['packagesite'][:8]}.pkg",error)
    return profile


# Some read-only helpers run from a copy of scripts/ without the deployment assets.
PROFILE = read_profile(PROFILE_FILE) if PROFILE_FILE.exists() else {}
PROXY_URL = PROFILE.get('source',{}).get('url')
PROXY_SHA256 = PROFILE.get('source',{}).get('sha256')


def expected_release(os_id):
    require(os_id in PROFILE.get('releases',{}),'Нет ОС в services/socks/profile.json')
    return PROFILE['releases'][os_id]


def expected_version(os_id):
    expected_release(os_id)
    return PROFILE['freebsd_pkg' if os_id=='freebsd' else 'source']['version']


def verify_package(data):
    """Check the same FreeBSD catalog entry and bytes in the lab and deployment."""
    pkg = PROFILE['freebsd_pkg']
    raw = int.from_bytes(hashlib.blake2b(data).digest(),'little')
    encoded = ''.join('ybndrfg8ejkmcpqxot1uwisza345h769'[(raw>>i)&31] for i in range(0,512,5))
    require(encoded==pkg['packagesite'] and hashlib.sha256(data).hexdigest()==pkg['sha256'],
            'Не совпадает контрольная сумма пакета FreeBSD.')


def resolve(root, service, *, os_id=None):
    if os_id is None:
        os_id = firewall_os.current(root)
    if not isinstance(service,str) or not isinstance(os_id,str) or os_id not in SERVICES.get(service,{}):
        raise ValueError('Нет реализации выбранной службы для этой ОС sys-firewall')
    return SERVICES[service][os_id]


def prepare_source(root, role):
    """Make service downloads fail before handing a controller to sys-net."""
    require(PROFILE,'Нет services/socks/profile.json')
    if role == SERVICES['socks']['openbsd']:
        return fetch(root,PROXY_URL,PROXY_SHA256)
    if role == SERVICES['socks']['freebsd'] and os.path.lexists(root/PACKAGE):
        path = root/PACKAGE
        require(path.resolve(strict=True)==path and path.is_file(),f'Проверьте файл {path}')
        verify_package(path.read_bytes())
        return path
    return None


def socks_log_dir():
    path = Path(__file__).with_name('socks_log_dir.sh')
    require(path.resolve(strict=True)==path and path.is_file(),'Проверьте scripts/socks_log_dir.sh')
    return path.read_bytes()


def socks_template():
    path = SOCKS_DIR/'3proxy.cfg.j2'
    require(path.resolve(strict=True)==path and path.is_file(),f'Проверьте файл {path}')
    return path.read_bytes()


def verify_dns(role, server, query):
    address = IPv4Address(server)
    domain = role.package_host
    print('[STEP] Проверка DNS для',domain,'через sys-firewall',flush=True)
    answer = query(f'{role.resolver} @{address} {domain} A')
    success = 'status: NOERROR' if role.resolver=='dig' else 'rcode: NOERROR'
    rows = answer.partition(';; ANSWER SECTION:')[2].split(';;')[0].splitlines()
    require(success in answer and any(len(r)==5 and r[2:4]==['IN','A'] and IPv4Address(r[4]).is_global
                                     for r in map(str.split,rows)),
            f'Нет подтверждённого DNS-ответа для {domain}')


def snapshot(root, service, *, os_id=None):
    """Build the exact file set for both the syntax check and the later application."""
    role = resolve(root,service,os_id=os_id)
    directory = 'roles/'+role.directory+'/'
    sources = {
        'ansible.cfg':'ansible.cfg',
        'site.yml':role.playbook,
        directory+'tasks/main.yml':directory+'tasks/main.yml',
        directory+'templates/pf.conf.j2':directory+'templates/pf.conf.j2',
    }
    for name in role.files:
        sources[directory+'files/'+name] = directory+'files/'+name
    contents = {}
    if service == 'socks':
        contents[directory+'templates/3proxy.cfg.j2'] = socks_template()
        contents[directory+'files/socks_log_dir.sh'] = socks_log_dir()
    for dest,name in sources.items():
        path = root/'ansible'/name
        require(path.resolve(strict=True)==path and path.is_file(),f'Проверьте файл {name}')
        contents[dest] = path.read_bytes()
    source = prepare_source(root,role)
    if role == SERVICES['socks']['freebsd']:
        pkg = PROFILE['freebsd_pkg']
        tasks = directory+'tasks/main.yml'
        contents[tasks] = (contents[tasks].decode().replace('@RELEASE@',expected_release('freebsd'))
                           .replace('@VERSION@',pkg['version']).replace('@URL@',pkg['url'])
                           .replace('@PACKAGE@',pkg['sha256']).replace('@BINARY@',pkg['binary_sha256']).encode())
        if source is not None:
            data = source.read_bytes()
            verify_package(data)
            contents[directory+'files/3proxy.pkg'] = data
    elif source is not None:
        tasks = directory+'tasks/main.yml'
        contents[tasks] = contents[tasks].replace(b'@RELEASE@',expected_release('openbsd').encode())
        build = directory+'files/build.sh'
        contents[build] = (contents[build].decode().replace('@VERSION@',expected_version('openbsd'))
                           .replace('@SOURCE@',PROXY_SHA256).encode())
        archive = source.read_bytes()
        require(hashlib.sha256(archive).hexdigest()==PROXY_SHA256,'Изменился архив 3proxy')
        contents[directory+'files/3proxy.tar.gz'] = archive
    return contents
