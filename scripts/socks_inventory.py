"""Read the installed SOCKS service without invoking 3proxy or fetching its configuration."""
import hashlib
from pathlib import Path
import re
import secrets
import shlex
from typing import NamedTuple

from jinja2 import Environment, StrictUndefined

import endpoint
from gateway_nodes import PRIMARY
import gateway_service
import parallel_profile
from pci_audit import require
import socks_auth
import socks_blocklist
import socks_history

ROOT = Path(__file__).resolve().parents[1]
# Use a fresh challenge so the probe never exports a stable hash of a password-bearing file.
PROBE = r"""set -eu
export LC_ALL=C PATH=/bin:/sbin:/usr/bin:/usr/sbin
system=$(uname -s)
release=$(uname -r)
case "$system" in
    FreeBSD)
        owner=0
        version=$(/usr/local/sbin/pkg query '%v' 3proxy)
        ;;
    OpenBSD|NetBSD)
        owner=$(id -u _netvmproxy)
        test "$owner" -gt 0
        bin=/usr/local/sbin/3proxy
        test -f "$bin"
        test ! -L "$bin"
        version=$(tr '\000' '\n' <"$bin" | grep -aoE '3proxy-[0-9]+[.][0-9]+[.][0-9]+' | sort -u)
        version=${version#3proxy-}
        ;;
    *) exit 1 ;;
esac
if socks_listener "$system" "$owner" "$1" "$2"; then running=1
else test "$?" -eq 1; running=0; fi
cfg=/usr/local/etc/3proxy.cfg
test ! -L "$cfg"
test -f "$cfg"
test -r "$cfg"
digest=$(awk 'NF {print} END {print "@CHALLENGE@"}' "$cfg" | sha256 -q)
printf '%s %s %s %s %s\n' "$system" "$release" "$version" "$running" "$digest"
"""


class State(NamedTuple):
    release: str
    version: str
    configuration: str
    running: bool


def listener_script():
    path = Path(__file__).with_name('socks_listener.sh')
    require(path.resolve(strict=True)==path and path.is_file(),'Проверьте scripts/socks_listener.sh')
    return path.read_bytes()


def logging_block(template=None):
    template = gateway_service.socks_template() if template is None else template
    rows = [line for line in template.splitlines() if line.startswith((b'log ',b'rotate ',b'logformat '))]
    block = b'\n'.join(rows)+b'\n'
    require([row.split()[0] for row in rows]==[b'log',b'rotate',b'logformat'] and block in template,
            'Проверьте блок журнала в шаблоне 3proxy')
    return block


def _configuration(target,challenge,digest):
    values = endpoint.expected_inventory(ROOT,target.ep)['all']['hosts'][PRIMARY]
    values['netvm_socks_deny'] = socks_blocklist.load(ROOT)
    if target.node==PRIMARY:
        credentials = socks_auth.load(target.ep)
        if credentials:
            values.update(netvm_socks_user=credentials['user'],netvm_socks_password=credentials['password'])
    else:
        gateway = parallel_profile.for_node(target.node)
        require(gateway.SYSTEM==target.os,'Изменилась ОС шлюза')
        values['wan_ip'] = gateway.WAN
    template = gateway_service.socks_template()
    block = logging_block(template)
    env = Environment(undefined=StrictUndefined,trim_blocks=True,keep_trailing_newline=True)
    data = env.from_string(template.decode()).render(**values).encode()
    require(data.count(block)==1,'Блок журнала отсутствует в конфигурации 3proxy')
    for state,config in [('current',data),('legacy',data.replace(block,b''))]:
        canonical = b''.join(line+b'\n' for line in config.split(b'\n') if line.strip())
        if hashlib.sha256(canonical+challenge.encode()+b'\n').hexdigest()==digest:
            return state
    return 'drift'


def inspect(ssh,target):
    require(target.service=='socks','Ожидается служба SOCKS')
    challenge = secrets.token_hex(16)
    source = listener_script()+b'\n'+PROBE.replace('@CHALLENGE@',challenge).encode()
    command = shlex.join(['/bin/sh','-s','--',target.ep.ip,str(target.ep.port)])
    rc,raw = socks_history.remote(ssh,command,source,512)
    row = re.fullmatch(rb'(FreeBSD|OpenBSD|NetBSD) ([0-9]+\.[0-9]+[A-Za-z0-9._-]{0,40}) '
                       rb'([0-9]+\.[0-9]+\.[0-9]+(?:_[0-9]+)?) ([01]) ([a-f0-9]{64})\n',raw)
    require(rc==0 and row and row[1].decode().lower()==target.os,'Не удалось подтвердить параметры 3proxy на узле')
    return State(row[2].decode(),row[3].decode(),_configuration(target,challenge,row[5].decode()),row[4]==b'1')
