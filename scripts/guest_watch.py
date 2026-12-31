"""Read a bounded guest log window with an existing, pinned SSH identity."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace

import admin_key
import firewall_os
import gateway_nodes as nodes
from pci_audit import require
import socks_log
import ssh_access as access
import transition

FIELDS = ('fsck', 'io', 'panic', 'network', 'process', 'dns')
SYSTEMS = {'freebsd': 'FreeBSD', 'netbsd': 'NetBSD', 'openbsd': 'OpenBSD', 'alpine': 'Linux'}

# Aggregate inside the guest. No log text, arguments, or user names cross SSH.
# Windows may overlap across polls, and one line can match multiple categories.
SCRIPT = r"""set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin LC_ALL=C
test "$(uname -s)" = EXPECTED_OS
proxy=na
if [ EXPECTED_OS != Linux ]; then
    proxy=unknown
    if rows=$(ps -ax -o uid= -o comm= 2>/dev/null); then
        proxy=$(printf '%s\n' "$rows" | awk '
            $1 ~ /^[0-9]+$/ && NF>=2 {seen=1}
            $2 ~ /(^|\/)3proxy$/ {
                if ($1=="0") root=1
                else if ($1 ~ /^[1-9][0-9]*$/) user=1
                else invalid=1
            }
            END {print root?"root":(invalid||!seen?"unknown":(user?"nonroot":"absent"))}')
    fi
fi
printf 'WATCH %s ' "$proxy"
journal=unavailable
for file in /var/log/messages /var/log/syslog; do
    if [ -f "$file" ] && [ -r "$file" ] && [ ! -L "$file" ] &&
       window=$(tail -n 200 "$file" 2>/dev/null); then
        if [ -z "$window" ]; then journal=empty; continue; fi
        printf '%s\n' "$window" | awk '
            {line=tolower($0)}
            line ~ /fsck|unclean|not cleanly unmounted|file system dirty|filesystem dirty/ {fs++}
            line ~ /i\/o error|io error|read error|write error|medium error|device timeout/ {io++}
            line ~ /panic:|kernel panic|fatal trap|kernel oops/ {panic++}
            line ~ /link (state changed to )?down|no interfaces have a carrier|lost carrier|deauthenticated|disconnected|dhcp.*(fail|timeout|expired)|assoc.*timed out/ {net++}
            line ~ /segfault|segmentation fault|core dumped|out of memory|killed process|exited on signal|3proxy.*(failed|fatal)/ {proc++}
            line ~ /could not resolve any hostnames|temporary failure in name resolution|dns.*(timeout|timed out|servfail)/ {dns++}
            END {print "ok", NR, fs+0, io+0, panic+0, net+0, proc+0, dns+0}'
        exit
    fi
done
echo "$journal 0 0 0 0 0 0 0"
"""


def _parse(raw, uplink):
    row = re.fullmatch(rb'WATCH (root|nonroot|absent|unknown|na) (ok|empty|unavailable)'
                       rb'((?: [0-9]{1,3}){7})\n', raw)
    require(row is not None, 'Неизвестный ответ наблюдателя')
    proxy, journal = row[1].decode(), row[2].decode()
    lines, *values = map(int, row[3].split())
    require((proxy == 'na') == uplink and (journal == 'ok') == (lines > 0)
            and max(values) <= lines <= 200, 'Неверные счётчики наблюдателя')
    return dict(journal=journal, lines=lines, errors=dict(zip(FIELDS, values, strict=True)), proxy=proxy)


def _pin(name, address):
    uuid, _, line = access.pinned(name, address)
    require(line, 'Нет закреплённого ключа')
    state = subprocess.check_output(['virsh', '-r', '-c', 'qemu:///system', 'domstate', uuid],
                                    env=dict(os.environ, LC_ALL='C'), stdin=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=6)
    require(state.strip() == b'running', 'ВМ не работает')
    return uuid, line


def _snapshot(role):
    name = nodes.PRIMARY if role in ('primary', 'uplink') else nodes.ALIASES.get(role)
    require(name is not None and re.fullmatch('[a-z][a-z0-9-]*', name), 'Неизвестная роль')
    target = socks_log.resolve(SimpleNamespace(node=name, system=None, service='socks'))
    require(target.node == name and target.os in SYSTEMS and target.os != 'alpine', 'Неверный профиль')
    public = admin_key.public_key()
    admin_key.validate(public)
    admin_key.validate(public.with_suffix(''), True)
    admin = firewall_os.public_key(public.read_text())
    fw = _pin(name, target.ep.ip)
    if name != nodes.PRIMARY:
        profile = socks_log.profiles.for_node(name).load()
        require(fw == (target.uuid, f'{target.ep.ip} {target.host_key}') and profile['admin'] == admin
                and profile['uuid'] == target.uuid, 'Сменился профиль')
    elif target.os == 'openbsd':
        key = firewall_os.receipt(target.ep, admin)['host_key']
        require(fw[1] == f'{target.ep.ip} {key}', 'Не совпал ключ основной ВМ')
    net = _pin(nodes.UPLINK, access.NET) if role == 'uplink' else None
    if net:
        require(net[0] != fw[0] and net[1].split()[1:] != fw[1].split()[1:], 'Повтор идентичности ВМ')
    transition.check_proxy_route(target.ep)
    return target, fw, net, public, admin


def _collect(role, *, dhcp=False):
    require(not dhcp or role=='uplink','DHCP проверяется на uplink')
    if dhcp:
        import wifi_snapshot
    before = _snapshot(role)
    target, fw, net, public, _ = before
    system = SYSTEMS['alpine' if net else target.os]
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        folder = Path(tmp)
        def save(filename, line):
            path = folder / filename
            path.write_text(line+'\n')
            path.chmod(0o600)
            return path
        config = folder / 'config'
        access.configure(config, save('gateway', fw[1]), save('net', net[1]) if net else None, target.ep.ip)
        with config.open('a') as out:
            out.write('    AddKeysToAgent no\n    ForwardAgent no\n    PasswordAuthentication no\n'
                      '    KbdInteractiveAuthentication no\n    PreferredAuthentications publickey\n'
                      '    ControlMaster no\n    ControlPath none\n    ConnectionAttempts 1\n')
        require(admin_key.public_key() == public, 'Сменился ключ')
        result = subprocess.run(['ssh', '-T', '-F', str(config), '-o', 'ClearAllForwardings=yes',
                                 access.NET if net else target.ep.ip, '/bin/sh -s'],
                                input=(wifi_snapshot.SCRIPT if dhcp else SCRIPT.replace('EXPECTED_OS', system)).encode(),
                                timeout=20, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=dict(os.environ, SSH_ASKPASS_REQUIRE='never'), check=True)
        report = wifi_snapshot.parse(result.stdout) if dhcp else _parse(result.stdout, bool(net))
        require(_snapshot(role) == before, 'Изменились параметры ВМ')
        return report


def collect(role: str) -> dict:
    """One running role. Do not retry, enroll keys, unlock keys or start guests."""
    try:
        with redirect_stdout(io.StringIO()):
            return _collect(role)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise ValueError('Не удалось подтвердить состояние гостя') from None
