"""One fixed v1 output policy. Refuse to adopt a table of unknown origin."""
import json
import subprocess
import os
import sys
from pathlib import Path
import recovery
from recovery import guard_chain, match, payload, validate

RULES = """create table inet netvm_guard
add chain inet netvm_guard {chain} { type filter hook output priority -150; policy drop; }
add rule inet netvm_guard {chain} oifname "lo" accept
add rule inet netvm_guard {chain} oifname "virbr-netvm" ip saddr 10.137.0.2 ip daddr {ip} tcp dport {port} accept
"""


def run(*args, data=None, timeout=15):
    return subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                          check=True, timeout=timeout).stdout.strip()


def exists():
    return recovery.has_guard(run('nft', '-j', 'list', 'tables'))


def rules(token, ep):
    name = guard_chain(token)
    ip, port = recovery.endpoint_pair(*ep)
    return RULES.replace('{chain}',name).replace('{ip}',ip).replace('{port}',str(port))


def verify_guard(token, ep):
    identity, _ = recovery.inspect_guard({},token,ep)
    return identity


def rehearse(profiles, token, ep):
    # No interface is attached. Destroying the private namespace discards every test object.
    parent = os.readlink('/proc/self/ns/net')
    run('unshare','--net','--',sys.executable,'-B',str(Path(__file__).resolve()),
        '--rehearse',parent,token,data=json.dumps([profiles,ep]),timeout=25)


def private_test(parent, token, profiles, ep):
    if (os.readlink('/proc/self/ns/net')==parent
            or os.readlink('/proc/1/ns/net')==os.readlink('/proc/self/ns/net')
            or {row.partition(':')[0].strip() for row in Path('/proc/net/dev').read_text().splitlines()[2:]} != {'lo'}):
        raise ValueError('Изоляция тестового пространства сети не подтверждена')
    run('nft','-f','-',data=rules(token,ep))
    identity, _ = recovery.inspect_guard({},token,ep)
    recovery.batch(recovery.lease_rules(profiles,token)[0])
    active, cleanup = recovery.inspect_guard(profiles,token,ep,active=True)
    if active!=identity or not cleanup:
        raise ValueError('Не подтверждено действие временных правил')
    recovery.strict_guard(profiles,token,ep,identity)
    recovery.delete_guard(token,ep,identity)
    if exists():
        raise ValueError('В тесте осталась таблица nft')


if __name__=='__main__':
    if len(sys.argv)!=4 or sys.argv[1]!='--rehearse':
        sys.exit(2)
    profiles, ep = json.load(sys.stdin)
    private_test(sys.argv[2],sys.argv[3],profiles,ep)
