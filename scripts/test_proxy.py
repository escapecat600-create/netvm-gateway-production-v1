"""Offline smoke test on a fresh FreeBSD overlay. No host networking or libvirt."""
from ipaddress import IPv4Address
import os
import secrets
from pathlib import Path
import subprocess
import tempfile
import time

from lab_3proxy import config, stage
from lab_freebsd import denied_ip, endpoint_line, inventory, prepare as prepare_guest, vm
from pci_audit import require


DENY_DOMAIN = 'incoming.telemetry.mozilla.org'
DENY_IP = '192.0.2.11'


def lab_config(values):
    settings = config(values=dict(values,netvm_socks_deny=[DENY_DOMAIN,DENY_IP,'198.51.100.0/24']))
    # Distinguish blocking an exact name from blocking its resolved address.
    records = ('nsrecord lab.test 192.0.2.10\n'
               f'nsrecord {DENY_DOMAIN} 192.0.2.10\n'
               f'nsrecord blocked.test {DENY_IP}\n')
    return settings.replace('daemon\n',records+'daemon\n')


def auth_assets(work, values):
    # Disposable lab credentials never use deployment inputs. Exercise quoting
    # and the full SOCKS5 field size. Only binary requests go to nc's stdin.
    user = 'client-test'
    password = ' :$"\\#@ ' + secrets.token_hex(123) + '"'
    require(len(password)==255,'Unexpected test password length')
    protected = lab_config(dict(values,netvm_socks_user=user,netvm_socks_password=password))
    (work/'auth.cfg').write_text(protected)
    assets = ['auth.cfg']
    for name, account, secret in [('valid',user,password),('wrong',user,password[:-1]+'!'),
                                  ('other','other',password)]:
        packet = b'\x05\x01\x02\x01' + bytes([len(account)]) + account.encode() + bytes([len(secret)]) + secret.encode()
        (work/name).write_bytes(packet)
        assets.append(name)
    for name,target in [('CONNECT','lab.test'),('DOMAIN',DENY_DOMAIN),('RESOLVED','blocked.test'),
                        ('IP',IPv4Address(DENY_IP)),('CIDR',IPv4Address('198.51.100.42')),
                        ('NUMERIC',IPv4Address('192.0.2.10'))]:
        if isinstance(target,str):
            address = bytes([3,len(target)]) + target.encode('ascii')
        else:
            address = b'\x01' + target.packed
        (work/name).write_bytes(b'\x05\x01\x00' + address + (8088).to_bytes(2,'big'))
        assets.append(name)
    for name in assets:
        (work/name).chmod(0o600)
    return assets


def prepare(work):
    values = inventory()
    # The second daemon uses the lab's ACL evidence format. The first uses the deployed format.
    settings = ''.join(line for line in lab_config(values).splitlines(keepends=True)
                       if not line.startswith(('log ', 'rotate ', 'logformat ')))
    settings = settings.replace('daemon\n','daemon\nlog /tmp/proxy.log\nlogformat "L%E %C %T"\n')
    (work/'endpoint').write_text(endpoint_line(values))
    prepare_guest(work, 'proxy_probe.sh', [*stage(work, settings), 'endpoint', *auth_assets(work,values)], values=values)
    return denied_ip(values)


CHECKS = ('START', 'AUTH_REQUIRED', 'AUTH_WRONG', 'AUTH_OTHER', 'AUTH_SOURCE', 'AUTH_CONNECT',
          'AUTH_NUMERIC', 'AUTH_DENY_DOMAIN', 'AUTH_DENY_IP', 'AUTH_DENY_RESOLVED', 'AUTH_DENY_CIDR',
          'STARTED', 'CONNECT', 'BIND', 'SOURCE', 'EXIT_0', 'DONE')


def verify(lines, denied):
    for label in CHECKS:
        require(lines.count('LAB_'+label) == 1, 'Нет однозначного подтверждения '+label)
    replies = [line for line in lines if line.startswith('LAB_UDP_REPLY_')]
    require(replies in (['LAB_UDP_REPLY_0500'], ['LAB_UDP_REPLY_05000502']),
            'Неожиданный ответ на UDP ASSOCIATE.')
    events = [line for line in lines if line.startswith('LAB_LOG_') and
              len(line.split()) >= 3 and line.split()[2] in ('CONNECT', 'BIND', 'UDPMAP')]
    expected = [
        'LAB_LOG_00000 10.137.0.2 CONNECT lab.test:8088',
        'LAB_LOG_00001 10.137.0.2 BIND lab.test:8088',
        'LAB_LOG_00001 10.137.0.2 UDPMAP 0.0.0.0:0',
        f'LAB_LOG_00001 {denied} CONNECT lab.test:8088',
    ]
    require(sorted(events) == sorted(expected), 'Журнал 3proxy не подтверждает ожидаемые решения ACL.')


def run(work, denied):
    args=vm.command(os.access('/dev/kvm',os.R_OK|os.W_OK))
    args.extend(['-drive','file=lab.iso,if=ide,index=3,media=cdrom,format=raw,readonly=on'])
    log=work/'console'
    log.touch(mode=0o600)
    with subprocess.Popen(args,cwd=work,stdin=subprocess.DEVNULL) as proc:
        try:
            end=time.monotonic()+300
            while proc.poll() is None and time.monotonic()<end:
                require(log.stat().st_size<8*1024**2,'Слишком большой журнал загрузки.')
                if b'LAB_DONE' in log.read_bytes():
                    break
                time.sleep(1)
            lines=log.read_bytes().decode(errors='replace').splitlines()
            for label in CHECKS:
                if 'LAB_'+label in lines:
                    print('[LAB] FreeBSD',label,'OK')
            verify(lines, denied)
            print('[OK] CONNECT проверен в режимах strong и iponly. Ошибочные данные, BIND, UDP ASSOCIATE и чужой IP отклонены.')
            print('[OK] В strong проверены запреты домена, IPv4, имени на запрещённом IP и CIDR. Разрешённый IPv4 доступен.')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


if __name__=='__main__':
    require(os.geteuid()!=0,'Не запускайте стенд от root.')
    require(not any(Path(p).exists() for p in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled')), 'Нужен Development mode.')
    vm.BUILD.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=vm.BUILD,prefix='socks-test.') as d:
        print('[STEP] Подготовка одноразовой FreeBSD и проверка пакета 3proxy',flush=True)
        denied = prepare(Path(d))
        print('[STEP] QEMU FreeBSD. Проверки SOCKS, до 300 с',flush=True)
        run(Path(d), denied)
