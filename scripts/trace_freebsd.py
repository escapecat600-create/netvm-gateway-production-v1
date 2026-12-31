"""Reproduce the seed boot without access to the deployed disk or host network."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import endpoint
import locations
import tempfile
import time

from check_freebsd import SEED, require

BUILD = Path(__file__).resolve().parents[1] / 'build'
BASE = str(locations.FREEBSD_BASE)
RECEIPT = BUILD / 'freebsd-e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f.sha256'
EVENTS = re.compile(r'nuageinit|nocloud|network-config|user-data|meta-data|cidata|'
                    r'error parsing|nil value|stack traceback|runcmd|dhclient|'
                    r'no dhcpoffers|vtnet[01]|10\.137\.0\.\d{1,3}\b|10\.137\.1\.2|'
                    r'NETVM_[A-Z_0-9]+|no hostkeys available|bad configuration option|missing privilege separation|sys-firewall|sshd|login:|panic:|out of swap|failed|syntax error|'
                    r'not found|permission denied|firstboot|sysrc|timed out', re.I)


PROBES = {
    'LAN': "ifconfig vtnet0 | grep -Fq 'inet {host} netmask 0xffffff00'",
    'WAN': "ifconfig vtnet1 | grep -Fq 'inet 10.137.1.2 netmask 0xffffff00'",
    'ROUTE': "route -n get default | grep -Eq 'gateway: +10[.]137[.]1[.]1$'",
    'KEY': "grep -Fq -- '{key}' /root/.ssh/authorized_keys",
    'HOSTKEY': "test -s /etc/ssh/ssh_host_ed25519_key.pub",
    'CONFIG': "/usr/sbin/sshd -t",
    'SSHD': "/usr/sbin/service sshd onestatus",
    'LISTENER': "/usr/bin/ssh-keyscan -T 4 -t ed25519 {host} | grep -q ' ssh-ed25519 '",
    'EFFECTIVE': 'test "$effective_rc" -eq 0',
    'PASSWORD': """echo "$effective" | grep -qx 'passwordauthentication no'""",
    'ROOT': """echo "$effective" | grep -Eq '^permitrootlogin (without-password|prohibit-password)$'""",
    'PUBKEY': """echo "$effective" | grep -qx 'pubkeyauthentication yes'""",
}


def guest_probe(key,host):
    # Waiting synchronously in runcmd could block the remaining rc services.
    commands = [
        'export PATH=/sbin:/bin:/usr/sbin:/usr/bin',
        'sleep 10',
        'exec >/dev/ttyu0 2>&1',
        'i=0',
        'until /usr/sbin/service sshd onestatus >/dev/null 2>&1 || [ "$i" -ge 60 ]; '
        'do sleep 1; i=$((i+1)); done',
        'echo NETVM_WAIT_$i',
        f'effective=$(/usr/sbin/sshd -T -C user=root,addr=10.137.0.2,host=10.137.0.2,laddr={host},lport=22)',
        'effective_rc=$?',
    ]
    for label, probe in PROBES.items():
        commands.append(f'if {probe.format(key=key,host=host)}; then echo NETVM_{label}_OK; '
                        f'else echo NETVM_{label}_FAIL; fi')
    commands.append('echo NETVM_DONE')
    import shlex
    return '/usr/sbin/daemon -f /bin/sh -c ' + shlex.quote('; '.join(commands))


def build_seed(work):
    import base64
    import yaml
    from plan_infra import INFRA, check_network_config

    # Render the production template with the production inputs, without state or providers.
    ep = endpoint.current(INFRA.parent)
    for name in ('variables.tf', 'endpoint.tf', 'nodes.auto.tfvars', 'network-config.yaml.tftpl'):
        shutil.copyfile(INFRA / name, work / name)
    settings = INFRA / endpoint.PROFILE.name
    if settings.exists():
        shutil.copyfile(settings, work / settings.name)
    expr = 'base64encode(templatefile("${path.module}/network-config.yaml.tftpl", local.gateway_nodes["sys-firewall"]))'
    result = subprocess.check_output(['tofu', 'console', '-var=ssh_public_key_path=/unused'],
                                     cwd=work, input=expr+'\n', text=True, timeout=30)
    config = base64.b64decode(result.strip().strip('"'), validate=True).decode()
    check_network_config(config,ep)
    (work / 'network-config').write_text(config)
    subprocess.run(['xorriso', '-osirrox', 'on', '-indev', 'original.iso',
                    '-extract', '/user-data', 'user-data', '-extract', '/meta-data', 'meta-data'],
                   cwd=work, check=True, stdout=subprocess.DEVNULL)
    user = work / 'user-data'
    require(user.is_file() and not user.is_symlink(), 'Ожидался файл user-data')
    raw = user.read_text()
    cloud = yaml.safe_load(raw)
    root = next((u for u in cloud['users'] if isinstance(u, dict) and u.get('name') == 'root'), None)
    require(root and root.get('ssh_authorized_keys'), 'Нет ключа root на ISO')
    key = root['ssh_authorized_keys'][0].split()[1]
    require(re.fullmatch('[a-zA-Z0-9+/=]+', key), 'Неверный формат ключа')
    # Render the same user-data template as the deployed domain.
    shutil.copyfile(INFRA / 'user-data.yaml.tftpl', work / 'user-data.yaml.tftpl')
    pub = work / 'admin.pub'
    require(root['ssh_authorized_keys'][0].startswith('ssh-ed25519 '), 'Ожидался Ed25519')
    pub.write_text('ssh-ed25519 ' + key)
    expr = ('base64encode(templatefile("${path.module}/user-data.yaml.tftpl", '
            '{hostname="sys-firewall",node=local.gateway_nodes["sys-firewall"],'
            'public_key=trimspace(file(var.ssh_public_key_path))}))')
    result = subprocess.check_output(['tofu', 'console', '-var=ssh_public_key_path='+str(pub)],
                                     cwd=work, input=expr+'\n', text=True, timeout=30)
    raw = base64.b64decode(result.strip().strip('"'), validate=True).decode()
    cloud = yaml.safe_load(raw)
    extra = [guest_probe(key,ep.ip)]
    import json
    updated = raw.rstrip() + '\n' + ''.join('  - '+json.dumps(c)+'\n' for c in extra)
    cloud['runcmd'].extend(extra)
    require(yaml.safe_load(updated) == cloud, 'Не удалось добавить тестовые проверки')
    user.unlink()
    user.write_text(updated)
    subprocess.run(['xorriso', '-as', 'mkisofs', '-quiet', '-V', 'CIDATA', '-J', '-R',
                    '-o', 'seed.iso', 'user-data', 'meta-data', 'network-config'], cwd=work, check=True)


def check_result(data):
    failed = []
    for label in PROBES:
        statuses = re.findall(rb'NETVM_' + label.encode() + rb'_(OK|FAIL)\b', data)
        if statuses != [b'OK']:
            failed.append(label)
        print('[TEST]', label, ' '.join(v.decode() for v in statuses) or 'нет результата')
    require(not failed, 'Нет подтверждения проверок: ' + ', '.join(failed))
    print('[OK] Временная ВМ подтвердила адреса, маршрут, наличие ключа и настройки sshd.')


def command(kvm=True):
    args = ['qemu-system-x86_64', '-no-user-config', '-nodefaults', '-display', 'none',
            '-monitor', 'none', '-serial', 'file:console', '-no-reboot',
            '-machine', 'pc,accel=kvm' if kvm else 'pc,accel=tcg',
            '-cpu', 'host' if kvm else 'max', '-m', '512', '-smp', '1',
            '-drive', 'file=test.qcow2,if=virtio,format=qcow2',
            '-drive', 'file=seed.iso,if=ide,index=2,media=cdrom,format=raw,readonly=on']
    for i in range(2):
        args.extend(['-netdev', f'hubport,id=n{i},hubid={i}',
                     '-device', f'virtio-net-pci,netdev=n{i},mac=52:54:00:ab:cd:0{i}'])
    return args


def summarize(data):
    for line in data.decode(errors='replace').splitlines():
        terms = EVENTS.findall(line)
        if terms:
            print('[BOOT]', ' '.join(terms[:14]), flush=True)


def trace(work, kvm=True):
    console = work / 'console'
    console.touch(mode=0o600)
    with subprocess.Popen(command(kvm), cwd=work, stdin=subprocess.DEVNULL) as vm:
        try:
            end = time.monotonic() + 300
            with console.open('rb') as stream:
                seen = b''
                pending = b''
                while time.monotonic() < end:
                    data = stream.read(1024 * 1024)
                    seen += data
                    pending += data
                    if b'\n' in pending:
                        lines, pending = pending.rsplit(b'\n', 1)
                        summarize(lines)
                    require(stream.tell() < 8 * 1024**2, 'Превышен лимит консольного вывода')
                    if b'NETVM_DONE' in seen:
                        check_result(seen)
                        return
                    require(vm.poll() is None, f'QEMU завершился до входа, код {vm.returncode}')
                    time.sleep(1)
            raise ValueError('За 300 секунд нет маркера завершения теста')
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()
                    raise


def main():
    require(os.geteuid() != 0, 'Запускайте от обычного пользователя без sudo')
    kvm = os.access('/dev/kvm', os.R_OK | os.W_OK)
    print('[INFO] QEMU', 'KVM' if kvm else 'TCG')
    for exe in ('qemu-img', 'qemu-system-x86_64', 'tofu', 'xorriso'):
        require(shutil.which(exe), f'Нет {exe}')
    expected = RECEIPT.read_text().strip()
    require(shutil.disk_usage(BUILD).free > 13 * 1024**3, 'Нужно 13 ГиБ свободного места')
    print('[INFO] Копирую базовый образ и ISO. sudo используется только при отсутствии доступа на чтение.', flush=True)
    with tempfile.TemporaryDirectory(dir=BUILD, prefix='trace-') as name:
        work = Path(name)
        for src, dst in [(BASE, 'base.qcow2'), (SEED, 'original.iso')]:
            with (work / dst).open('xb') as out:
                if os.access(src, os.R_OK):
                    with open(src, 'rb') as source:
                        shutil.copyfileobj(source, out)
                else:
                    subprocess.run(['sudo', 'cat', '--', src], stdout=out, check=True)
        with (work / 'base.qcow2').open('rb') as base:
            require(hashlib.file_digest(base, 'sha256').hexdigest() == expected,
                    'Копия базового образа не совпала с локальной записью SHA-256')
        build_seed(work)
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2',
                        '-b', 'base.qcow2', 'test.qcow2', '8G'], cwd=work, check=True)
        print('[INFO] Тест первой загрузки без подключения к сети, до 300 секунд.', flush=True)
        trace(work, kvm)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'[FAIL] {error}')
        sys.exit(1)
