"""Boot disposable OpenRC and minimal-init guests without any host links."""
from pathlib import Path
import subprocess
import sys
import time
import os


CHECKS = ('OPENRC', 'ADDRESS', 'SSHD', 'SSH_BANNER', 'NO_WEB', 'SSH_POLICY', 'NO_RADIO',
          'WAITER', 'DHCP_SERVICE', 'LAN_STATIC', 'LATE_RADIO', 'MAC_RANDOM', 'SUBMIT', 'ASSOCIATED',
          'LEASE', 'MAC_FIRST', 'CLI_STATUS', 'REAPPLY', 'OFFLINE', 'REJOIN', 'MAC_SECOND',
          'SWITCH', 'ROLLBACK', 'RADIO_TEST')


def results(data):
    lines = data.splitlines()
    failures = []
    for label in CHECKS:
        tag = b'NETVM_'+label.encode()
        if lines.count(tag+b'_OK') != 1 or tag+b'_FAIL' in lines:
            failures.append(label)
    for reason in ('SSH', 'DOAS', 'HELPER', 'REPLY', 'REJECT', 'PROFILE'):
        if b'NETVM_ERROR_' + reason.encode() in lines:
            failures.append('CLI/' + reason)
    if failures:
        raise ValueError('Не прошли проверки OpenRC: '+', '.join(failures))


def command(console, image):
    kvm = os.access('/dev/kvm',os.R_OK | os.W_OK)
    cmd = ['qemu-system-x86_64','-machine','q35,accel='+('kvm' if kvm else 'tcg'),
           '-cpu','host' if kvm else 'max','-m','384','-smp','1','-no-user-config',
           '-nodefaults','-no-reboot','-display','none','-monitor','none','-serial','file:'+console.name,
           '-drive','file='+image+',if=virtio,format=qcow2',
           '-netdev','hubport,id=isolated,hubid=0','-device','virtio-net-pci,netdev=isolated']
    return cmd


def boot(folder, services=False):
    console = folder/('openrc-console' if services else 'console')
    image = 'openrc.qcow2' if services else '.sys-net.qcow2.tmp.test'
    console.touch(mode=0o600)
    cmd = command(console, image)
    print('[STEP] QEMU Alpine', 'OpenRC' if services else 'init', cmd[cmd.index('-machine')+1],flush=True)
    with subprocess.Popen(cmd,cwd=folder,stdin=subprocess.DEVNULL) as vm:
        try:
            seen = set()
            end = time.monotonic()+(240 if services else 120)
            while time.monotonic()<end:
                if console.stat().st_size>8*1024**2:
                    sys.exit('Превышен лимит консоли Alpine')
                data=console.read_bytes()
                if services:
                    # The serial stream stays in the disposable directory.
                    lines = set(data.splitlines())
                    for label in CHECKS:
                        if label not in seen and f'NETVM_{label}_OK'.encode() in lines:
                            seen.add(label)
                            print('[LAB] Alpine',label,'OK',flush=True)
                if services and b'NETVM_PROBE_DONE' in data:
                    results(data)
                    print('[OK] OpenRC, SSH без веб-панели, Wi-Fi и DHCP проверены без firewall и PCI. '
                          'Обе виртуальные точки и DHCP видят один и тот же случайный MAC. '
                          'Смена виртуальной сети и возврат после отказа авторизации подтверждены.')
                    return
                if not services and b'NETVM_ALPINE_ROOT_OK' in data:
                    print('[OK] Limine, linux-lts, корневой раздел и тестовый init загружены.')
                    return
                if vm.poll() is not None or b'Kernel panic' in data:
                    break
                time.sleep(1)
            for tag in [b'Limine',b'Linux version',b'initramfs',b'Kernel panic',b'not found',b'failed']:
                print(tag.decode(), data.count(tag))
            sys.exit('Проверки OpenRC не завершены' if services else 'Загрузка тестового init не подтверждена')
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()
                    raise


if __name__ == '__main__':
    boot(Path(sys.argv[1]),sys.argv[2:] == ['openrc'])
