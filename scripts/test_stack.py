"""Three disposable guests with private LAN and WAN links. No TAP or host IP."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import test_alpine_boot as alpine
import lab_freebsd as guest_image
import lab_3proxy as proxy
from pci_audit import require


def commands(left, right, inside, outside):
    net = alpine.command(Path('alpine-console'), 'openrc.qcow2')
    net[net.index('hubport,id=isolated,hubid=0')] = f'socket,id=isolated,fd={left}'
    fw = guest_image.vm.command(os.access('/dev/kvm', os.R_OK | os.W_OK))
    fw[fw.index('hubport,id=n1,hubid=1')] = f'socket,id=n1,fd={right}'
    fw[fw.index('hubport,id=n0,hubid=0')] = f'socket,id=n0,fd={inside}'
    lan = alpine.command(Path('lan-console'), 'lan.qcow2')
    lan[lan.index('hubport,id=isolated,hubid=0')] = f'socket,id=isolated,fd={outside}'
    fw.extend(['-drive', 'file=lab.iso,if=ide,index=3,media=cdrom,format=raw,readonly=on'])
    return net, fw, lan


@contextmanager
def guest(work, args, *links):
    with subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL,
                          pass_fds=tuple(link.fileno() for link in links)) as proc:
        for link in links:
            link.close()
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


EXPECTED = ((b'STACK_SSH_ONLY', b'STACK_NFT', b'STACK_ISOLATED', b'STACK_READY', b'STACK_DNS', b'STACK_RECEIVED'),
                           (b'LAB_START', b'LAB_PF', b'LAB_SSH_PORT', b'LAB_SSH_CLI', b'LAB_READY', b'LAB_PF_BLOCK', b'LAB_EXIT_0', b'LAB_DONE'),
                           (b'LAN_REACHABLE', b'LAN_DIRECT_BLOCKED', b'LAN_SOURCE_BLOCKED', b'LAN_CONNECT', b'LAN_DONE'))


def progress(log, lines):
    # A guest can print arbitrary text. Only report known test milestones.
    known = {tag for group in EXPECTED for tag in group}
    known.update((b'LAN_FAILED',b'STACK_FAILED',b'STACK_BAD_REQUEST'))
    labels = [tag.decode() for tag in lines if tag in known]
    print('[LAB]', log.name, ' '.join(labels[-10:]) or 'нет подтверждённых этапов', flush=True)


def wait_for(proc, log, marker, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end and proc.poll() is None:
        if log.exists():
            require(log.stat().st_size < 8*1024**2, 'Console overflow')
            lines = log.read_bytes().splitlines()
            if marker in lines:
                progress(log,lines)
                return lines
            if b'LAN_FAILED' in lines or b'LAB_DONE' in lines:
                break
            if b'Kernel panic' in log.read_bytes() or b'STACK_BAD_REQUEST' in lines or b'STACK_FAILED' in lines:
                break
        time.sleep(1)
    if log.exists():
        progress(log,log.read_bytes().splitlines())
    raise RuntimeError(f'{log.name}: нет подтверждения {marker.decode()}')


def verify(net, fw, lan):
    for lines, markers in zip((net,fw,lan),EXPECTED):
        require([line for line in lines if line.startswith((b'LAB_', b'STACK_', b'LAN_'))] == list(markers),
                'Неполный или противоречивый результат стенда')


def prepare_gateway(work):
    values = guest_image.inventory()
    require((work/'endpoint').read_text() == guest_image.endpoint_line(values),
            'Адрес или порт SOCKS изменился после подготовки клиента LAN')
    assets = proxy.stage(work, proxy.config(lab_dns=True, values=values))
    (work/'pf.conf').write_text(guest_image.render('pf.conf.j2', values))
    guest_image.prepare(work, 'stack_client.sh', [*assets, 'pf.conf', 'test', 'known_hosts', 'endpoint'],
                        values=values)


def run(work):
    require(os.geteuid() != 0 and work.parent == guest_image.vm.BUILD and
            work.name.startswith('alpine-test.'), 'Expected disposable directory')
    prepare_gateway(work)
    log = work/'alpine-console'
    a, b = socket.socketpair()
    c, d = socket.socketpair()
    with a, b, c, d:
        net, fw, lan = commands(a.fileno(), b.fileno(), c.fileno(), d.fileno())
        with guest(work, net, a) as server:
            wait_for(server, log, b'STACK_READY', 180)
            print('[OK] Сервер за Alpine готов.', flush=True)
            with guest(work, fw, b, c) as gateway:
                wait_for(gateway, work/'console', b'LAB_READY', 240)
                print('[OK] Вход по SSH без переадресации проверен, запускаю клиента LAN.', flush=True)
                with guest(work, lan, d) as client:
                    result = wait_for(client, work/'lan-console', b'LAN_DONE', 100)
                    lines = wait_for(gateway, work/'console', b'LAB_DONE', 10)
                    verify(wait_for(server, log, b'STACK_RECEIVED', 5), lines, result)
    print('[OK] PF заблокировал прямой выход. LAN → SOCKS5 → Alpine → DNS и TCP через NAT.')


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve())
