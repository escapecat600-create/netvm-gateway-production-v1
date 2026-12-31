"""Hold a logind sleep inhibitor independently of the launcher while xHCI is assigned."""
import inspect
import json
import re
import subprocess
import time
from uuid import UUID, uuid4

from pci_audit import require

WHAT = 'sleep:handle-lid-switch:handle-suspend-key:handle-hibernate-key'
BUS = ['busctl','--system','--json=short','--timeout=4s']
MANAGER = ['org.freedesktop.login1','/org/freedesktop/login1','org.freedesktop.login1.Manager']


def released(uid, bdf):
    # This function is sent by value to systemd. The service never imports
    # mutable files from the checkout, even on restart.
    import fcntl
    from pathlib import Path
    import subprocess
    try:
        driver = Path('/sys/bus/pci/devices') / bdf / 'driver'
        if driver.resolve(strict=True).name != 'xhci_hcd':
            return False
        state = subprocess.check_output(
            ['/usr/bin/virsh','-r','-c','qemu:///system','domstate',uid],
            text=True, timeout=8, env={'LC_ALL':'C','PATH':'/usr/bin:/usr/sbin'})
        # topology.main holds this same file exclusively throughout startup.
        with Path('/var/lib/netvm-gateway/sys-net.lock').open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return state.strip() == 'shut off' and driver.resolve(strict=True).name == 'xhci_hcd'
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return False


def held(who, *, prefix=False):
    reply = json.loads(subprocess.check_output(
        [*BUS,'call',*MANAGER,'ListInhibitors'], timeout=6))
    rows, = reply['data']
    return any(user == 0 and mode == 'block' and (owner.startswith(who) if prefix else owner == who)
               and set(WHAT.split(':')) <= set(what.split(':'))
               for what, owner, _, mode, user, _ in rows)


def check_awake():
    preparing = json.loads(subprocess.check_output(
        [*BUS,'get-property',*MANAGER,'PreparingForSleep'], timeout=6))
    require(preparing['data'] is False, 'Fedora уже переходит в сон')


def owner_prefix(uid, bdf):
    require(str(UUID(uid)) == uid and re.fullmatch(r'[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]', bdf),
            'Некорректный UUID или PCI для защиты от сна')
    return f'NetVM sys-net {uid} {bdf} '


def verify(uid, bdf):
    """Check without changing host state, including on a later status request."""
    require(held(owner_prefix(uid,bdf),prefix=True),
            'Для uplink не подтверждён запрет сна. Не переводите хост в сон. '
            'Проверьте systemd-inhibit --list и журнал службы netvm-pci-sleep.')
    check_awake()


def monitor(who, uid, bdf):
    """Run inside systemd-inhibit. A lost lock needs a fresh acquisition."""
    time.sleep(10)
    while not released(uid,bdf):
        try:
            if not held(who):
                print('NetVM: logind no longer lists our sleep inhibitor. Requesting restart.', flush=True)
                return 1
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            # A failed query is not proof of lock loss. Keep the existing FD.
            pass
        time.sleep(3)
    return 0


def inhibit_command(who, why):
    return ['/usr/bin/systemd-inhibit','--mode=block','--what=' + WHAT,
            '--who=' + who,'--why=' + why,'--']


def ensure(uid, bdf, *, running=False):
    """Called under sys-net.lock. Never rely on a stale unit of a previous start."""
    prefix = owner_prefix(uid,bdf)
    instance = uuid4().hex
    if running and held(prefix,prefix=True):
        return check_awake()
    who = prefix + instance
    # A short grace period also covers a lost reply from virsh start.
    program = ('import json, subprocess, sys, time\n'
               f'WHAT={WHAT!r}\nBUS={BUS!r}\nMANAGER={MANAGER!r}\n' +
               inspect.getsource(released) + inspect.getsource(held) + inspect.getsource(monitor) +
               f'\nsys.exit(monitor({who!r}, *sys.argv[1:]))\n')
    subprocess.run([
        'systemd-run','--quiet','--collect','--service-type=exec','--expand-environment=no',
        '--unit=netvm-pci-sleep-' + instance,'--property=Restart=on-failure',
        '--property=RestartSec=2s','--property=UMask=0077',
        '--',*inhibit_command(who,'NetVM sys-net uses the USB controller'),
        '/usr/bin/python3','-I','-B','-c',program,uid,bdf],check=True,timeout=15)
    for _ in range(25):
        if held(who):
            check_awake()
            print(f'[PCI] Запрет сна logind подтверждён. Служба netvm-pci-sleep-{instance}.service', flush=True)
            return
        time.sleep(.2)
    raise ValueError('Не подтверждён запрет сна logind. Проверьте systemd-inhibit --list')
