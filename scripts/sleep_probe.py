"""Short logind interlock test. Does not request sleep, start VMs or assign devices."""
import os
from pathlib import Path
import subprocess
import tempfile
import time
from uuid import uuid4

import pci_sleep
from pci_audit import require
from state_file import write_json


def inactive():
    guests = subprocess.check_output(['/usr/bin/virsh','-r','-c','qemu:///system','list','--name'],
                                     timeout=12, text=True)
    require(not guests.strip(), 'Для отдельного теста запрета сна все ВМ должны быть выключены')
    pci_sleep.check_awake()


def probe(instance, report):
    # Never use the production owner prefix. A test must not satisfy the
    # check before PCI assignment or take over a live inhibitor.
    who = 'NetVM probe ' + instance
    inactive()
    require(not pci_sleep.held(who),'Тестовый владелец уже зарегистрирован')
    print('[INFO] Временный запрет сна на 12 секунд. Держите крышку открытой.',flush=True)
    subprocess.run(['/usr/bin/sudo','-v'],check=True,timeout=180)
    inactive()
    subprocess.run(['/usr/bin/sudo','-n','--','/usr/bin/systemd-run','--quiet','--collect',
                    '--service-type=exec','--expand-environment=no','--unit=netvm-pci-probe-'+instance,
                    '--property=RuntimeMaxSec=20s','--property=Restart=no','--',
                    *pci_sleep.inhibit_command(who,'NetVM logind test, 12 seconds'),
                    '/usr/bin/sleep','12'],check=True,timeout=10)
    # systemd-run has already exited. The holder must outlive the launcher.
    start = time.monotonic()
    while not pci_sleep.held(who):
        require(time.monotonic()-start<5,'logind не подтвердил получение запрета')
        time.sleep(.2)
    report('acquired')
    while time.monotonic()-start<10:
        time.sleep(.5)
        require(pci_sleep.held(who),'Запрет исчез раньше времени')
    pci_sleep.check_awake()
    report('held')
    while pci_sleep.held(who):
        require(time.monotonic()-start<18,'Снятие тестового запрета не подтверждено')
        time.sleep(.25)
    inactive()
    report('released')


def run_probe(build: Path):
    require(os.geteuid()!=0,'Запускайте тест обычным пользователем')
    build.mkdir(exist_ok=True,mode=0o700)
    require(build.resolve(strict=True)==build and build.stat().st_uid==os.getuid(),
            'Проверьте владельца каталога build')
    folder = Path(tempfile.mkdtemp(prefix='sleep-probe-',dir=build))
    print('[REPORT]',folder,flush=True)
    data = dict(instance=uuid4().hex,events=[],status='INCOMPLETE')
    def save():
        write_json(folder/'summary.json',data,ensure_ascii=False,indent=2)
    def report(step):
        data['events'].append(step)
        save()
        print('[OK]',step,flush=True)
    save()
    try:
        probe(data['instance'],report)
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        data.update(status='FAIL',error=str(error)[:250])
        save()
        raise
    data['status']='PASS'
    save()
    print('[OK] Запрет сна получен, удержан и снят. Сон и передача PCI не проверялись.')
    return 0
