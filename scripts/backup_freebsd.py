"""Cold backup of the reviewed first guest. Never apply or force power off."""
from contextlib import contextmanager
import hashlib
import json
import locations
import os
import admin_key
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from xml.etree import ElementTree as ET

import yaml
from development import development
from service_state import BOOT, setup_lock
import review_freebsd as review
from review_freebsd import plan, deploy, lan, require, virsh, verify_disk, DISK, SEED, STATE

NAME = 'sys-firewall'
POWER = plan.ROOT/'build/freebsd-power.json'
ACPI_TIMEOUT = 120


def receipt(text):
    dirs = re.findall(r'^\[INFO\] Закрытый каталог root (/var/tmp/netvm-review\.[A-Za-z0-9]{8})$', text, re.M)
    hashes = re.findall(r'^SHA-256 ([0-9a-f]{64})$', text, re.M)
    require(len(dirs) == len(hashes) == 1 and '[FAIL]' not in text and
            text.rstrip().endswith('SHA-256 '+hashes[0]), 'Нужен успешный --review-freebsd.')
    return Path(dirs[0]), hashes[0]


def check_files(folder, digest):
    require(plan.run('sudo','stat','-c','%u:%a',str(folder)) == '0:700', 'Нужен каталог root 0700.')
    require(not (plan.INFRA/'.terraform.tfstate.lock.info').exists(), 'State заблокирован.')
    for src, dst in [(STATE,'terraform.tfstate'), (SEED,'old.iso')]:
        plan.run('sudo','cmp','--',str(src),str(folder/dst))
    path = str(folder/'replacement.tfplan')
    require(plan.run('sudo','sha256sum',path).split()[0] == digest, 'Изменился план.')
    return path


def state(uuid):
    return subprocess.check_output(['sudo','env','LC_ALL=C','virsh','-r','-c','qemu:///system','domstate',uuid],
                                   text=True,timeout=30).strip()


def _instance(uuid):
    domain_id = virsh('domid',uuid)
    require(domain_id.isdecimal(),'Не подтверждён текущий экземпляр FreeBSD')
    return [BOOT.read_text().strip(),domain_id]


def verify_chain(chain):
    base = plan.base()
    require(len(chain) == 2 and [d['filename'] for d in chain] == [DISK, base]
            and all(d['format'] == 'qcow2' and not d.get('snapshots') and not d.get('encrypted')
                    and not d.get('format-specific',{}).get('data',{}).get('data-file')
                    for d in chain) and chain[0]['virtual-size'] == 8*1024**3
            and chain[0]['full-backing-filename'] == base, 'Неожиданная цепочка QCOW2.')


def check_disk_chain(running=False, *, verify_images=False):
    # Read-only preview before ACPI. Require a second, exclusive read before restart.
    flags = ['--force-share'] if running else []
    verify_chain(json.loads(plan.run('sudo','qemu-img','info',*flags,'--output=json','--backing-chain',DISK)))
    if verify_images:
        require(not running,'Проверка образов требует остановки FreeBSD')
        for path in (DISK,plan.base()):
            check_image(path)


def check_image(path):
    subprocess.run(['sudo','qemu-img','check','-q','-f','qcow2',path],check=True,timeout=90)


def _sync_directory():
    fd = os.open(POWER.parent,os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _save(record):
    from state_file import write_json
    write_json(POWER,record)


def _clear():
    POWER.unlink()
    _sync_directory()


def power_record():
    if not os.path.lexists(POWER):
        return None
    require(POWER.is_file() and POWER.resolve(strict=True)==POWER
            and POWER.stat().st_uid==os.getuid() and not POWER.stat().st_mode & 0o077,
            'Проверьте журнал питания FreeBSD')
    record = json.loads(POWER.read_text())
    require(isinstance(record,dict) and record.get('phase') in ('stopping','stopped','applying')
            and isinstance(record.get('identity'),dict)
            and record.get('operation') in ('key','backup','replace')
            and (record['phase']!='applying' or record['operation']=='replace'),
            'Повреждён журнал питания FreeBSD')
    if record['phase']=='stopping':
        instance = record.get('instance')
        require(isinstance(instance,list) and len(instance)==2 and all(isinstance(s,str) and s for s in instance)
                and instance[1].isdecimal() and isinstance(record.get('until'),(int,float)),
                'Повреждён журнал ожидания ACPI')
    return record


def _identity(uuid):
    require(not os.path.lexists(plan.INFRA/'.terraform.tfstate.lock.info'), 'State заблокирован.')
    require(virsh('domuuid',NAME)==uuid and 'sys-net' not in virsh('list','--all','--name').splitlines()
            and NAME not in virsh('list','--all','--with-managed-save','--name').splitlines(),
            'Изменился UUID FreeBSD, появилась sys-net или сохранённое состояние ВМ.')
    xml = virsh('dumpxml',uuid,'--inactive')
    root = ET.fromstring(xml)
    require(root.findtext('uuid')==uuid and root.findtext('name')==NAME,'Изменился домен FreeBSD')
    verify_disk(root)
    files = plan.run('sudo','stat','-c','%d:%i',DISK,plan.BASE,SEED).splitlines()
    require(len(files)==3 and all(re.fullmatch(r'\d+:\d+',v) for v in files),'Нет идентичности дисков FreeBSD')
    return dict(uuid=uuid,xml=hashlib.sha256(xml.encode()).hexdigest(),files=files,
                state=plan.run('sudo','sha256sum',str(STATE)).split()[0])


def resume(uuid, *, interrupted=False):
    """Only restore the domain we stopped. Never guess after a replacement."""
    record = power_record()
    if record is None:
        return False
    require(record['phase']!='applying','Начата замена FreeBSD. Сверьте state и XML по STATE_MIGRATION.md.')
    require(record.get('identity')==_identity(uuid), 'Изменились UUID, XML, файлы или state. Запуск запрещён.')
    current = state(uuid)
    if current=='running' and record['phase']=='stopping' and _instance(uuid)==record['instance']:
        # A terminated virsh client does not cancel an in-flight ACPI request.
        if interrupted:
            print('[WARN] Исход ACPI ещё не подтверждён. Повторите ./install.sh --verify-freebsd.',file=sys.stderr)
            return False
        deadline = time.monotonic() + min(ACPI_TIMEOUT,max(0,record['until']-time.time()))
        while current=='running' and time.monotonic()<deadline:
            time.sleep(2)
            current = state(uuid)
        require(current!='running' or _instance(uuid)!=record['instance'],
                'Остановка по ACPI не подтверждена. Журнал сохранён. Проверьте консоль гостя и после '
                'штатного завершения работы повторите ./install.sh --verify-freebsd.')
    if current=='shut off':
        locations.require_no_exchange()
        # A power receipt pins the original inode. Never replace its disk.
        check_disk_chain(verify_images=True)
        require(record==power_record() and record['identity']==_identity(uuid) and state(uuid)=='shut off',
                'Изменилось состояние перед запуском FreeBSD')
        lan.virsh('start',uuid)
        current = state(uuid)
    require(current=='running' and record['identity']==_identity(uuid) and state(uuid)=='running',
            'Не подтверждён возврат исходной FreeBSD')
    _clear()
    print('[OK] Подтверждена работа исходной sys-firewall.')
    return True


@contextmanager
def stopped(uuid, xml, operation):
    require(power_record() is None, 'Не завершена холодная операция. Сначала ./install.sh --verify-freebsd.')
    check_disk_chain(running=True)
    identity = _identity(uuid)
    require(identity['xml']==hashlib.sha256(xml.encode()).hexdigest() and state(uuid)=='running',
            'FreeBSD изменилась перед ACPI')
    record = dict(identity=identity,operation=operation,phase='stopping',instance=_instance(uuid),
                  until=time.time()+ACPI_TIMEOUT)
    _save(record)
    print('[INFO] При прерывании до замены повторите ./install.sh --verify-freebsd.',flush=True)
    try:
        lan.virsh('shutdown',uuid,'--mode','acpi')
        deadline = time.monotonic()+ACPI_TIMEOUT
        while state(uuid)!='shut off':
            require(time.monotonic()<deadline, 'Таймаут ACPI. Принудительного выключения нет.')
            time.sleep(2)
        record['phase']='stopped'
        _save(record)
        require(identity==_identity(uuid),'FreeBSD изменилась во время остановки')
        yield
        if operation=='replace':
            require(record==power_record() and identity==_identity(uuid) and state(uuid)=='shut off',
                    'Изменилась ВМ перед заменой')
            _save(dict(record,phase='applying'))
    finally:
        current = power_record()
        require(current and current['identity']==identity,'Изменился журнал питания FreeBSD')
        if current['phase']!='applying':
            resume(uuid,interrupted=True)


def finish_replacement(uuid):
    record = power_record()
    require(record and record['phase']=='applying' and record['identity']['uuid']==uuid
            and virsh('domuuid',NAME)!=uuid,'Не подтверждена замена UUID.')
    _clear()


def backup(folder, uuid):
    require(state(uuid) == 'shut off', 'Копирование запрещено до выключения ВМ.')
    qemu = ['sudo','qemu-img']
    check_disk_chain()
    target = str(folder/'standalone.qcow2')
    plan.run('sudo','test','!', '-e',target)
    plan.run(*qemu,'convert','-f','qcow2','-O','qcow2',DISK,target)
    plan.run('sudo','chmod','0600',target)
    info = json.loads(plan.run(*qemu,'info','--output=json',target))
    require(info['format']=='qcow2' and info['virtual-size']==8*1024**3 and
            not info.get('backing-filename'), 'Копия не автономна.')
    plan.run(*qemu,'check','-f','qcow2',target)
    plan.run(*qemu,'compare','-f','qcow2','-F','qcow2',DISK,target)
    require(state(uuid) == 'shut off', 'Состояние ВМ изменилось.')
    print('[OK] Проверенная автономная копия', target, flush=True)
    print('SHA-256',plan.run('sudo','sha256sum',target).split()[0], flush=True)


def main():
    require(sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'), 'Нужна локальная консоль.')
    require(not any(Path(p).exists() for p in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled')),
            'Требуется Development mode.')
    folder, digest = receipt(review.report(plan.ROOT/'build','review'))
    plan.run('sudo','python3','-I',str(plan.ROOT/'scripts/check_autostart.py'))
    path = check_files(folder,digest)
    uuid = virsh('domuuid', NAME)
    require(state(uuid) == 'running' and 'sys-net' not in virsh('list','--all','--name').splitlines(),
            'Ожидается работающая sys-firewall без sys-net.')
    before = lan.routes()
    paths = lan.paths(before)
    require(lan.defaults(before), 'Нет исходного маршрута.')
    deploy.postcheck(before, paths)
    xml = plan.run('sudo','cat',str(folder/'domain.xml'))
    require(xml == virsh('dumpxml',uuid,'--inactive'), 'Постоянный XML изменился.')
    pair = [ET.fromstring(xml), ET.fromstring(virsh('dumpxml',uuid))]
    for root in pair:
        verify_disk(root)
        require(root.findtext('uuid') == uuid and len(root.findall('devices/disk')) == 2 and
                root.find(f"devices/disk[@device='cdrom']/source[@file='{SEED}']") is not None,
                'Не совпадают UUID или ISO.')
    key = admin_key.public_key()
    review.validate(json.loads(plan.run(*deploy.TOFU,'show','-json',path)), uuid, key.read_text(), pair)
    require(shutil.disk_usage(folder.parent).free > 10*1024**3, 'Нужно 10 ГиБ свободного места.')
    plan.run('sudo','test','!', '-e',str(folder/'standalone.qcow2'))
    require(not virsh('snapshot-list',uuid,'--name'), 'Обнаружены снимки ВМ.')
    print('Штатное выключение sys-firewall, копирование и запуск прежней ВМ. Без apply.',flush=True)
    require(input('Введите BACKUP для подтверждения и нажмите Enter: ') == 'BACKUP','Отмена.')
    check_files(folder,digest)
    deploy.postcheck(before,paths)
    require(xml == virsh('dumpxml',uuid,'--inactive') and state(uuid)=='running','Изменилось состояние ВМ.')
    with stopped(uuid,xml,'backup'):
        backup(folder,uuid)
    deploy.postcheck(before,paths)
    check_files(folder,digest)
    print('[OK] Прежняя ВМ запущена. Замена не выполнялась.')


if __name__ == '__main__':
    try:
        with development(), setup_lock():
            main()
    except yaml.YAMLError:
        sys.exit('[FAIL] Ошибка YAML.')
    except (ValueError, KeyError, TypeError, OSError, EOFError, ET.ParseError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}. Проверьте состояние sys-firewall. Не применяйте план.')
