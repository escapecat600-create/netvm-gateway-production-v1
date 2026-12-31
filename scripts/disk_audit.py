"""Read-only filesystem checks for detached private copies, selected by role."""
from importlib import import_module
import os
from pathlib import Path
import re
import subprocess
import tempfile

import firewall_os
import gateway_nodes
from pci_audit import require
import qcow_recovery as qcow
from state_file import write_json


# Separate the set of supported disk layouts from deployment identities.
LAYOUTS = {
    'alpine': ('p1','p3'),
    'freebsd': ('p2','p5'),
    'openbsd': ('a','d','e'),
    'netbsd': ('a',),
}


def platform(role):
    if role=='uplink':
        return 'alpine'
    if role=='primary':
        require(firewall_os.current()=='freebsd','Для текущей разметки primary нет проверки')
        return 'freebsd'
    system = next((node.system for node in gateway_nodes.ADDITIONAL if node.role==role),None)
    require(system in LAYOUTS,'Нет проверки для этой роли и разметки')
    return system


def snapshot(build, path):
    require(path.parent!=build and path.is_relative_to(build),
            'Ожидалась автономная копия в подкаталоге build')
    stamp = qcow.stamp(path)
    for item in (path,path.parent):
        st = item.lstat()
        require(st.st_uid==os.getuid() and not st.st_mode & 0o077,
                'Копия и её каталог должны быть доступны только владельцу')
    # Reject external references before passing even the header to qemu-img.
    with path.open('rb') as src:
        head = src.read(104)
    require(len(head)==104 and head[:4]==b'QFI\xfb' and int.from_bytes(head[4:8],'big') in (2,3)
            and not any(head[8:20]) and (head[7]!=3 or not int.from_bytes(head[72:80],'big') & 4),
            'Нужна автономная копия QCOW2 без ссылок на другие файлы')
    digest = qcow.digest(path)
    require(stamp==qcow.stamp(path),'Копия изменилась во время чтения')
    return stamp,digest


def inspect(build, role, image, expected, base, work):
    system = platform(role)
    require(bool(re.fullmatch('[a-f0-9]{64}',expected)), 'Нужна контрольная сумма SHA-256 копии')
    require((base is not None)==(system=='freebsd'), 'Проверьте необходимость --base для этой разметки')
    paths = [image.absolute()]
    if base is not None:
        paths.append(base.absolute())
        require(paths[0]!=paths[1],'Загрузочная база должна быть отдельной копией')
    before = [snapshot(build,p) for p in paths]
    require(before[0][1]==expected,'Не совпадает SHA-256 образа')
    try:
        driver = import_module('check_'+system+'_fs')
        result = driver.check(paths[0],work,*paths[1:])
        require(result==dict.fromkeys(LAYOUTS[system],'PASS'),
                'Не подтверждены все ожидаемые разделы')
    finally:
        require(before==[snapshot(build,p) for p in paths],'Копия или база изменилась во время проверки')
    return result


def audit(build: Path, role, image, expected, base=None):
    require(os.geteuid()!=0,'Запускайте проверку обычным пользователем')
    require(build.resolve(strict=True)==build and build.stat().st_uid==os.getuid()
            and not build.stat().st_mode & 0o022,'Проверьте права на каталог build')
    folder = Path(tempfile.mkdtemp(prefix='disk-audit-',dir=build))
    print('[REPORT]',folder,flush=True)
    data = dict(role=role,status='INCOMPLETE')
    def save():
        write_json(folder/'summary.json',data,ensure_ascii=False,indent=2)
    save()
    try:
        work = folder/'check'
        work.mkdir(mode=0o700)
        parts = inspect(build,role,image,expected,base,work)
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError,KeyError,TypeError) as error:
        # Never copy a guest console, command line or installation data to the report.
        reason = str(error)[:350] if type(error) is ValueError else type(error).__name__
        data.update(status='FAIL',error=reason)
        save()
        raise ValueError(f'{role} — {reason}') from None
    data.update(status='PASS',sha256=expected,partitions=parts)
    save()
    print('[OK]',role,'файловые системы',', '.join(parts),'прошли проверку. Копия не изменена.')
    return 0
