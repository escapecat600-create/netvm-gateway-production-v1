"""Publish verified offline disk copies for leak recovery or explicit Alpine maintenance."""
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from xml.etree import ElementTree as ET

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_autostart import check_autostart
import locations
from pci_audit import require
from state_file import write_json


def offline(name, uuid, xml_hash):
    def virsh(*args):
        return subprocess.check_output(['virsh','-r','-c','qemu:///system',*args],
                env=dict(os.environ,LC_ALL='C'),text=True,timeout=30).strip()

    check_autostart()
    require(virsh('domuuid',name)==uuid and virsh('domstate',uuid)=='shut off',
            f'{name} должна быть выключена и иметь прежний UUID')
    for flag in ('--with-managed-save','--with-snapshot','--with-checkpoint','--autostart'):
        require(name not in virsh('list','--all',flag,'--name').splitlines(),
                f'Восстановление {name} запрещено ({flag})')
    xml = virsh('dumpxml',uuid,'--inactive')
    require(hashlib.sha256(xml.encode()).hexdigest()==xml_hash, f'Изменился XML {name}')
    if name=='sys-firewall':
        # A libvirt volume may have moved even if its XML name stayed the same.
        from inspect_freebsd import verify_disk
        verify_disk(ET.fromstring(xml),lookup=virsh)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def stamp(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and path.resolve(strict=True)==path,
            f'Нужен обычный файл без дополнительных ссылок {path}')
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def sync_dir(folder):
    fd = os.open(folder,os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def recovery_dir(path, checksum):
    parent = path.parent
    for name in ('.netvm-recovery',path.stem+'-'+checksum):
        folder = parent/name
        folder.mkdir(mode=0o700,exist_ok=True)
        st = folder.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid()
                and stat.S_IMODE(st.st_mode)==0o700 and st.st_dev==parent.stat().st_dev,
                f'Небезопасный каталог восстановления {folder}')
        sync_dir(parent)
        parent = folder
    return parent


def image_info(path, base):
    info = json.loads(subprocess.check_output(
        ['qemu-img','info','--output=json','-f','qcow2',str(path)],timeout=30))
    data = info['format-specific']['data']
    expected = str(base) if base else None
    require(info['format']=='qcow2' and info['filename']==str(path)
            and info.get('backing-filename')==info.get('full-backing-filename')==expected
            and info.get('backing-filename-format')==('qcow2' if base else None)
            and not any(info.get(k) for k in ('encrypted','snapshots','dirty-flag'))
            and not any(data.get(k) for k in ('data-file','bitmaps','corrupt','encrypt')),
            f'Автоматическое восстановление запрещено для структуры {path}')
    return info['virtual-size'], info['cluster-size'], data


def check(path, *, leaking=False, repair=0):
    args = ['qemu-img','check','-f','qcow2','--output=json']
    if repair:
        args += ['-r','leaks']
    result = subprocess.run([*args,str(path)],stdout=subprocess.PIPE,timeout=180)
    require(result.returncode==(3 if leaking else 0),
            f'Проверка {path} завершилась с кодом {result.returncode}. Публикация запрещена')
    return checked_report(path,result.stdout,leaking=leaking,repair=repair)


def checked_report(path, output, *, leaking=False, repair=0):
    """Validate a qemu-img JSON report after the caller checked the exit status."""
    report = json.loads(output)
    expected = {'check-errors':0,'corruptions':0,'corruptions-fixed':0,'leaks-fixed':repair}
    leaks = report.get('leaks',0)
    require(report.get('filename')==str(path) and report.get('format')=='qcow2'
            and 'check-errors' in report and type(leaks) is int
            and (leaks>0 if leaking else leaks==0)
            and all(type(report.get(k,0)) is int and report.get(k,0)==v for k,v in expected.items()),
            f'QEMU не подтвердил ожидаемое состояние кластеров {path}')
    return leaks


def discard_scratch(target):
    """Do not infer ownership of a large partial copy from its name alone."""
    try:
        target.lstat()
    except FileNotFoundError:
        return
    identity = stamp(target)[:2]
    marker = target.with_suffix('.json')
    require(stamp(marker)[2]<=256 and json.loads(marker.read_text())==list(identity),
            f'Временный файл восстановления изменился {target}')
    target.unlink()
    sync_dir(target.parent)


@contextmanager
def copy_checked(source, target, checksum):
    marker = target.with_suffix('.json')
    with target.open('xb') as dst:
        try:
            os.fchmod(dst.fileno(),0o600)
            info = os.fstat(dst.fileno())
            write_json(marker,[info.st_dev,info.st_ino])
            with source.open('rb') as src:
                shutil.copyfileobj(src,dst,1024*1024)
            dst.flush()
            os.fsync(dst.fileno())
            require(digest(target)==checksum, f'Не совпадает SHA-256 копии {target}')
            yield
        finally:
            try:
                pending = target.lstat()
            except FileNotFoundError:
                pending = None  # Published by rename.
            if pending is None or os.path.samestat(pending,os.fstat(dst.fileno())):
                if pending:
                    target.unlink()
                sync_dir(target.parent)
                marker.unlink(missing_ok=True)
                sync_dir(target.parent)


def ownership(source, candidate):
    st = source.stat()
    mode = stat.S_IMODE(st.st_mode)
    require(mode & ~0o666 == 0, 'Неожиданные права файла QCOW2')
    os.chown(candidate,st.st_uid,st.st_gid)
    os.chmod(candidate,mode)
    for attr in ('system.posix_acl_access','security.selinux'):
        if attr in os.listxattr(source):
            value = os.getxattr(source,attr)
            if attr not in os.listxattr(candidate) or os.getxattr(candidate,attr)!=value:
                os.setxattr(candidate,attr,value)
        elif attr in os.listxattr(candidate):
            require(attr!='security.selinux','Не совпадает маркировка SELinux')
            os.removexattr(candidate,attr)
    with candidate.open('rb') as f:
        os.fsync(f.fileno())


def recover(path, base, guard, *, prepared=None):
    """Call only after check exited 3. Never open the original for repair."""
    _publish_copy(path,base,guard,prepared,edit=None)


def update_standalone(path, guard, edit, prepared):
    """A deliberate change requires a clean source and a verified replacement receipt."""
    require(callable(edit) and callable(prepared), 'Не заданы обработчики обновления диска')
    _publish_copy(path,None,guard,prepared,edit=edit)


def _publish_copy(path, base, guard, prepared, *, edit):
    guard()
    paths = [path,base] if base else [path]
    before = [stamp(p) for p in paths]
    with path.open('rb') as current:
        fcntl.flock(current,fcntl.LOCK_EX | fcntl.LOCK_NB)
        if base:
            image_info(base,None)
            check(base)
        layout = image_info(path,base)
        leaks = check(path,leaking=edit is None)
        checksum = digest(path)
        folder = recovery_dir(path,checksum)
        backup = folder/'original.qcow2'
        candidate = folder/'candidate.tmp'
        discard_scratch(candidate)
        try:
            saved = backup.lstat()
        except FileNotFoundError:
            saved = None
        require(shutil.disk_usage(folder).free >= before[0][2]*(1 if saved else 2),
                f'Недостаточно места для копий {path}')
        if edit is None:
            print(f'[WARN] {path.name} — утечки QCOW2 ({leaks}). Проверяю резервную копию.',flush=True)
        if not saved:
            with copy_checked(path,candidate,checksum):
                os.replace(candidate,backup)
        saved_stamp = stamp(backup)
        require(backup.stat().st_uid==os.geteuid() and not backup.stat().st_mode & 0o077
                and digest(backup)==checksum, f'Проверьте резервную копию {backup}')
        sync_dir(folder)
        print('[OK] Исходный QCOW2 сохранён',backup,flush=True)
        with copy_checked(backup,candidate,checksum):
            staged = stamp(candidate)[:2]
            if edit is None:
                check(candidate,repair=leaks)
            else:
                guard()
                edit(candidate)
                guard()
            require(stamp(candidate)[:2]==staged, 'Подменена рабочая копия QCOW2')
            require(image_info(candidate,base)==layout, 'Изменилась структура QCOW2')
            check(candidate)
            if edit is None:
                subprocess.run(['qemu-img','compare','-f','qcow2','-F','qcow2',str(path),str(candidate)],
                               check=True,timeout=300)
            ownership(path,candidate)
            sync_dir(folder)
            ready = stamp(candidate)
            if prepared is not None:
                guard()
                prepared(candidate,checksum)
            guard()
            # A final POSIX lock also conflicts with a QEMU writer's OFD locks.
            with ExitStack() as opened:
                old = opened.enter_context(path.open('r+b'))
                new = opened.enter_context(candidate.open('r+b'))
                for image in (old,new):
                    fcntl.lockf(image,fcntl.LOCK_EX | fcntl.LOCK_NB)
                if base:
                    parent = opened.enter_context(base.open('rb'))
                    fcntl.lockf(parent,fcntl.LOCK_SH | fcntl.LOCK_NB)
                require(os.path.samestat(os.fstat(old.fileno()),os.fstat(current.fileno()))
                        and [stamp(p) for p in paths]==before and stamp(candidate)==ready
                        and stamp(backup)==saved_stamp,
                        'Во время восстановления изменился диск, база или резервная копия')
                os.replace(candidate,path)
                sync_dir(path.parent)
                sync_dir(folder)
            if edit is None:
                print(f'[OK] {path.name} — устранено утечек {leaks}. Данные гостя совпали.',flush=True)


def freebsd(uuid, xml_hash):
    require(os.geteuid()==0,'Нужен root для восстановления FreeBSD')
    root = Path(__file__).resolve().parents[1]
    def guard():
        require(not os.path.lexists(root/'build/freebsd-power.json')
                and not os.path.lexists(root/'infra/.terraform.tfstate.lock.info'),
                'Не завершена другая операция FreeBSD')
        offline('sys-firewall',uuid,xml_hash)
    import firewall_os
    recover(locations.FREEBSD_DISK,firewall_os.system(root).base,guard)


if __name__=='__main__':
    try:
        uuid, xml_hash = sys.argv[1:]
        freebsd(uuid, xml_hash)
    except (OSError,ValueError,TypeError,KeyError,ET.ParseError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}. Восстановление FreeBSD не подтверждено.')
