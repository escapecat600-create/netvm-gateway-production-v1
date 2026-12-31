"""Verify offline before/after pairs for a disposable rehearsal, never publication."""
import os
from pathlib import Path
import re
import stat
import subprocess

import disk_audit
import firewall_os
import gateway_nodes
from pci_audit import require
import qcow_recovery as qcow


BUILD = Path(__file__).resolve().parents[1]/'build'
SIDES = (('original','FAIL'),('candidate','PASS'))


def _stamp(path,st):
    identity = (st.st_dev,st.st_ino,st.st_uid,st.st_mode)
    # Other tools may create unrelated reports in build while we hash the copies.
    if path!=BUILD:
        identity += (st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    return identity


def _pin(path,stamps,*,directory=False,links=(1,)):
    st = path.lstat()
    kind = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink in links
    require(kind and st.st_uid==os.getuid() and not st.st_mode & (0o022 if path==BUILD else 0o077)
            and path.resolve(strict=True)==path,'Проверьте владельца, права и ссылки в комплекте копий')
    identity = _stamp(path,st)
    require(stamps.setdefault(path,identity)==identity,'Файл или каталог изменился во время проверки')
    return st


def _record(path,stamps,*,protected=False):
    links = (2,) if protected else (1,)
    _pin(path,stamps,links=links)
    data,_ = firewall_os._read(path)  # Bounded, O_NOFOLLOW, rejects duplicate JSON keys.
    if protected:
        require(set(data)=={'directory','files'} and isinstance(data['files'],dict)
                and re.fullmatch(r'private-[A-Za-z0-9_-]+',data['directory']),
                'Не подтверждён список защищённых копий')
        folder = path.parent/data['directory']
        _pin(folder,stamps,directory=True)
        peer = folder/'manifest.json'
        _pin(peer,stamps,links=links)
        require(path.samefile(peer),'Подменена вторая ссылка на список защищённых копий')
    _pin(path,stamps,links=links)
    return data


def _index(snapshot,stamps):
    require(os.geteuid()!=0 and snapshot.parent==BUILD
            and re.fullmatch(r'offline-[A-Za-z0-9_-]+',snapshot.name),
            'Нужен закрытый комплект offline-* в build текущего проекта')
    _pin(BUILD,stamps,directory=True)
    _pin(snapshot,stamps,directory=True)
    source = _record(snapshot/'fs-checks.json',stamps)
    roles = tuple(gateway_nodes.ROLES.values())
    require(set(source)==set(roles) and len(source)==len(roles),'Нужны результаты для каждой роли')
    paths,folders = set(),set()
    for role in roles:
        pair = source[role]
        require(isinstance(pair,dict) and set(pair)=={'original','candidate'},
                f'{role} — нужны исходная и восстановленная копии')
        for side,status in SIDES:
            row = pair[side]
            require(isinstance(row,dict) and set(row)=={'path','folder','status','sha256'}
                    and row['status']==status and re.fullmatch('[a-f0-9]{64}',row['sha256'])
                    and re.fullmatch(r'disk-audit-[A-Za-z0-9_-]+',row['folder'])
                    and re.fullmatch(r'(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_-]+\.qcow2',row['path']),
                    f'{role} — неполная или неверная запись проверки диска')
            name,folder = row['path'],row['folder']
            require((side!='original' or name==f'lab/{role}.qcow2')
                    and not name.startswith(('saved/','private-'))
                    and name not in paths and folder not in folders,
                    f'{role} — повтор или недопустимое расположение копии либо отчёта')
            paths.add(name)
            folders.add(folder)
        require(pair['original']['sha256']!=pair['candidate']['sha256'],
                f'{role} — не подтверждено изменение копии')
    return source


def manifest(snapshot: Path) -> dict:
    """Return the index for pinning paths and hashes, without opening any images."""
    try:
        return _index(snapshot.absolute(),{})
    except (OSError,TypeError,KeyError,RecursionError) as error:
        raise ValueError('Не удалось прочитать список копий') from error


def _report(role,row,stamps):
    folder = BUILD/row['folder']
    _pin(folder,stamps,directory=True)
    report = _record(folder/'summary.json',stamps)
    require(report.get('role')==role and report.get('status')==row['status'],
            f'{role} — отчёт не соответствует роли или результату')
    if row['status']=='PASS':
        parts = disk_audit.LAYOUTS[disk_audit.platform(role)]
        require(report==dict(role=role,status='PASS',sha256=row['sha256'],
                             partitions=dict.fromkeys(parts,'PASS')),
                f'{role} — не подтверждены SHA-256 или все разделы восстановленной копии')
    else:
        # A failed disk-audit summary contains a diagnostic but no image hash.
        require(set(report)=={'role','status','error'} and isinstance(report['error'],str)
                and report['error'].strip(),f'{role} — нет результата исходной проверки')


def load(snapshot: Path) -> dict[str,tuple[Path,Path]]:
    """Check all reports and each standalone image once. Paths are not locked on return."""
    snapshot = snapshot.absolute()
    stamps = {}
    try:
        source = _index(snapshot,stamps)
        protected = _record(snapshot/'protected.json',stamps,protected=True)['files']
        result = {}
        for role in gateway_nodes.ROLES.values():
            images = []
            for side,_ in SIDES:
                row = source[role][side]
                _report(role,row,stamps)
                path = snapshot/row['path']
                parent = snapshot
                for part in Path(row['path']).parts[:-1]:
                    parent /= part
                    _pin(parent,stamps,directory=True)
                st = _pin(path,stamps)
                if side=='original' and role!='primary':
                    require(protected.get(path.name)==dict(size=st.st_size,sha256=row['sha256']),
                            f'{role} — нет совпадения с защищённой копией')
                images.append(path)
            result[role] = tuple(images)

        for role,pair in result.items():
            sizes = []
            for (side,_),path in zip(SIDES,pair,strict=True):
                _pin(path,stamps)
                # Check the raw header for backing or external data before invoking QEMU.
                stamp,digest = disk_audit.snapshot(snapshot,path)
                require(digest==source[role][side]['sha256'] and qcow.stamp(path)==stamp,
                        f'{role} — неверный SHA-256 или изменившийся диск')
                sizes.append(qcow.image_info(path,None)[0])
                require(qcow.stamp(path)==stamp,f'{role} — подмена перед проверкой QCOW2')
                qcow.check(path)
            require(sizes[0]==sizes[1]>0,f'{role} — изменился объём диска')
        require(all(_stamp(path,path.lstat())==stamp for path,stamp in stamps.items()),
                'Во время проверки изменился комплект копий')
        return result
    except (OSError,TypeError,KeyError,RecursionError,subprocess.SubprocessError) as error:
        raise ValueError('Проверка комплекта копий не завершена') from error
