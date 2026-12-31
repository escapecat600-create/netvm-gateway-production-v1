"""Reconstruct the two primary QCOW2 chains in a private, disposable directory."""
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess

import firewall_os
from locations import FREEBSD_BASE
from pci_audit import require
import qcow_recovery as qcow
from trace_freebsd import BUILD, RECEIPT

SIZE = 8 << 30
CLUSTER = 1 << 16


def _directory(path):
    require(path.is_relative_to(BUILD) and path != BUILD and path.resolve(strict=True) == path,
            'Нужен каталог внутри build без ссылок')
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            'Нужен закрытый каталог владельца 0700')
    return info.st_dev, info.st_ino


def _stamp(path):
    _directory(path.parent)
    mark = qcow.stamp(path)
    info = path.lstat()
    require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600, 'Нужна отдельная копия 0600')
    return mark


def _header(path, backing=None):
    """Allow only the observed QCOW2 subset before passing anything to QEMU."""
    with path.open('rb') as stream:
        block = bytearray(stream.read(CLUSTER))
    require(len(block) == CLUSTER, 'Короткий заголовок QCOW2')
    magic, version, offset, length, bits, size, encryption = struct.unpack_from('>4sIQIIQI', block)
    require(magic == b'QFI\xfb' and version in (2, 3) and bits == 16 and 0 < size <= SIZE
            and not encryption and not any(block[60:72]), 'Неподдерживаемый QCOW2')
    pos = 72
    if version == 3:
        # Reject all unsupported flags, including dirty, corrupt and external data.
        pos = int.from_bytes(block[100:104], 'big')
        require(not any(block[72:96]) and pos in (104, 112), 'Неожиданные флаги QCOW2')
    seen = set()
    while pos <= CLUSTER - 8:
        code, count = struct.unpack_from('>II', block, pos)
        pos += 8
        if code == count == 0:
            break
        require(code not in seen and pos+count <= CLUSTER and
                (code == 0x6803F857 or (code == 0xE2792ACA and backing and block[pos:pos+count] == b'qcow2')),
                'Неожиданное расширение QCOW2')
        seen.add(code)
        pos += (count+7) & ~7
    else:
        raise ValueError('Не найден конец заголовка QCOW2')
    if backing is None:
        require(offset == length == 0, 'Есть внешняя ссылка в автономном образе')
    else:
        require(0xE2792ACA in seen and offset == pos and block[offset:offset+length] == os.fsencode(backing)
                and not any(block[offset+length:]), 'Неожиданная ссылка на базу')
    return block, offset, size


def _new(folder, name):
    require(name in ('base.qcow2', 'active.qcow2', 'spare.qcow2'), 'Неизвестный файл репетиции')
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, 'w+b')


def _copy(folder, dest, source, replacement=None):
    with _new(folder, dest.name) as dst, source.open('rb') as src:
        if replacement is not None:
            # The saved header names the deployed base. Never pass that image
            # to qemu-img, even for "info". Replace the name before writing.
            header, offset, size = _header(source, FREEBSD_BASE)
            name = os.fsencode(replacement)
            require(size == SIZE and len(name) <= min(1023, CLUSTER-offset),
                    'Неверный размер диска или длина пути базы')
            struct.pack_into('>I', header, 16, len(name))
            header[offset:] = name.ljust(CLUSTER-offset, b'\x00')
            dst.write(header)
            src.seek(CLUSTER)
        shutil.copyfileobj(src, dst, 4 << 20)
        dst.flush()
        os.fsync(dst.fileno())


def _check(path, backing=None):
    before = _stamp(path)
    _, _, size = _header(path, backing)
    require(qcow.image_info(path, backing)[:2] == (size, CLUSTER), 'Неверный размер QCOW2')
    qcow.check(path)
    require(_stamp(path) == before, 'Диск изменился во время проверки')
    return before


def prepare(snapshot: Path, work: Path, original: Path, candidate: Path) -> None:
    """Use only the already verified, flattened lab inputs and the two saved layers."""
    require(os.getuid() == os.geteuid() != 0, 'Повтор выполняется обычным пользователем')
    snapshot, work, original, candidate = (p.absolute() for p in (snapshot, work, original, candidate))
    _directory(snapshot)
    identity = _directory(work)
    require(not any(work.iterdir()) and original.is_relative_to(snapshot) and candidate.is_relative_to(snapshot)
            and not work.is_relative_to(snapshot/'saved'), 'Нужны две лабораторные копии и пустой каталог')
    saved = snapshot/'saved/primary'
    lower, upper = saved/'base.qcow2', saved/'disk.qcow2'
    manifest = snapshot/'local.json'
    sources = (manifest, lower, upper, original, candidate)
    before = [_stamp(path) for path in sources]
    require(len({mark[:2] for mark in before}) == len(sources), 'Копии должны быть разными файлами')
    require(before[0][2] <= 65536, 'Слишком большой local.json')
    records = json.loads(manifest.read_bytes(), object_pairs_hook=firewall_os._unique)
    for path in (lower, upper):
        entry = records.get('primary/'+path.name) if isinstance(records,dict) else None
        require(isinstance(entry,dict) and set(entry) == {'size','stamp','sha256'}
                and isinstance(entry['stamp'],list) and len(entry['stamp']) == 5
                and all(type(value) is int for value in entry['stamp'])
                and entry['size'] == entry['stamp'][2] == path.stat().st_size
                and entry['sha256'] == qcow.digest(path), 'Размер или SHA-256 слоя расходится с local.json')
    expected = RECEIPT.read_text().strip()
    require(records['primary/base.qcow2']['sha256'] == expected, 'Не совпал эталонный SHA-256 базы')
    _header(lower)
    _header(upper, FREEBSD_BASE)
    for path in (original, candidate):
        require(_header(path)[2] == SIZE, 'Неожиданный объём автономной копии')
    for path in (original, candidate):
        _check(path)
    base, active, spare = (work/name for name in ('base.qcow2', 'active.qcow2', 'spare.qcow2'))
    folder = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(folder)
        require(identity == (info.st_dev, info.st_ino), 'Подмена каталога репетиции')
        _copy(folder, base, lower)
        require(qcow.digest(base) == expected, 'Не совпал SHA-256 новой базы')
        base_stamp = _check(base)
        _copy(folder, active, upper, base)
        active_stamp = _check(active, base)
        with _new(folder, spare.name) as out:
            fd = out.fileno()
            subprocess.run(['qemu-img', 'convert', '-q', '-f', 'qcow2', '-O', 'qcow2',
                            '-b', base, '-F', 'qcow2', candidate, f'/proc/self/fd/{fd}'],
                           stdin=subprocess.DEVNULL, check=True, timeout=300, pass_fds=(fd,))
            os.fsync(fd)
        spare_stamp = _check(spare, base)
        for disk, reference in ((active, original), (spare, candidate)):
            subprocess.run(['qemu-img', 'compare', '-q', '-f', 'qcow2', '-F', 'qcow2', disk, reference],
                           stdin=subprocess.DEVNULL, check=True, timeout=300)
        os.fsync(folder)
        require(identity == _directory(work) and set(work.iterdir()) == {base, active, spare}
                and (base_stamp, active_stamp, spare_stamp) == tuple(_stamp(p) for p in (base, active, spare))
                and qcow.digest(base) == expected and before == [_stamp(p) for p in sources],
                'Содержимое каталога или исходные образы изменились')
    finally:
        os.close(folder)
