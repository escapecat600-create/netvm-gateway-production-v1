"""Metadata-only Fedora storage inventory. Never inspect guest filesystems or secrets."""
from collections import Counter
import os
from pathlib import Path
import re
import stat
import sys

if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import locations

ROOT = Path(__file__).resolve().parents[1]
PROC = Path('/proc')
# Do not walk network, userspace or automounted paths. Their type can still be reported.
LOCAL = frozenset('ext2 ext3 ext4 xfs btrfs f2fs zfs bcachefs tmpfs ramfs overlay squashfs '
                  'erofs rootfs vfat exfat ntfs3 udf iso9660'.split())


def filesystems():
    mounts = {}
    try:
        with (PROC/'self/mountinfo').open(errors='replace') as stream:
            for line in stream:
                before, after = line.split(' - ',1)
                point = re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),before.split()[4])
                kind = after.split()[0]
                mounts[Path(point)] = kind if re.fullmatch('[a-zA-Z0-9._+-]{1,32}',kind) else '?'
    except (OSError,ValueError,IndexError):
        return {}
    return mounts


def swap_status():
    try:
        with (PROC/'swaps').open(errors='replace') as stream:
            if stream.readline().split()==['Filename','Type','Size','Used','Priority']:
                rows = [line.split() for line in stream if line.strip()]
                if not rows:
                    return 'активных областей нет'
                if any(len(row)!=5 for row in rows):
                    return 'не удалось определить'
                if all(re.fullmatch(r'/dev/zram[0-9]+',row[0]) for row in rows):
                    return 'включён, в /proc/swaps только zram'
                return 'включён, есть область вне zram или с неизвестным типом носителя'
    except OSError:
        pass
    return 'не удалось определить'


def metadata(path, mounts):
    """Avoid following symlinks, including in ancestors. Never open the target."""
    kind = '?'
    if not path.is_absolute() or '..' in path.parts:
        return 'путь не подтверждён',kind,None
    try:
        for parent in reversed((path,*path.parents)):
            kind = mounts.get(parent,kind)
            if kind not in LOCAL:
                return 'не проверено',kind,None
            info = parent.lstat()
            if stat.S_ISLNK(info.st_mode):
                return 'ссылка, цель не проверялась',kind,None
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            return 'неожиданный тип',kind,None
        access = os.R_OK | (os.X_OK if stat.S_ISDIR(info.st_mode) else 0)
        if not os.access(path,access,follow_symlinks=False):
            return 'закрыто',kind,None
        return 'есть',kind,info
    except FileNotFoundError:
        return 'нет, ФС родителя',kind,None
    except PermissionError:
        return 'закрыто',kind,None
    except OSError:
        return 'недоступно',kind,None


def cache(parent, pattern, image, mounts):
    """Count only known entries in this user's build tree. Never print their names."""
    state, kind, info = metadata(parent,mounts)
    if info is None:
        return f'{state} [{kind}]'
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid():
        return f'каталог не проверен [{kind}]'
    results = Counter()
    try:
        with os.scandir(parent) as entries:
            for item in entries:
                if not re.fullmatch(pattern,item.name):
                    continue
                path = parent/item.name
                if image:
                    check, fs, folder = metadata(path,mounts)
                    if folder is None or not stat.S_ISDIR(folder.st_mode) or folder.st_uid!=os.getuid():
                        results[(check if folder is None else 'каталог не проверен',fs)] += 1
                        continue
                    path /= image(item.name)
                status, fs, found = metadata(path,mounts)
                if found is not None and not stat.S_ISREG(found.st_mode):
                    status = 'неожиданный тип'
                results[(status,fs)] += 1
    except OSError:
        return f'недоступно [{kind}]'
    return ', '.join(f'{status} × {count} [{fs}]' for (status,fs),count in sorted(results.items())) or f'нет [{kind}]'


def report():
    mounts = filesystems()
    build = ROOT/'build'
    home = Path(os.environ.get('HOME',''))

    def show(label, path, *, user=False):
        state, kind, _ = metadata(path,mounts)
        if user:
            name = '~/'+str(path.relative_to(home)) if path!=home else '~/'
        elif path.is_relative_to(ROOT):
            name = './'+str(path.relative_to(ROOT)) if path!=ROOT else './'
        else:
            name = str(path)
        print(f'{label}  {name}  {state} [{kind}]')

    print('Хранилище v1   ./ — каталог проекта, ~/ — домашний каталог, в скобках тип ФС')
    print('\nОбразы и сборки')
    show('Проект',ROOT)
    show('Сборки и локальные копии',build)
    print('Кэш образов Alpine  ./build/*.qcow2.verified/  ',
          cache(build,r'alpine-[0-9.]+-x86_64-cloudinit-r[0-9]+\.qcow2\.verified',
                lambda name:name.removesuffix('.verified'),mounts))
    print('Записи SHA-256 базы FreeBSD  ./build/freebsd-*.sha256  ',
          cache(build,r'freebsd-[0-9a-f]{64}\.sha256',None,mounts))
    print('Сборки для адаптеров  ./build/sys-net-stages/*/sys-net.qcow2  ',
          cache(build/'sys-net-stages',r'[a-f0-9]{64}',lambda name:'sys-net.qcow2',mounts))
    show('Старая сборка Alpine, больше не выбирается',build/'sys-net-ready/sys-net.qcow2')
    show('Выбор сборки',build/'sys-net-selected')
    show('Пакет 3proxy для стенда',build/'proxy-lab/3proxy.pkg')
    show('Провайдеры OpenTofu',ROOT/'infra/.terraform')
    show('Базовый образ FreeBSD',locations.FREEBSD_BASE)
    show('Персональная база OpenBSD с ключом ВМ',locations.OPENBSD_BASE)
    show('Кэш проверенных выпусков',build/'releases')
    print('\nПостоянные данные установки')
    show('Диск sys-firewall',locations.FREEBSD_DISK)
    show('ISO FreeBSD',locations.FREEBSD_SEED)
    show('Диск Alpine (место хранения профиля Wi-Fi)',locations.ALPINE_DISK)
    show('Регистрация Alpine',locations.SYSTEM_STATE/'sys-net.json')
    show('Копии перед восстановлением QCOW2',locations.FREEBSD_DISK.parent/'.netvm-recovery')
    show('State OpenTofu',ROOT/'infra/terraform.tfstate')
    show('Резервный state',ROOT/'infra/terraform.tfstate.backup')
    show('Адрес и порт SOCKS',ROOT/'infra/netvm-endpoint.auto.tfvars.json')
    show('Профиль ОС sys-firewall',ROOT/'infra/netvm-firewall.auto.tfvars.json')
    show('Подтверждение установки OpenBSD',ROOT/'infra/netvm-openbsd.json')
    show('Журнал публикации OpenBSD',ROOT/'infra/.netvm-state-openbsd-pending.json')
    show('Признак авторизации SOCKS',ROOT/'infra/.netvm-socks-enabled')
    show('Inventory',ROOT/'ansible/inventory.yml')
    show('Профили PCI',ROOT/'.hardware-profiles')
    show('Каталог SSH по умолчанию',home/'.ssh',user=True)
    show('Каталог реквизитов SOCKS',home/'.config/netvm-gateway',user=True)
    print('\nРабочие каталоги и журналы')
    show('Журналы',build/'logs')
    show('Временные файлы SSH и Ansible',Path('/tmp'))
    show('Проверки и копии FreeBSD',Path('/var/tmp'))
    show('Рабочий каталог для копий state и распаковки FreeBSD',home,user=True)
    show('Журнал перехода Fedora',Path('/run/netvm-transition'))
    show('Определения libvirt',Path('/etc/libvirt/qemu'))
    show('Каталог журналов libvirt',Path('/var/log/libvirt'))
    show('Каталог постоянного журнала systemd',Path('/var/log/journal'))
    print('Swap —',swap_status())
    print('Показаны метаданные известных путей. Содержимое кэша, ключей и гостевых дисков не проверялось.')
    print('Размещение в tmpfs не гарантирует отсутствия записей на диск.')


if __name__ == '__main__':
    report()
