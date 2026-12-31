"""Enumerate USB interfaces on Fedora and resolve their modalias in Alpine."""
import fnmatch
from pathlib import Path
import re
import subprocess
import sys

USB = Path('/sys/bus/usb/devices')
ALIAS = re.compile(r'usb:v([0-9A-F]{4})p([0-9A-F]{4})d[0-9A-F]{4}dc[0-9A-F]{2}dsc[0-9A-F]{2}dp[0-9A-F]{2}ic[0-9A-F]{2}isc[0-9A-F]{2}ip[0-9A-F]{2}in[0-9A-F]{2}')


def interfaces(root=USB):
    for path in sorted(root.iterdir()):
        if not re.fullmatch(r'\d+-[1-9]\d*(?:\.\d+)*:\d+\.\d+', path.name):
            continue
        alias = (path/'modalias').read_text().strip()
        match = ALIAS.fullmatch(alias)
        if not match:
            raise ValueError(f'Некорректный USB modalias {path.name}')
        names = [p.name for p in (path/'net').iterdir()] if (path/'net').is_dir() else []
        driver = (path/'driver').resolve(strict=True).name if (path/'driver').is_symlink() else '-'
        yield path.name, alias, ':'.join(match.groups()), names, driver


def select(selector, root=USB):
    rows = [a for port,a,vid,names,_ in interfaces(root)
            if selector == port or selector in names or selector.upper() == vid]
    if len(rows) != 1:
        raise ValueError('Нужен один подключённый USB-интерфейс. См. ./install.sh --list-adapters')
    return rows[0]


def modules(tree, alias):
    if not ALIAS.fullmatch(alias):
        raise ValueError('Invalid USB modalias')
    matches = set()
    for line in (tree/'modules.alias').read_text().splitlines():
        if line.startswith('alias usb:'):
            _, pattern, name = line.split()
            if fnmatch.fnmatchcase(alias, pattern):
                matches.add(name.replace('-', '_'))
    candidates = []
    for line in (tree/'modules.dep').read_text().splitlines():
        module, deps = line.split(':', 1)
        if ('/net/wireless/' in module and
                Path(module).name.split('.')[0].replace('-', '_') in matches):
            candidates.append([module, *deps.split()])
    if len(candidates) != 1:
        raise ValueError(f'Нет единственного Wi-Fi драйвера Alpine для {alias}: {sorted(matches)}')
    paths = [tree / item for item in candidates[0]]
    for path in paths:
        if not path.is_file():
            raise ValueError(f'Отсутствует модуль {path}')
    return paths


def packages(files, available):
    result = set()
    for filename in files:
        if filename.startswith('/') or '..' in filename.split('/') or not filename:
            raise ValueError('Invalid firmware path')
        folder = filename.partition('/')[0]
        package = 'linux-firmware-'+folder
        if '/' not in filename or package not in available:
            package = 'linux-firmware-other'
        if package not in available:
            raise ValueError(f'Нет пакета для {filename}')
        result.add(package)
    return sorted(result)


def output(*args):
    return subprocess.check_output(args, text=True, timeout=60).splitlines()


def installed(filename):
    path = Path(filename)
    if path.is_absolute() or '..' in path.parts or not path.name:
        raise ValueError('Invalid firmware path')
    return any((Path('/lib/firmware')/(filename+ext)).is_file() for ext in ('', '.xz', '.zst'))


def provision():
    # Executed only by virt-customize inside the disposable Alpine build.
    alias = Path('/tmp/adapter.alias').read_text().strip()
    tree, = Path('/lib/modules').glob('*-lts')
    paths = modules(tree, alias)
    print('USB', alias, 'Alpine', tree.name, 'driver', paths[0].name, flush=True)
    files = set()
    for path in paths:
        files.update(output('modinfo', '-F', 'firmware', str(path)))
    available = set(output('apk', 'search', '-q', 'linux-firmware-*'))
    needed = packages([f for f in files if not installed(f)], available)
    if needed:
        subprocess.run(['apk','add',*needed], check=True, timeout=600)
    missing = [f for f in files if not installed(f)]
    if missing:
        raise ValueError('Отсутствует firmware: '+', '.join(sorted(missing)))
    driver = paths[0].name.split('.')[0].replace('-', '_')
    Path('/etc/netvm-adapter').write_text(alias+'\n'+driver+'\n'+tree.name+'\n'+' '.join(needed)+'\n')


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['list']:
            for port,alias,vid,names,driver in interfaces():
                print(port, vid, ','.join(names) or '-', driver)
        elif sys.argv[1:] == ['provision']:
            provision()
        elif len(sys.argv) == 3 and sys.argv[1] == 'select':
            print(select(sys.argv[2]))
        else:
            raise ValueError('Expected list or select USB_INTERFACE')
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
