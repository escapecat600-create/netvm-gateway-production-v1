"""Read exact DNS names and IPv4 destinations without resolving them on Fedora."""
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import re
import stat
import sys

NAME = 'socks-blocklist.txt'
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def target(value):
    if not value.isascii():
        raise ValueError('Укажите домен в ASCII (для IDN используйте Punycode)')
    if '/' in value:
        if not re.fullmatch(r'[0-9.]+/(?:[1-9]|[12][0-9]|3[0-2])',value):
            raise ValueError('Ожидается IPv4-подсеть с префиксом 1–32')
        try:
            net = IPv4Network(value,strict=True)
        except ValueError:
            raise ValueError('Укажите адрес сети без установленных битов хоста') from None
        return str(net.network_address) if net.prefixlen==32 else str(net)
    if re.fullmatch(r'[0-9.]+',value):
        try:
            return str(IPv4Address(value))
        except ValueError:
            raise ValueError('Некорректный IPv4') from None
    name = value.lower().removesuffix('.')
    labels = name.split('.')
    if (len(name)>253 or len(labels)<2 or labels[-1].isdigit()
            or not all(LABEL.fullmatch(label) for label in labels)):
        raise ValueError('Ожидается точное доменное имя без схемы, маски и порта')
    return name


def parse(text):
    entries = {}
    for number,line in enumerate(text.split('\n'),1):
        value = line.strip()
        if not value or value.startswith('#'):
            continue
        try:
            entry = target(value)
        except ValueError as exc:
            raise ValueError(f'{NAME}, строка {number}. {exc}') from None
        entries[entry] = None
    return list(entries)


def load(root):
    path = root/NAME
    with os.fdopen(os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK),'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise ValueError(f'Проверьте тип и права {path}. Нужен обычный файл без записи для группы и остальных.')
        try:
            return parse(stream.read().decode('utf-8-sig'))
        except UnicodeDecodeError:
            raise ValueError(f'Проверьте кодировку {NAME}. Нужен UTF-8.') from None


if __name__ == '__main__':
    try:
        rules = load(Path(__file__).resolve().parents[1])
        print(f'[OK] {NAME}. Правил для SOCKS CONNECT — {len(rules)}. Проверен локальный файл без применения.')
    except (OSError,ValueError) as error:
        sys.exit(f'[FAIL] {error}')
