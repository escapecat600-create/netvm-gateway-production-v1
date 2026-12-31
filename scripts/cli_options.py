"""Parse before starting the journal. Only an anonymous pipe survives exec."""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import stat
import sys
import warnings

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import endpoint
import netvm_wifi
from run_log import display, rejected
import socks_auth

FD = 'NETVM_INPUT_FD'


class InvalidOption(ValueError):
    """Only fixed, non-sensitive descriptions may cross into the CLI journal."""
    def __init__(self, message, category=None):
        super().__init__(message)
        self.category = category or message


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        display('[FAIL] Проверьте параметры команды. Каждый параметр можно указать один раз.',file=sys.stderr)
        self.exit(2)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error('duplicate')
        setattr(namespace, self.dest, values)


def password(parser, prefix):
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--'+prefix+'-password', action=Once, metavar='VALUE',
                       help='Укажите - для скрытого ввода. Явное значение видно в истории и списке процессов.')
    group.add_argument('--'+prefix+'-password-file', action=Once, metavar='FILE', help='Личный файл с правами 0600')


def secret(value, path, title):
    if path is not None:
        try:
            return socks_auth.read_private(path).removesuffix('\n').removesuffix('\r')
        except (ValueError, OSError):
            raise InvalidOption('Не удалось прочитать личный файл пароля с правами 0600', 'Недоступен закрытый файл ввода') from None
    if value is None or value == '-':
        if not sys.stdin.isatty() or os.getenv('SSH_CONNECTION'):
            raise InvalidOption('Для скрытого ввода нужна локальная консоль. Можно указать файл пароля.', 'Для скрытого ввода нужна локальная консоль')
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            return getpass.getpass('Пароль '+title+': ')
    return value


def parse(action, args):
    parser = Parser(prog=('./scripts/configure_gateway.sh' if action == 'configure' else './install.sh '+action),
                    allow_abbrev=False)
    address = action in ('--setup','--plan-infra','--review-infra')
    auth = action in ('--setup','--dev','configure')
    wifi = action in ('--setup','--setup-wifi','--dev','--wifi')
    if action == '--setup':
        parser.add_argument('--firewall-os', action=Once, choices=('freebsd','openbsd'),
                            help='ОС sys-firewall для новой установки. По умолчанию FreeBSD.')
    if action in ('--dev','configure'):
        parser.add_argument('--service', action=Once, choices=('socks',),
                            help='Служба шлюза. Сейчас поддерживается SOCKS5.')
    if action == '--dev':
        parser.description = 'Настроить Alpine и службу sys-firewall, сохранив выход Fedora и VPN.'
        parser.add_argument('--adapter', action=Once, metavar='USB',
                            help='Уже вставленный отдельный адаптер из --list-adapters. Без параметра дождитесь приглашения.')
    if address:
        parser.add_argument('--socks-ip', action=Once, metavar='IP', help='Адрес sys-firewall в 10.137.0.0/24 при первой установке')
        parser.add_argument('--socks-port', action=Once, metavar='PORT', help='TCP-порт 1025–65535 при первой установке')
    if auth:
        parser.add_argument('--socks-user','--socks-login', action=Once, metavar='USER', help='Логин SOCKS. Если пароль пропущен, ввод скрытый.')
        password(parser, 'socks')
    if wifi:
        parser.add_argument('--wifi-ssid','--ssid', action=Once, required=action=='--setup-wifi', metavar='SSID',
                            help='Имя сети WPA-PSK. Если пароль пропущен, ввод скрытый.')
        parser.add_argument('--wifi-security', action=Once, choices=(netvm_wifi.WPA2_CCMP,), metavar='MODE',
                            help='Укажите %(choices)s для WPA2 с парным CCMP. Групповой шифр задаёт точка.')
        password(parser, 'wifi')
    flags = parser.parse_args(args)
    if wifi and flags.wifi_security is not None and not flags.wifi_ssid:
        raise InvalidOption('Для --wifi-security нужен --wifi-ssid', 'Отсутствует имя сети Wi-Fi')
    data = {}
    if action == '--setup' and flags.firewall_os is not None:
        import firewall_os
        try:
            data['firewall_os'] = firewall_os.choose(flags.firewall_os, endpoint.ROOT)
        except (ValueError,OSError) as exc:
            raise InvalidOption(str(exc), 'Конфликт профиля ОС sys-firewall') from None
    if action in ('--dev','configure') and flags.service:
        data['service'] = flags.service
    if action == '--dev' and flags.adapter is not None:
        if not re.fullmatch(r'[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,63}',flags.adapter):
            raise InvalidOption('Укажите интерфейс либо USB ID из --list-adapters')
        data['adapter'] = flags.adapter
    if address and (flags.socks_ip is not None or flags.socks_port is not None):
        addr = {}
        if flags.socks_ip is not None:
            addr['ip'] = flags.socks_ip
        if flags.socks_port is not None:
            if not re.fullmatch('[0-9]{1,5}', flags.socks_port):
                raise InvalidOption('Укажите TCP-порт 1025–65535')
            addr['port'] = int(flags.socks_port)
        try:
            endpoint.validated(addr.get('ip',endpoint.LEGACY.ip),addr.get('port',endpoint.LEGACY.port))
        except ValueError:
            raise InvalidOption('Допустим адрес 10.137.0.1–254 кроме .2 и порт 1025–65535') from None
        if any(os.path.lexists(endpoint.ROOT/p) for p in (endpoint.PROFILE, 'infra/terraform.tfstate')):
            pair = endpoint.current()
            try:
                endpoint.matching(pair, **addr)
            except ValueError as exc:
                raise InvalidOption(str(exc), 'Конфликт с сохранённым адресом или портом') from None
        data['address'] = addr
    if auth:
        if flags.socks_user is not None:
            value = secret(flags.socks_password, flags.socks_password_file, 'SOCKS')
            try:
                data['auth'] = socks_auth.validate(flags.socks_user, value)
            except ValueError as exc:
                raise InvalidOption(str(exc), 'Неверный формат реквизитов SOCKS') from None
        elif flags.socks_password is not None or flags.socks_password_file is not None:
            raise InvalidOption('Укажите --socks-user вместе с паролем SOCKS', 'Не задан логин SOCKS')
    if wifi:
        if flags.wifi_ssid is not None:
            data['wifi'] = {'ssid':flags.wifi_ssid,
                'password':secret(flags.wifi_password, flags.wifi_password_file, 'Wi-Fi')}
            if flags.wifi_security is not None:
                data['wifi']['security'] = flags.wifi_security
            try:
                netvm_wifi.request(json.dumps(data['wifi']).encode())
            except ValueError:
                raise InvalidOption('Проверьте SSID (1–32 байта) и пароль WPA (8–63 байта или 64 hex)',
                                    'Недопустимые параметры Wi-Fi') from None
        elif flags.wifi_password is not None or flags.wifi_password_file is not None:
            raise InvalidOption('Для пароля Wi-Fi нужен --wifi-ssid', 'Отсутствует имя сети Wi-Fi')
    return data


def prompt_wifi():
    """Ask in the local terminal only. Neither field is part of argv or the journal."""
    if not sys.stdin.isatty() or os.getenv('SSH_CONNECTION'):
        raise InvalidOption('Для выбора новой сети нужна локальная консоль.')
    print('[WIFI] Для подключения в другом месте введите новую сеть. После подключения и DHCP '
          'она заменит сохранённую сеть в Alpine.',flush=True)
    try:
        # input() prompts without a newline can get buffered by the journal.
        print('[WIFI] Имя сети (SSID), пустой Enter — оставить прежний профиль и остановить запуск',flush=True)
        name = input()
        if not name:
            raise InvalidOption('Выбор сети отменён. Сохранённый профиль не менялся.')
        if len(name.encode())>32 or re.search(r'[\x00-\x1f\x7f]',name):
            raise InvalidOption('Проверьте имя сети Wi-Fi. Допустимо до 32 байт без управляющих символов.')
        return parse('--wifi',['--wifi-ssid='+name,'--wifi-password','-'])['wifi']
    except (EOFError,KeyboardInterrupt,getpass.GetPassWarning,UnicodeError):
        raise InvalidOption('Ввод Wi-Fi отменён или недоступен. Сохранённый профиль не менялся.') from None


def handoff(data):
    payload = json.dumps(data).encode()
    if len(payload) > 4096:
        raise ValueError('Превышен размер параметров')
    fd, writer = os.pipe()
    with os.fdopen(writer,'wb') as stream:
        stream.write(payload)
    os.set_inheritable(fd,True)
    os.environ[FD] = str(fd)


def consume():
    value = os.environ.pop(FD,None)
    if value is None:
        return {}
    fd = int(value)
    if fd < 3 or not stat.S_ISFIFO(os.fstat(fd).st_mode):
        raise ValueError('Неверный канал параметров')
    with os.fdopen(fd,'rb') as stream:
        data = json.loads(stream.read(4097))
    if not isinstance(data,dict):
        raise ValueError('Неверный формат параметров')
    return data


def launch(script, args):
    cmd = [sys.executable,'-I','-B',str(Path(__file__).with_name('run_log.py')),script]
    if Path(script).name == 'install.sh':
        if args[:1] == ['--debug']:
            cmd.append(args.pop(0))
        action = args.pop(0)
        cmd.append(action)
    else:
        action = 'configure'
    # Never send argv or exception text from this process to the journal.
    try:
        handoff(parse(action,args))
        os.execv(sys.executable,cmd)
    except SystemExit as exc:
        if exc.code:
            rejected(Path(script),action,'Недопустимый набор параметров CLI',2)
        raise
    except (EOFError,KeyboardInterrupt,getpass.GetPassWarning,UnicodeError):
        rejected(Path(script),action,'Ввод отменён или недоступен',1)
        raise
    except (ValueError,OSError) as exc:
        reason = exc.category if isinstance(exc,InvalidOption) else 'Параметры CLI не прошли проверку'
        rejected(Path(script),action,reason,1)
        raise


if __name__ == '__main__':
    try:
        launch(sys.argv[1], sys.argv[2:])
    except (EOFError,KeyboardInterrupt,getpass.GetPassWarning,UnicodeError):
        display('[FAIL] Ввод параметров отменён или недоступен',file=sys.stderr)
        sys.exit(1)
    except (ValueError,OSError) as exc:
        display(f'[FAIL] {exc}',file=sys.stderr)
        sys.exit(1)
