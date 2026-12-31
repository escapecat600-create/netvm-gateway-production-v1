#!/usr/bin/python3 -I
"""Alpine guest Wi-Fi helper. Only stdin carries credentials."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple


CONFIG = Path('/etc/wpa_supplicant/wpa_supplicant.conf')
LEASE = Path('/run/netvm-lease')
LOCK = Path('/run/netvm-wifi.lock')
WPA2_CCMP = 'wpa2-ccmp'
MAC_MODE = 'random'
RADIO = Path('/sys/class/net/wlan0')
RADIO_STATE = Path('/run/netvm-radio-mac')


class Network(NamedTuple):
    ssid: str
    psk: str
    security: str | None = None


class WifiError(Exception):
    """Only fixed, non-sensitive messages may be returned to the caller."""


def mac_address(path):
    value = path.read_text().strip()
    if (not re.fullmatch(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}', value)
            or int(value[:2], 16) & 1 or value == '00:00:00:00:00:00'):
        raise WifiError('Invalid Wi-Fi MAC')
    return value


def random_address(current, permanent):
    for _ in range(8):
        octets = bytearray(secrets.token_bytes(6))
        octets[0] = (octets[0] & 0xfc) | 2  # locally administered unicast
        value = octets.hex(':')
        if value not in (current, permanent):
            return value
    raise WifiError('Cannot generate Wi-Fi MAC')


def set_link(*args):
    try:
        subprocess.run(['ip', 'link', 'set', 'dev', 'wlan0', *args], check=True,
                       env={'LC_ALL':'C', 'PATH':'/usr/sbin:/sbin:/usr/bin:/bin'},
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        raise WifiError('Driver refused Wi-Fi MAC setup') from None


def radio_state():
    index = (RADIO/'ifindex').read_text().strip()
    if not index.isdecimal() or int(index) <= 0:
        raise WifiError('Unexpected Wi-Fi interface')
    return index, mac_address(RADIO/'address')


def verify_radio():
    try:
        index, address = radio_state()
        if RADIO_STATE.read_text() == f'{MAC_MODE} {index} {address}\n':
            return
    except (OSError, UnicodeError, WifiError):
        pass
    raise WifiError('Wi-Fi MAC not confirmed')


def prepare_radio():
    # Called by the OpenRC waiter after validating the USB device. The
    # argument-free doas rule deliberately cannot invoke this entry point.
    RADIO_STATE.unlink(missing_ok=True)
    index, current = radio_state()
    try:
        permanent = mac_address(RADIO/'phy80211/macaddress')
    except FileNotFoundError:
        if (RADIO/'addr_assign_type').read_text().strip() != '0':
            raise WifiError('Permanent Wi-Fi MAC unknown') from None
        permanent = current
    if MAC_MODE not in ('random', 'permanent'):
        raise WifiError('Invalid Wi-Fi MAC mode')
    address = random_address(current, permanent) if MAC_MODE == 'random' else permanent
    if address != current:
        set_link('down')
        set_link('address', address)
    if radio_state() != (index, address):
        raise WifiError('Wi-Fi MAC not confirmed')
    # Some drivers reset their address on IFF_UP. Recheck before starting WPA.
    set_link('up')
    if radio_state() != (index, address):
        raise WifiError('Wi-Fi MAC not confirmed')
    with RADIO_STATE.open('x') as out:
        out.write(f'{MAC_MODE} {index} {address}\n')
    verify_radio()


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def request(raw):
    if len(raw) > 2048 or b'\n' in raw.removesuffix(b'\n') or b'\r' in raw:
        raise ValueError
    fields = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields)
    if fields == {}:
        return None
    if not isinstance(fields, dict) or set(fields) not in (
            {'ssid', 'password'}, {'ssid', 'password', 'security'}):
        raise ValueError
    if 'security' in fields and fields['security'] != WPA2_CCMP:
        raise ValueError
    ssid, password = fields['ssid'], fields['password']
    if (not isinstance(ssid, str) or not isinstance(password, str)
            or re.search(r'[\x00-\x1f\x7f]', ssid + password)
            or not 1 <= len(ssid.encode()) <= 32):
        raise ValueError
    if re.fullmatch('[0-9a-fA-F]{64}', password):
        psk = password.lower()
    elif 8 <= len(password.encode()) <= 63:
        psk = hashlib.pbkdf2_hmac('sha1', password.encode(), ssid.encode(), 4096, 32).hex()
    else:
        raise ValueError
    return Network(ssid.encode().hex(), psk, fields.get('security'))


def control(command):
    # Keep secrets out of wpa_cli arguments, logs and process listings.
    try:
        with tempfile.TemporaryDirectory(dir='/run') as folder, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.bind(folder + '/client')
            sock.connect('/var/run/wpa_supplicant/wlan0')
            sock.send(command.encode('ascii'))
            reply = sock.recv(65536).decode(errors='replace').rstrip('\n')
    except OSError:
        raise WifiError('WPA control socket unavailable') from None
    if not reply or reply.startswith(('FAIL', 'UNKNOWN COMMAND')):
        raise WifiError('WPA control request failed')
    return reply


def ok(command):
    if control(command) != 'OK':
        raise WifiError('WPA control request rejected')


def status():
    return dict(line.split('=', 1) for line in control('STATUS').splitlines() if '=' in line)


def ip(*args):
    try:
        return json.loads(subprocess.check_output(
            ['ip', '-j', '-4', *args], timeout=3, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/sbin:/usr/bin:/bin'}))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise WifiError('Cannot inspect IPv4 configuration') from None


def connection_issue(state, tag, strict=False):
    """Return only a fixed reason, never a value obtained from the radio."""
    if state.get('wpa_state') != 'COMPLETED':
        return 'Wi-Fi association not confirmed'
    if state.get('id_str') != tag:
        return 'Active Wi-Fi profile mismatch'
    if strict and (state.get('key_mgmt') != 'WPA2-PSK' or state.get('pairwise_cipher') != 'CCMP'):
        return 'WPA2 pairwise CCMP not confirmed'
    try:
        fields = LEASE.read_text().split()
    except FileNotFoundError:
        return 'DHCP lease missing'
    except (OSError, UnicodeError):
        raise WifiError('Cannot read DHCP lease') from None
    if len(fields) != 2:
        return 'Malformed DHCP lease'
    address, gateway = fields
    addresses = ip('addr', 'show', 'dev', 'wlan0')
    routes = ip('route', 'show', 'default')
    if not any(addr.get('local') == address and addr.get('scope') == 'global'
               for link in addresses for addr in link.get('addr_info', [])):
        return 'IPv4 address does not match DHCP lease'
    if len(routes) != 1 or routes[0].get('dev') != 'wlan0':
        return 'Expected one default route over wlan0'
    if routes[0].get('gateway') != gateway:
        return 'Default gateway does not match DHCP lease'
    return None


def wait_ready(tag, timeout, strict=False):
    deadline = time.monotonic() + timeout
    issue = 'Wi-Fi association not confirmed'
    while time.monotonic() < deadline:
        issue = connection_issue(status(), tag, strict)
        if issue is None:
            return
        time.sleep(1)
    raise WifiError(issue)


def settings(credentials, tag):
    # Keep the saved profile and in-memory candidate identical. The AP chooses
    # its group cipher independently of the unicast cipher requested here.
    yield 'ssid', credentials.ssid
    yield 'key_mgmt', 'WPA-PSK'
    if credentials.security == WPA2_CCMP:
        yield 'proto', 'RSN'
        yield 'pairwise', 'CCMP'
    yield 'psk', credentials.psk
    yield 'id_str', f'"{tag}"'


def profile(credentials, tag):
    body = ''.join(f'    {key}={value}\n' for key, value in settings(credentials, tag))
    return 'ctrl_interface=/var/run/wpa_supplicant\nupdate_config=0\nnetwork={\n' + body + '}\n'


def save(config):
    with tempfile.NamedTemporaryFile(mode='w', dir=CONFIG.parent, delete=False) as out:
        path = Path(out.name)
        try:
            out.write(config)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            os.replace(path, CONFIG)
            directory = os.open(CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            path.unlink(missing_ok=True)


def configure(credentials):
    previous = CONFIG.read_text()
    marker = re.search(r'^    id_str="([0-9a-f]{32})"$', previous, re.MULTILINE)
    old_tag = marker[1] if marker else None
    old_strict = '    pairwise=CCMP' in previous.splitlines()
    issue = connection_issue(status(), old_tag, old_strict) if old_tag else 'No saved Wi-Fi profile'
    active = issue is None
    if credentials is None:
        if issue:
            raise WifiError(issue)
        return
    if active and previous == profile(credentials, old_tag):
        return
    tag = secrets.token_hex(16)
    candidate = profile(credentials, tag)
    try:
        # Clear the old carrier first. A stale lease must never confirm a switch.
        ok('DISCONNECT')
        deadline = time.monotonic() + 10
        while LEASE.exists():
            if time.monotonic() >= deadline:
                raise WifiError('Previous DHCP lease still active')
            time.sleep(0.5)
        ok('REMOVE_NETWORK all')
        nid = control('ADD_NETWORK')
        if not re.fullmatch('[0-9]+', nid):
            raise WifiError('Cannot allocate WPA profile')
        for key, value in settings(credentials, tag):
            ok(f'SET_NETWORK {nid} {key} {value}')
        ok('SELECT_NETWORK ' + nid)
        wait_ready(tag, 45, credentials.security == WPA2_CCMP)
        try:
            if CONFIG.read_text() != previous:
                raise WifiError('Cannot save Wi-Fi profile')
            save(candidate)
        except OSError:
            raise WifiError('Cannot save Wi-Fi profile') from None
    except BaseException:
        # A signal or a directory sync failure can arrive *after* rename.
        # Never ask WPA to reload a candidate while rolling back.
        try:
            current = CONFIG.read_text()
            if current == candidate:
                save(previous)
            elif current != previous:
                raise WifiError('Unexpected Wi-Fi profile change')
            ok('RECONFIGURE')
            if old_tag:
                ok('REASSOCIATE')
                if active:
                    wait_ready(old_tag, 20, old_strict)
        except Exception:
            raise WifiError('Wi-Fi setup failed and recovery could not be confirmed') from None
        raise


def interrupted(signum, frame):
    raise WifiError('Wi-Fi request interrupted')


def main():
    try:
        startup = sys.argv[1:] == ['--prepare-radio'] and 'DOAS_USER' not in os.environ
        if os.geteuid() != 0 or (len(sys.argv) != 1 and not startup):
            raise WifiError('Root helper accepts no arguments')
        os.umask(0o077)
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, interrupted)
        if not startup:
            signal.alarm(10)
            try:
                credentials = request(sys.stdin.buffer.read(2049))
            except (ValueError, RecursionError):
                raise WifiError('Invalid Wi-Fi request') from None
            finally:
                signal.alarm(0)
        with LOCK.open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise WifiError('Wi-Fi operation already running') from None
            if startup:
                prepare_radio()
                return 0
            verify_radio()
            configure(credentials)
            verify_radio()
    except WifiError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception:
        print('Wi-Fi operation failed, check the guest radio and services', file=sys.stderr)
        return 1
    if credentials and credentials.security == WPA2_CCMP:
        print('NETVM_WIFI_OK WPA2 CCMP')
    else:
        print('NETVM_WIFI_OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
