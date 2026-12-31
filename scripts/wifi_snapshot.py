"""One read-only DHCP observation over pinned SSH. Never request a Wi-Fi profile."""
from pathlib import Path
import re
import subprocess
import sys

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

FIELDS = ('supplicant','dhcpcd','carrier','lease','address','route','hook','log','offer','ack','loss','timeout','error')
SCRIPT = r"""set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin LC_ALL=C
test "$(uname -s)" = Linux && test "$(id -un)" = alpine && test -f /etc/alpine-release
test -e /sys/class/net/wlan0
exec python3 -I - <<'CHECK'
from pathlib import Path
import subprocess as sp
names=set()
for item in Path('/proc').glob('[0-9]*/comm'):
    try:
        names.add(item.read_text().strip())
    except (OSError,UnicodeError):
        continue
def has(*args):
    return int(bool(sp.check_output(['ip','-4','-o',*args],timeout=3).strip()))
def carrier():
    try:
        return int(Path('/sys/class/net/wlan0/carrier').read_text().strip()=='1')
    except OSError:
        return 2
signals=[int('wpa_supplicant' in names),int('dhcpcd' in names),carrier(),
         int(Path('/run/netvm-lease').is_file()),has('addr','show','dev','wlan0','scope','global'),
         has('route','show','default','dev','wlan0'),int(Path('/etc/dhcpcd.exit-hook').is_file())]
try:
    with Path('/var/log/messages').open('rb') as f:
        f.seek(max(0,f.seek(0,2)-65536))
        rows=[s.lower() for s in f.read(65536).splitlines()[-300:] if b'dhcpcd' in s and b'wlan0' in s]
    signals.append(1)
    for words in ((b'offer',),(b'leased ',b'acknowledged'),(b'lost carrier',b'carrier lost'),
                  (b'timed out',b'timeout'),(b'failed',b'error',b'reject',b'conflict')):
        signals.append(sum(any(w in s for w in words) for s in rows))
except OSError:
    signals.extend([0]*6)
print('DHCP',*signals)
CHECK
"""


def parse(data):
    match = re.fullmatch(rb'DHCP ((?:[01] ){2}[012] (?:[01] ){5}(?:[0-9]{1,3} ){4}[0-9]{1,3})\n',data)
    if not match:
        raise ValueError('Неожиданный ответ диагностики DHCP')
    values = dict(zip(FIELDS,map(int,match[1].split()),strict=True))
    if max(values.values())>300 or not values['log'] and any(values[k] for k in FIELDS[8:]):
        raise ValueError('Некорректные счётчики DHCP')
    return values


def describe(values):
    result = ('[WIFI] DHCP ' + ' '.join(f'{key}={values[key]}' for key in FIELDS[:7]))
    if not values['log']:
        return result+' (журнал DHCP недоступен)'
    return result+' | окно системного журнала '+ ' '.join(f'{key}={values[key]}' for key in FIELDS[8:])


def main():
    import guest_watch
    import socks_log
    with socks_log.viewer_lock():
        print(describe(guest_watch._collect('uplink',dhcp=True)))


if __name__=='__main__':
    try:
        main()
    except (ValueError,RuntimeError,KeyError,OSError,subprocess.SubprocessError) as err:
        sys.exit(f'[FAIL] Нет подтверждённых данных DHCP. {type(err).__name__}')
