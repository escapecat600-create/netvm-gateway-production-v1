"""Best-effort local attribution for the SOCKS journal, without command lines."""
from collections import deque
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import subprocess
import threading
import time


_PROC = Path('/proc')
_OWNER = re.compile(rb'users:\(\("[^"\x00-\x1f]{1,64}",pid=([1-9]\d{0,8}),fd=(\d{1,9})\)\)\s+'
                    rb'(?:timer:\([a-zA-Z0-9.,_-]{1,64}\)\s+)?'
                    rb'(?:uid:(\d{1,10})\s+)?ino:([1-9]\d{0,19})(?:\s|$)')


def _snapshot(listener):
    # Limit the query to this listener and check all four fields locally.
    result = subprocess.run(['ss','-Htnp','-e','dst',listener.decode('ascii')],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=0.25,
                            env={'LC_ALL':'C','PATH':os.defpath})
    rows = {}
    if result.returncode or result.stderr:
        return rows
    for line in result.stdout.split(b'\n'):
        fields = line.split(None,5)
        if len(fields)<5 or fields[0]!=b'ESTAB':
            continue
        # SO_BINDTODEVICE (including curl --interface) adds %device before the port.
        pair = (re.sub(rb'%[^:%\s]+:(\d+)$',rb':\1',field) for field in fields[3:5])
        key = tuple(re.sub(rb'^\[::ffff:([0-9.]+)\]:',rb'\1:',field) for field in pair)
        owner = _OWNER.match(fields[5]) if len(fields)==6 else None
        # A missing owner, shared socket or duplicate row cannot identify one app.
        if owner and key not in rows and (not owner[3] or int(owner[3]) == os.getuid()):
            rows[key] = int(owner[1]), int(owner[2]), int(owner[4])
        else:
            rows[key] = None
    return rows


def _application(pid, fd, inode):
    process = _PROC/str(pid)
    if process.stat().st_uid != os.getuid():
        return None
    # Prefer the executable basename over arbitrary task names (e.g. browser workers).
    name = (process/'exe').readlink().name
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_+.-]{0,62}',name):
        return None
    if os.readlink(process/'fd'/str(fd)) == f'socket:[{inode}]':
        return name, pid
    return None


class Processes:
    def __init__(self):
        self._scans = deque(maxlen=4)
        self._lock = threading.Lock()

    def lookup(self, client_ip, client_port, proxy_ip, proxy_port) -> tuple[str,int] | None:
        if not (isinstance(client_ip,str) and isinstance(proxy_ip,str)
                and all(type(p) is int and 0<p<=65535 for p in (client_port,proxy_port))):
            return None
        try:
            key = (f'{IPv4Address(client_ip)}:{client_port}'.encode(),
                   f'{IPv4Address(proxy_ip)}:{proxy_port}'.encode())
            with self._lock:
                # Cache each listener separately. Even failed scans count
                # towards the shared budget of four starts per second.
                now = time.monotonic()
                for started,listener,rows in reversed(self._scans):
                    if listener == key[1] and now-started < 0.25:
                        break
                else:
                    if len(self._scans)==self._scans.maxlen and now-self._scans[0][0] < 1:
                        return None
                    rows = {}
                    self._scans.append((now,key[1],rows))
                    rows.update(_snapshot(key[1]))
                owner = rows.get(key)
            return _application(*owner) if owner else None
        except (OSError,ValueError,subprocess.SubprocessError):
            return None
