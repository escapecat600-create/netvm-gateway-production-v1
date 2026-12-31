"""Passive Alpine radio events, collected only during the pinned SSH operation."""
from contextlib import contextmanager
import re
import shlex
import subprocess
import threading


def parse_event(line):
    """Untrusted iw text never reaches the terminal or journal. Return fixed labels only."""
    match = re.fullmatch(rb'(?:[0-9]+\.[0-9]+: )?wlan0(?: \(phy #[0-9]+\))?: ([^\r\n]+)\n?',line)
    if not match:
        return None
    body = match[1]
    timeout = re.match(rb'(auth|assoc)(?::)? timed out\b',body)
    if timeout:
        return timeout[1].decode()+' timed out'
    status = re.match(rb'(auth|assoc|deauth|disassoc|disconnected|failed to connect)\b'
                      rb'.*?\b(status|reason):? ([0-9]{1,5})(?=[: ]|$)',body)
    if status:
        code = int(status[3])
        if code <= 65535:
            return f'{status[1].decode()} {status[2].decode()}={code}'
        return None
    for event in ('connected','disconnected','failed to connect','scan finished','scan aborted'):
        if re.match(event.encode()+rb'\b',body):
            return event
    return None


# No guest install or extra doas permission. Stdin is an empty control pipe.
# Stop on EOF from SSH, even if the caller died. Also bound the remote lifetime.
_WATCH = r"""
import os, select, subprocess, sys, time
from pathlib import Path
wlan = Path('/sys/class/net/wlan0')
def power():
    mode = 'unknown'
    try:
        res = subprocess.run(['iw','dev','wlan0','get','power_save'],capture_output=True,timeout=2,
                             env=dict(os.environ,LC_ALL='C'))
        if res.returncode==0 and res.stdout.strip() in (b'Power save: on', b'Power save: off'):
            mode = res.stdout.split()[-1].decode()
    except subprocess.TimeoutExpired:
        mode = 'timeout'
    except OSError:
        mode = 'unavailable'
    fields = ['unknown']*3
    speed = 'unknown'
    try:
        interface = (wlan/'device').resolve(strict=True)
        device = interface.parent
        if (device/'idVendor').is_file():
            for i,key in enumerate(('control','runtime_status','runtime_suspended_time')):
                fields[i] = (device/'power'/key).read_text().strip()
            with open('/etc/netvm-adapter','rb') as profile:
                expected = profile.readline(128).strip()
            if expected.startswith(b'usb:v') and (interface/'modalias').read_bytes().strip()==expected:
                value = (device/'speed').read_bytes().strip()
                if value in (b'1.5',b'12',b'480',b'5000',b'10000',b'20000'):
                    speed = value.decode()
    except (OSError,RuntimeError):
        pass
    return (mode,*fields,speed)

deadline = time.monotonic()+270
last = None
initial_power = None
proc = None
try:
    while time.monotonic() < deadline:
        present = (wlan/'phy80211').exists()
        try:
            carrier = (wlan/'carrier').read_text().strip() if present else 'unknown'
        except OSError:
            carrier = 'unknown'
        state = (int(present),carrier,int(Path('/run/netvm-lease').exists()))
        if state != last:
            print('STATE',*state)
            last = state
        if present and proc is None:
            proc = subprocess.Popen(['iw','event','-t'],stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE,env=dict(os.environ,LC_ALL='C'))
            time.sleep(0.08)
            if proc.poll() is not None:
                sys.exit(2)
            initial_power = power()
            print('POWER',*initial_power)
            print('READY')
        readers = [0,proc.stdout] if proc else [0]
        ready = select.select(readers,[],[],0.25)[0]
        if proc and proc.stdout in ready:
            data = os.read(proc.stdout.fileno(),8192)
            if not data:
                sys.exit(2)
            sys.stdout.buffer.write(data)
        if 0 in ready:
            if present and proc:
                final_power = power()
                if final_power!=initial_power:
                    print('POWER',*final_power)
            break
    else:
        sys.exit(3)
finally:
    if proc:
        proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
"""
COMMAND = 'exec python3 -I -u -c '+shlex.quote(_WATCH)


def _read(stream, ready):
    scans = events = 0
    last_radio = None
    try:
        while line := stream.readline(4096):
            if not line.endswith(b'\n'):
                # Never parse the tail of an overlong, possibly sensitive line.
                while line and not line.endswith(b'\n'):
                    line = stream.readline(4096)
                continue
            if line == b'READY\n':
                print('[WIFI] wlan0 Сбор событий iw начат.',flush=True)
                ready.set()
                continue
            state = re.fullmatch(rb'STATE ([01]) ([01]|unknown) ([01])\n',line)
            power = re.fullmatch(rb'POWER (on|off|unknown|timeout|unavailable) (on|auto|unknown) '
                                 rb'(active|suspended|suspending|resuming|unsupported|error|unknown) '
                                 rb'([0-9]{1,19}|unknown) (1\.5|12|480|5000|10000|20000|unknown)\n',line)
            if power:
                event = 'power_save={} usb_control={} usb_state={} suspended_ms={} usb_speed_mbps={}'.format(
                    *(s.decode() for s in power.groups()))
            elif state:
                event = 'present={} carrier={} lease={}'.format(*(s.decode() for s in state.groups()))
                if state[1]==b'0':
                    ready.set()  # The main connection must still wait for the adapter.
            else:
                event = parse_event(line)
            if event == 'scan finished':
                scans += 1
            elif event:
                if not state and not power and event!='scan aborted':
                    last_radio = event
                events += 1
                if events<=64:
                    print(f'[WIFI] wlan0 {event}',flush=True)
                elif events==65:
                    print('[WARN] Достигнут лимит событий Wi-Fi для этого запроса.',flush=True)
    except OSError as error:
        print(f'[WARN] Ошибка чтения событий Wi-Fi (errno={error.errno}).',flush=True)
    finally:
        ready.set()
        last = f' last={last_radio}' if last_radio else ''
        print(f'[WIFI] wlan0 events={events} scans={scans}{last}',flush=True)


@contextmanager
def observe_wifi(ssh, address):
    """One bounded observer across all retries. Never retry a Wi-Fi change here."""
    try:
        proc = subprocess.Popen([*ssh,'-T',address,COMMAND],stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    except OSError as error:
        print(f'[WARN] Не запущен сбор событий Wi-Fi (errno={error.errno}).',flush=True)
        yield
        return
    ready = threading.Event()
    reader = threading.Thread(target=_read,args=(proc.stdout,ready),daemon=True)
    try:
        reader.start()
        if not ready.wait(4):
            print('[WARN] Начало наблюдения Wi-Fi не подтверждено. Первые события могут отсутствовать.',flush=True)
        yield
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            print('[WARN] Таймаут остановки наблюдения Wi-Fi.',flush=True)
        if reader.ident is not None:
            reader.join(timeout=1)
        if reader.is_alive():
            print('[WARN] Чтение событий Wi-Fi не завершилось.',flush=True)
        else:
            proc.stdout.close()
        if proc.returncode:
            print(f'[WARN] Сбор событий Wi-Fi прерван, код {proc.returncode}.',flush=True)
