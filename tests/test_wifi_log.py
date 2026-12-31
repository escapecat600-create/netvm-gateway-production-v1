"""No real network access. The fake ssh and iw exercise the production log pipeline."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import wifi_events
import run_log


class Events(unittest.TestCase):
    def setUp(self):
        self.home=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ssh=self.home/'ssh'
        self.ssh.write_text("""#!/bin/sh
set -eu
test "$1" = -T
test "$2" = guest
exec /bin/sh -c "$3"
""")
        self.ssh.chmod(0o700)

    def test_guest_observer_stops_with_control_pipe_and_keeps_body_error(self):
        device=self.home/'radio'
        device.mkdir()
        (device/'phy80211').touch()
        (device/'carrier').write_text('0')
        usb=self.home/'usb'
        (usb/'interface').mkdir(parents=True)
        (device/'device').symlink_to(usb/'interface')
        alias='usb:v1234pABCDd0200dc00dsc00dp00icFFiscFFipFFin00'
        (self.home/'manifest').write_text(alias+'\ndriver\n')
        (usb/'interface'/'modalias').write_text(alias+'\n')
        (usb/'idVendor').write_text('1234')
        (usb/'speed').write_text('480')
        (usb/'power').mkdir()
        for key,value in [('control','on'),('runtime_status','active'),('runtime_suspended_time','0')]:
            (usb/'power'/key).write_text(value)
        binary=self.home/'iw'
        binary.write_text("""#!/bin/sh
set -eu
if test "$*" = "dev wlan0 get power_save"; then echo 'Power save: off'; exit 0; fi
test "$*" = "event -t"
echo '1700000000.100001: wlan0 (phy #0): auth 01:23:45:67:89:ab -> 02:23:45:67:89:ab, status: 0: Successful'
echo '1700000000.411123: wlan0 (phy #0): assoc: timed out'
echo '1700000000.567891: wlan0 (phy #0): scan finished: private-name'
echo 'unknown event password=private-value' >&2
exec sleep 12
""")
        binary.chmod(0o700)
        control=(wifi_events.COMMAND.replace('/sys/class/net/wlan0',str(device))
                 .replace('/run/netvm-lease',str(self.home/'lease'))
                 .replace('/etc/netvm-adapter',str(self.home/'manifest')))
        output=StringIO()
        with patch.dict(os.environ,PATH=str(self.home)+':'+os.environ['PATH']), \
             patch.object(wifi_events,'COMMAND',control),redirect_stdout(output),self.assertRaisesRegex(ValueError,'real error'):
            with wifi_events.observe_wifi([str(self.ssh)],'guest'):
                (usb/'speed').write_text('5000')
                raise ValueError('real error')
        log=output.getvalue()
        self.assertIn('present=1 carrier=0 lease=0',log)
        self.assertIn('power_save=off usb_control=on usb_state=active suspended_ms=0',log)
        self.assertIn('usb_speed_mbps=480',log)
        self.assertIn('usb_speed_mbps=5000',log)
        self.assertNotIn(alias,log)
        self.assertIn('auth status=0',log)
        self.assertIn('scans=1 last=assoc timed out',log)
        for hidden in ('private','[WARN]','01:23'):
            self.assertNotIn(hidden,log)

    def test_monitor_failure_is_visible_and_does_not_repeat_or_block_wifi(self):
        for command in (['/nonexistent/netvm-ssh'],['/bin/false']):
            with self.subTest(command=command), redirect_stdout(StringIO()) as events:
                with wifi_events.observe_wifi(command,'guest'):
                    print('request reached')
            self.assertIn('[WARN]',events.getvalue())
            self.assertEqual(events.getvalue().count('request reached'),1)

    def test_limit_no_leak_or_line_tail_injection(self):
        data=(b'x'*4096+b'wlan0 (phy #0): assoc: timed out\n'
              +b'POWER on auto active 0 private-name\n'
              +b'wlan0 (phy #0): disconnected reason 4: private-name\n'*90
              +b'unknown untrusted input\n')
        with redirect_stdout(StringIO()) as events:
            wifi_events._read(BytesIO(data),threading.Event())
        out=events.getvalue()
        self.assertEqual(out.count('[WIFI] wlan0 disconnected reason=4'),64)
        self.assertIn('[WARN]',out)
        self.assertNotIn('private',out)
        self.assertNotIn('assoc timed out',out)
        self.assertIn('last=disconnected reason=4',out)

    def test_logged_wifi_request_and_summary_share_one_journal(self):
        # The real logger invokes a throwaway launcher. Only the test helper gets the request.
        scripts=self.home/'scripts'
        scripts.mkdir()
        logger=(ROOT/'scripts/run_log.py').read_text().replace('return snapshot(log,phase)','return [], []')
        (scripts/'run_log.py').write_text(logger)
        script=self.home/'install.sh'
        script.write_text('exec python3 -B "'+str(self.home/'request.py')+'"\n')
        (self.home/'request.py').write_text(f"""
import sys
sys.path.insert(0,{str(ROOT/'scripts')!r})
import ssh_access as access
access.endpoint.deployed=lambda:access.endpoint.LEGACY
access.identity=lambda name:name
access.pinned=lambda name,address:(name,None,'known')
access.configure=lambda *args:None
try:
    access.main(['wifi'],options={{'wifi':{{'ssid':'private-name','password':'private-value'}}}})
except ValueError as error:
    sys.exit(f'[FAIL] {{error}}')
""")
        self.ssh.write_text("""#!/bin/sh
set -eu
test "$1" = -F
test "$3" = -T
case "$5" in
    "doas -n /usr/local/sbin/netvm-wifi")
        grep -q private-value
        echo 'Wi-Fi association not confirmed' >&2
        exit 1 ;;
    "exec python3 "*)
        echo 'STATE 1 0 0'
        echo 'POWER off on active 0 480'
        echo READY
        echo 'wlan0 (phy #0): auth 01:23:45:67:89:ab -> 02:23:45:67:89:ab, status: 0: Successful'
        echo 'wlan0 (phy #0): assoc: timed out'
        echo 'wlan0 (phy #0): scan finished: private-name'
        echo 'private-value' >&2
        if read -r line; then exit 19; fi ;;
    *) exit 20 ;;
esac
""")
        result=subprocess.run([sys.executable,'-I','-B',str(scripts/'run_log.py'),str(script),'--wifi'],
            env=dict(os.environ,PATH=str(self.home)+':'+os.environ['PATH']),capture_output=True,timeout=12,text=True)
        self.assertEqual(result.returncode,1)
        logs=self.home/'build/logs'
        self.assertEqual(len([p for p in logs.glob('*.log') if not p.is_symlink()]),1)
        text=(logs/'last-failed.log').read_text()
        self.assertIn('usb_speed_mbps=480',text)
        with patch.object(run_log,'LOGS',logs),redirect_stdout(StringIO()) as summary:
            self.assertEqual(run_log.show_logs(['--failed']),0)
        for message in (text,summary.getvalue()):
            for term in ('auth status=0','assoc timed out','mode=apply ssh_rc=1','END rc=1'):
                self.assertIn(term,message)
        for secret in ('01:23:45:67:89:ab','private-name','private-value'):
            self.assertNotIn(secret,text+summary.getvalue()+result.stdout+result.stderr)
