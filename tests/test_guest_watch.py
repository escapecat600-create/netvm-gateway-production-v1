"""No host queries or network. Run the guest parser on synthetic data only."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import guest_watch as watch
from endpoint import Endpoint

GOOD = b'WATCH nonroot ok 10 0 1 0 2 0 0\n'


class GuestParser(unittest.TestCase):
    def test_guest_returns_only_aggregates_and_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp)/'messages'
            log.write_text('old panic:\n' + 'x\n'*195 +
                           'secret fsck\nI/O error\nkernel panic:\nlink state changed to DOWN\nsegfault\nchronyd: Could not resolve any hostnames yet\n')
            script = watch.SCRIPT.replace('EXPECTED_OS', 'FreeBSD').replace(
                'uname -s', 'echo FreeBSD').replace('ps -ax -o uid= -o comm=',
                "printf '123 3proxy\\n0 /usr/local/sbin/3proxy\\n'").replace(
                '/var/log/messages /var/log/syslog', str(log))
            def read():
                return subprocess.check_output(['/bin/sh', '-s'], input=script.encode(), timeout=3)
            self.assertEqual(read(), b'WATCH root ok 200 1 1 1 1 1 1\n')
            log.write_text('')
            self.assertEqual(read(), b'WATCH root empty 0 0 0 0 0 0 0\n')
            log.unlink()
            self.assertEqual(read(), b'WATCH root unavailable 0 0 0 0 0 0 0\n')

    def test_closed_protocol(self):
        self.assertEqual(watch._parse(GOOD, False), dict(proxy='nonroot', journal='ok', lines=10,
                         errors=dict(fsck=0, io=1, panic=0, network=2, process=0, dns=0)))
        for data in (GOOD+GOOD, GOOD+b'secret', GOOD.replace(b'10', b'201'), GOOD.replace(b'10', b'1'),
                     GOOD.replace(b'nonroot', b'na'), GOOD.replace(b'ok', b'empty'), GOOD.replace(b'10', b'0')):
            with self.subTest(data=data), self.assertRaises(ValueError):
                watch._parse(data, False)


class GuestAccess(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('live command')))
        self.state = self.enterContext(patch.object(subprocess, 'check_output', return_value=b'running\n'))
        self.ssh = self.enterContext(patch.object(subprocess, 'run', side_effect=self.run_ssh))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        pub = root/'key.pub'
        self.admin = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'x'*43
        pub.write_text(self.admin)
        pub.with_suffix('').touch(mode=0o600)
        self.enterContext(patch.object(watch.admin_key, 'public_key', return_value=pub))
        self.pin = self.enterContext(patch.object(watch.access, 'pinned', side_effect=self.pinned))
        self.route = self.enterContext(patch.object(watch.transition, 'check_proxy_route'))
        self.ep = Endpoint('192.0.2.1', 12345)
        self.target = watch.socks_log.Source(watch.nodes.PRIMARY, 'freebsd', 'socks', self.ep)
        self.resolve = self.enterContext(patch.object(watch.socks_log, 'resolve', return_value=self.target))
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))

    def pinned(self, name, ip):
        print('sensitive')
        return name, None, f'{ip} ssh-ed25519 {name}'

    def run_ssh(self, cmd, **kwargs):
        self.assertEqual(cmd[:3], ['ssh', '-T', '-F'])
        self.assertEqual(cmd[-1], '/bin/sh -s')
        self.assertTrue(kwargs['check'])
        self.assertEqual(kwargs['env']['SSH_ASKPASS_REQUIRE'], 'never')
        conf = Path(cmd[3]).read_text()
        for option in ('StrictHostKeyChecking yes', 'BatchMode yes', 'AddKeysToAgent no',
                       'UpdateHostKeys no', 'ForwardAgent no', 'PreferredAuthentications publickey'):
            self.assertIn(option, conf)
        if cmd[-2] == watch.access.NET:
            self.assertIn('ProxyJump root@'+self.ep.ip, conf)
            result = b'WATCH na unavailable 0 0 0 0 0 0 0\n'
        else:
            self.assertNotIn('ProxyJump', conf)
            result = GOOD
        return subprocess.CompletedProcess(cmd, 0, result)

    def test_primary_direct_and_uplink_uses_both_pins(self):
        self.assertEqual(watch.collect('primary')['proxy'], 'nonroot')
        self.assertEqual(watch.collect('uplink')['journal'], 'unavailable')
        self.assertEqual(self.stdout.getvalue(), '')
        self.assertEqual(self.route.call_count, 4)
        self.assertEqual(self.pin.call_count, 6)

    def test_registered_guest_pin_and_receipt(self):
        role, name = next(iter(watch.nodes.ALIASES.items()))
        target = self.target._replace(node=name, os='openbsd', uuid=name, host_key='ssh-ed25519 '+name)
        self.resolve.return_value = target
        with patch.object(watch.socks_log.profiles, 'for_node') as profile:
            profile.return_value.load.return_value = dict(uuid=name, admin=self.admin)
            self.assertEqual(watch.collect(role)['journal'], 'ok')
            self.resolve.return_value = target._replace(host_key='ssh-ed25519 foreign')
            with self.assertRaises(ValueError):
                watch.collect(role)
        self.ssh.assert_called_once()

    def test_unsafe_roles_stopped_guest_missing_pin_and_route(self):
        for role in ('--help', watch.nodes.PRIMARY, 'gateway-1000', 'guest; exit'):
            with self.assertRaises(ValueError):
                watch.collect(role)
        self.resolve.assert_not_called()
        self.state.return_value = b'shut off'
        with self.assertRaises(ValueError):
            watch.collect('primary')
        self.state.return_value = b'running'
        self.route.side_effect = ValueError('sensitive')
        with self.assertRaises(ValueError):
            watch.collect('primary')
        self.route.side_effect = None
        self.pin.side_effect = [('a', None, 'key'), ('b', None, None)]
        with self.assertRaises(ValueError):
            watch.collect('uplink')
        self.ssh.assert_not_called()

    def test_failed_or_changed_connection_is_not_a_sample(self):
        self.ssh.side_effect = subprocess.TimeoutExpired('sensitive', 20)
        with self.assertRaises(ValueError) as caught:
            watch.collect('primary')
        self.assertNotIn('sensitive', str(caught.exception))
        self.ssh.side_effect = self.run_ssh
        self.pin.side_effect = [('a', None, 'key'), ('b', None, 'key')]
        with self.assertRaises(ValueError):
            watch.collect('primary')
        self.assertEqual(self.stdout.getvalue(), '')

    def test_missing_or_locked_key_never_triggers_enrollment(self):
        private = watch.admin_key.public_key().with_suffix('')
        private.unlink()
        with patch.object(watch.admin_key, 'usable', side_effect=AssertionError('agent access')), \
             patch.object(watch.admin_key, 'prepare', side_effect=AssertionError('key setup')):
            with self.assertRaises(ValueError):
                watch.collect('primary')
            self.ssh.assert_not_called()
            private.touch(mode=0o600)
            self.ssh.side_effect = subprocess.CalledProcessError(255, 'ssh', stderr=b'sensitive')
            with patch.dict(watch.os.environ, {}, clear=True), self.assertRaises(ValueError) as failed:
                watch.collect('primary')
            self.assertNotIn('sensitive', str(failed.exception))
            self.ssh.assert_called_once()
