"""Offline failpoint tests for the real parallel_route lifecycle.

Run the same suite for each registered gateway, using its role as the test ID.
The model owns one additional gateway. A foreign UUID, an external command
or a real socket fails the test. Each mutation has a separate acknowledgement:
a lost reply can leave the mutation applied. The tests specify desired outcomes.
"""
from collections import Counter, deque
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import parallel_route as route


SSH = ['ssh', '-F', 'fixture.conf', '10.137.1.1']
OFF = (False, False, False, 'absent')
ON = (True, True, True, 'committed')


class Fault(RuntimeError):
    """Stop at a named point, including after a simulated state change."""


class Isolated(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = self.enterContext(redirect_stdout(StringIO()))
        self.err = self.enterContext(redirect_stderr(StringIO()))
        for obj, name in ((subprocess, 'Popen'), (os, 'system'), (socket, 'socket'),
                          (route.lan, 'virsh'), (route.lan, 'run')):
            self.enterContext(patch.object(obj, name, side_effect=AssertionError(
                f'Unexpected external operation via {name}')))

    def bind(self, module, name, value):
        self.enterContext(patch.object(module, name, value))


class Gateway(Isolated):
    node: route.profiles.Gateway

    def setUp(self):
        super().setUp()
        p = self.node
        uid = 'de7e2a35-914c-4939-a19d-f99b87583851'
        self.profile = dict(p.metadata(), uuid=uid, ip='10.137.0.35', port=23456,
                            token='a' * 32, primary='primary', admin='fixture')
        self.ep = p.pair(self.profile)
        self.peers = dict(net_uuid='de7e2a35-914c-4939-a19d-f99b87583852',
                          primary_uuid='de7e2a35-914c-4939-a19d-f99b87583853',
                          wan_peer=p.mac(uid, 'alpine'))
        self.binding = dict(self.peers, inode='42', receipt='b' * 64)
        self.bridge, self.nic, self.live, self.acl = OFF
        self.events, self.hooks, self.counts = [], {}, Counter()
        self.responses = deque()
        self.now = 0
        self.busy = None
        self.bind(route, 'time', SimpleNamespace(monotonic=lambda: self.now, sleep=self.sleep))
        self.bind(p, 'CONFIGURED', self.tmp / 'configured.json')
        self.bind(p, 'load', lambda **kw: self.profile)
        self.bind(p, 'binding', lambda profile: self.binding)
        self.bind(route.disk, 'machine', lambda *args: self.peers)
        self.bind(route.disk, 'provision', self.stub('provision', self.binding))
        self.bind(route.disk, 'verify', self.stub('verify_disk', self.binding))
        self.bind(route, 'check_primary', self.stub('check_primary', 'fixture'))
        self.bind(route, 'primary_ssh', self.stub('primary_ssh', (
            self.peers['primary_uuid'], self.peers['net_uuid'], SSH)))
        self.bind(route.lan, 'routes', lambda: {})
        self.bind(route.endpoint, 'deployed', lambda: route.endpoint.Endpoint('10.137.0.44', 3080))
        for name in ('check_free', 'check_helper', 'snapshot', 'routes_ok', 'primary_check', 'check_link'):
            self.bind(route, name, self.stub(name))
        self.bind(route, 'gateway_ssh', self.stub('login', [*SSH[:-1], self.ep.ip]))
        self.bind(route.access, 'output', self.diagnostic)
        self.bind(route.parallel_service, 'prepare', self.stub('prepare'))
        service = SimpleNamespace(apply=self.stub('configure'))
        self.bind(route.parallel_service, 'resolve', lambda node: service)
        self.bind(route.alpine, 'available', self.stub('helper', True))
        self.bind(subprocess, 'run', self.alpine_call)
        self.bind(route.runtime, 'verify_filters', self.stub('filters'))
        self.bind(route.runtime, 'present', lambda profile: self.live)
        self.bind(route.runtime, 'linked', lambda profile: self.bridge)
        self.bind(route.runtime, 'attached', lambda profile, net: self.nic)
        for action, field, value in (('ensure_link', 'bridge', True), ('attach', 'nic', True),
                                     ('create', 'live', True), ('shutdown', 'live', False),
                                     ('detach', 'nic', False), ('remove_link', 'bridge', False)):
            self.bind(route.runtime, action, self.mutation(action, field, value))
        self.bind(route.transition, 'check_proxy_route', self.stub('proxy_route'))
        self.bind(route.socks_auth, 'load', lambda ep: None)
        self.bind(route.transition, 'curl_via_socks', self.curl)

    def sleep(self, seconds):
        self.now += seconds
        self.assertLess(self.now, 240, 'retry loop exceeded simulated time budget')

    @property
    def state(self):
        return self.bridge, self.nic, self.live, self.acl

    def step(self, name):
        self.counts[name] += 1
        self.events.append(name)
        self.assertLess(len(self.events), 500, 'unbounded retry loop')
        hook = self.hooks.pop(name, None)
        if hook is not None:
            hook()

    def fail_once(self, name, error=None):
        def fail():
            raise error if error is not None else Fault(name)
        self.hooks[name] = fail

    def stub(self, name, result=None):
        def call(*args, **kwargs):
            self.step(name)
            return result
        return call

    def mutation(self, action, field, value):
        def call(profile, *args, acquired=None):
            self.assertEqual(profile, self.profile, 'mutation targeted another guest')
            self.step(action)
            if action == 'attach':
                self.assertEqual(args, (self.peers['net_uuid'],))
                self.assertTrue(self.bridge)
            elif action == 'create':
                self.assertTrue(self.nic)
                self.assertEqual(args, (self.binding,))
            elif action == 'detach':
                self.assertEqual(args, (self.peers['net_uuid'],))
                self.assertFalse(self.live, 'detach before ACPI acknowledgement')
            elif action == 'remove_link':
                self.assertFalse(self.nic or self.live, 'tearing down an occupied bridge')
            setattr(self, field, value)
            if acquired:
                acquired()
            self.step(action + '_ack')
            return 'vnet3' if action == 'create' else None
        return call

    def alpine_call(self, cmd, **kwargs):
        self.assertEqual(cmd, [*SSH, '/usr/bin/doas -n ' + route.alpine.HELPER])
        action, token, mac = kwargs['input'].decode('ascii').split()
        self.assertEqual((token, mac), (self.profile['token'], self.peers['wan_peer']))
        name = 'check_' + self.acl if action == 'check' else action
        self.step(name)
        if name == self.busy:
            self.busy = None
            return subprocess.CompletedProcess(cmd, 1, b'', b'NETVM_PARALLEL_ERROR busy\n')
        if action == 'enable':
            self.assertTrue(self.live and self.nic)
            self.assertIn('login', self.events)
            self.acl = 'pending'
        elif action == 'commit':
            self.assertEqual(self.acl, 'pending')
            self.assertIn('curl', self.events, 'commit before testing the candidate')
            self.assertIn('primary_check', self.events[self.events.index('curl'):])
            self.acl = 'committed'
        elif action == 'disable':
            self.assertFalse(self.live, 'removed Alpine policy before guest shutdown')
            self.acl = 'absent'
        self.step(name + '_ack')
        line = f'NETVM_PARALLEL_OK {action} {self.acl}\n'.encode('ascii')
        return subprocess.CompletedProcess(cmd, 0, line, b'')

    def curl(self, ep, url, credentials):
        self.assertEqual(ep, self.ep, 'retry used another proxy')
        self.assertIn(self.acl, ('pending', 'committed'))
        self.assertTrue(self.live and self.nic and self.bridge)
        self.step('curl')
        result = self.responses.popleft() if self.responses else 0
        if isinstance(result, str):
            return result
        if result:
            raise subprocess.CalledProcessError(result, ('curl', '--proxy', ep.uri, url))
        prefix = 'ip=' if 'cloudflare' in url else ''
        return f'{prefix}1.1.1.1\n200 10.137.0.2 {ep.ip} {ep.port}'

    def diagnostic(self, *args, **kwargs):
        self.assertEqual(list(args[:-1]), [*SSH[:-1], self.ep.ip])
        self.assertEqual(args[-1], route.parallel_platform.resolve(self.node.node).dns_diagnostic)
        self.assertEqual(kwargs, {'timeout': 12})
        self.step('diagnostic')
        return ''

    def installed(self, running=False):
        route.write_json(self.node.CONFIGURED, self.binding, replace=False)
        if running:
            self.bridge, self.nic, self.live, self.acl = ON

    def launch(self, action='start'):
        route.launch(action, self.tmp, self.profile, self.peers, SSH, {}, running=self.live)

    def execute(self, action):
        route.execute(action, self.tmp, self.profile, None)

    def assert_recovers(self, *codes):
        self.installed()
        self.responses.extend(codes)
        try:
            self.launch()
        except subprocess.SubprocessError as error:
            self.fail(f'transient error prevented readiness after {self.counts["curl"]} requests: {error}')
        self.assertEqual(self.state, ON)
        self.assertFalse(self.responses, 'first successful HTTPS response never consumed')
        self.assertGreater(self.now, 0, 'back-to-back probes cannot wait for the interface')
        self.assertNotIn('shutdown', self.events)
        self.assertNotIn('configure', self.events)


class Lifecycle:
    def test_setup_and_repeat_without_reconfiguration(self):
        self.launch()
        self.assertEqual(self.state, ON)
        self.execute('stop')
        self.assertEqual(self.state, OFF)
        self.launch()
        self.assertEqual(self.state, ON)
        self.assertEqual(self.counts['configure'], 1)
        self.assertEqual(self.counts['commit'], 2)

    def test_bad_disk_registration_stops_before_creating_link(self):
        route.write_json(self.node.CONFIGURED, dict(self.binding, inode='431'))
        with self.assertRaises(ValueError):
            self.launch()
        self.assertEqual(self.state, OFF)
        self.assertNotIn('ensure_link', self.events)

    def test_no_disk_space_for_configuration_receipt(self):
        self.bind(route, 'write_json', self.stub('publish'))
        self.fail_once('publish', OSError('disk full'))
        with self.assertRaisesRegex(OSError, 'disk full'):
            self.launch()
        self.assertEqual(self.state, OFF)
        self.assertFalse(self.node.CONFIGURED.exists())

    def test_partial_cleanup_reports_both_failures_and_stop_recovers(self):
        self.fail_once('configure')
        self.fail_once('shutdown')
        with self.assertRaisesRegex(Fault, 'configure'):
            self.launch()
        self.assertIn('shutdown', self.err.getvalue())
        self.assertIn(f'stop --node {self.node.NAME}', self.err.getvalue())
        self.assertEqual(self.state, (True, True, True, 'pending'))
        self.execute('stop')
        self.assertEqual(self.state, OFF)

    def test_closed_log_pipe_cannot_prevent_rollback(self):
        self.fail_once('configure')
        with patch.object(sys, 'stderr', SimpleNamespace(write=self.closed_pipe)):
            try:
                self.launch()
            except (Fault, BrokenPipeError) as error:
                self.assertEqual(self.state, OFF, 'loss of the error stream skipped cleanup')
                self.assertIsInstance(error, Fault, 'lost the original failure')
            else:
                self.fail('unexpected success after configuration failure')

    @staticmethod
    def closed_pipe(_text):
        raise BrokenPipeError('lost journal reader')

    def test_busy_during_policy_check_must_not_tear_down_verified_proxy(self):
        self.busy = 'check_pending'
        try:
            self.launch()
        except ValueError as error:
            self.fail(f'one transient busy after HTTPS aborted startup, remaining {self.state}: {error}')
        self.assertEqual(self.state, ON)
        self.assertNotIn('shutdown', self.events)

    def test_preflight_stale_policy_can_be_reconciled_by_stop(self):
        self.acl = 'committed'
        with self.assertRaises(ValueError):
            self.launch()
        self.assertNotIn('create', self.events)
        self.execute('stop')
        self.assertEqual(self.state, OFF, 'stop reported success while the orphan policy survived')

    def test_postcommit_external_route_change_must_not_report_success(self):
        def after_check():
            def at_boundary():
                self.fail_once('routes_ok')
            self.hooks['routes_ok'] = at_boundary
        self.hooks['check_committed_ack'] = after_check
        with self.assertRaisesRegex(Fault, 'routes_ok'):
            self.execute('start')
        self.assertNotIn('[OK] Проверены HTTPS', self.out.getvalue(),
                         f'premature success before final validation, remaining {self.state}')

    def test_stop_with_no_internet_does_not_probe_any_proxy(self):
        self.installed(running=True)
        self.fail_once('primary_check')
        self.fail_once('curl')
        self.execute('stop')
        self.execute('stop')
        self.assertEqual(self.state, OFF)
        self.assertEqual(self.counts['shutdown'], 1)
        self.assertEqual(self.counts['disable'], 1)

    def test_lost_ssh_to_alpine_before_stop_keeps_guest_running(self):
        self.installed(running=True)
        self.fail_once('check_helper')
        with self.assertRaisesRegex(Fault, 'check_helper'):
            self.execute('stop')
        self.assertEqual(self.state, ON)
        self.assertNotIn('shutdown', self.events)

    def test_own_disk_and_policy_without_touching_sibling(self):
        siblings = [p for p in route.profiles.NODES.values() if p is not self.node]
        for sibling in siblings:
            self.bind(sibling, 'CONFIGURED', self.tmp / (sibling.NAME + '.json'))
            sibling.CONFIGURED.write_text(sibling.NAME)
        self.launch()
        self.assertEqual(self.state, ON)
        self.execute('stop')
        self.assertEqual(self.state, OFF)
        for sibling in siblings:
            self.assertEqual(sibling.CONFIGURED.read_text(), sibling.NAME)

    def test_cold_restart_tolerates_brief_dns_failure(self):
        self.installed()
        self.responses.extend([97, 97, 97, 97, 0])
        self.launch()
        self.assertEqual(self.state, ON)
        self.assertEqual(self.counts['curl'], 5)
        self.assertEqual(self.counts['diagnostic'], int(bool(self.platform.dns_diagnostic)))


def start_failure(stage):
    def test(self):
        self.fail_once(stage)
        with self.assertRaisesRegex(Fault, stage):
            self.launch()
        self.assertEqual(self.state, OFF, f'left partial state after {stage}')
        self.assertFalse(self.node.CONFIGURED.exists())
        self.assertNotIn('[OK] Проверены HTTPS', self.out.getvalue())
    return test


def stop_failure(stage):
    def test(self):
        self.installed(running=True)
        self.fail_once(stage)
        with self.assertRaisesRegex(Fault, stage):
            self.execute('stop')
        self.assertNotIn('[OK]', self.out.getvalue().splitlines()[-1] if self.out.getvalue() else '')
        self.execute('stop')
        self.assertEqual(self.state, OFF, f'stop did not converge after {stage}')
        self.assertTrue(self.node.CONFIGURED.exists())
    return test


for _stage in ('check_free', 'provision', 'prepare', 'snapshot', 'routes_ok', 'ensure_link',
               'ensure_link_ack', 'check_link', 'attach', 'attach_ack', 'preflight',
               'create', 'create_ack', 'login', 'enable', 'enable_ack', 'configure', 'filters',
               'proxy_route', 'curl', 'primary_check', 'check_pending', 'commit', 'commit_ack',
               'check_committed'):
    setattr(Lifecycle, 'test_start_failure_' + _stage, start_failure(_stage))
for _stage in ('shutdown', 'shutdown_ack', 'disable', 'disable_ack', 'detach', 'detach_ack',
               'remove_link', 'remove_link_ack'):
    setattr(Lifecycle, 'test_stop_recover_' + _stage, stop_failure(_stage))
del _stage


class Readiness:
    def test_dns_delayed_then_ready(self):
        self.assert_recovers(97, 97, 0)
        self.assertEqual(self.counts['diagnostic'], int(bool(self.platform.dns_diagnostic)))

    def test_late_listener_after_ssh(self):
        self.assert_recovers(7, 7, 0)

    def test_transient_handshake_followed_by_timeout(self):
        self.assert_recovers(97, 28, 0)

    def test_tls_failure_not_reclassified_by_fallback(self):
        self.installed()
        self.responses.extend([60, 97, 0])
        with self.assertRaises(subprocess.CalledProcessError,
                               msg='a certificate failure was retried as a temporary handshake issue'):
            self.launch()
        self.assertEqual(self.state, OFF)
        self.assertEqual(self.now, 0)

    def test_all_handshakes_fail_with_finite_budget(self):
        self.installed()
        self.responses.extend([97] * 100)
        with self.assertRaises(subprocess.CalledProcessError):
            self.launch()
        self.assertGreater(self.counts['curl'], 2)
        self.assertLessEqual(self.counts['curl'], 18)
        self.assertLessEqual(self.now, 35)
        self.assertNotIn('commit', self.events)
        self.assertEqual(self.state, OFF)

    def test_response_from_different_proxy_fails_closed(self):
        self.installed()
        self.responses.append('ip=1.1.1.1\n200 10.137.0.2 10.137.0.36 23456')
        with self.assertRaises(ValueError):
            self.launch()
        self.assertEqual(self.counts['curl'], 1)
        self.assertEqual(self.state, OFF)

    def test_nonpublic_https_body_never_accepted(self):
        self.installed()
        self.responses.append(f'ip=127.0.0.1\n200 10.137.0.2 {self.ep.ip} {self.ep.port}')
        with self.assertRaises(ValueError):
            self.launch()
        self.assertEqual(self.state, OFF)

    def test_live_status_failure_is_read_only(self):
        self.installed(running=True)
        self.responses.extend([97, 97, 0])
        with self.assertRaises(subprocess.CalledProcessError):
            self.launch('status')
        self.assertEqual(self.state, ON)
        self.assertEqual(self.counts['curl'], 2)
        for event in ('snapshot', 'configure', 'commit', 'shutdown', 'disable'):
            self.assertNotIn(event, self.events)

    def test_live_reconfigure_failure_preserves_guest_and_current_attachment(self):
        self.installed(running=True)
        self.fail_once('configure')
        with self.assertRaisesRegex(Fault, 'configure'):
            self.launch('configure')
        self.assertEqual(self.state, ON)
        self.assertNotIn('shutdown', self.events)

    def test_sudo_failure_is_not_guest_arp_delay(self):
        self.bind(route.shutil, 'which', lambda _: '/usr/bin/arping')
        refusal = subprocess.CompletedProcess(['sudo', 'arping'], 1, '', 'sudo: a password is required')
        self.bind(subprocess, 'run', lambda *args, **kw: refusal)
        with self.assertRaises(ValueError) as failure:
            route.guest.arp_probe(self.node.mac(self.profile['uuid'], 'lan'), self.ep.ip)
        self.assertNotIsInstance(failure.exception, route.guest.NotReady,
                                 'sudo refusal misclassified as ARP timeout, startup will poll for 180s')


class DNSAdapter:
    def test_ssh_diagnostic_timeout_does_not_cancel_https(self):
        self.fail_once('diagnostic', subprocess.TimeoutExpired(['ssh'], 12))
        self.assert_recovers(97, 97, 0)
        self.assertEqual(self.counts['diagnostic'], 1)
        self.assertIn(f'[DNS] {self.node.NAME}. Истекло время диагностики DNS по SSH.', self.out.getvalue())


class Signals:
    def interruption(self, sig, stage, *, repeat=False):
        # The child uses the CLI's actual handler setup. Parsing --help returns
        # before any environment checks. Only the child can receive the signal.
        marker = self.tmp / 'child-state'
        pid = os.fork()
        if pid == 0:
            try:
                signal.signal(signal.SIGALRM, signal.SIG_DFL)
                signal.alarm(5)
                signal.signal(signal.SIGHUP, signal.SIG_DFL)
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                signal.signal(signal.SIGINT, signal.default_int_handler)
                sys.argv = ['parallel_route.py', '--help']
                try:
                    runpy.run_path(route.__file__, run_name='__main__')
                except SystemExit as exc:
                    if exc.code != 0:
                        os._exit(10)
                def deliver():
                    marker.write_text('interrupt')
                    signal.raise_signal(sig)
                self.hooks[stage] = deliver
                if repeat:
                    self.hooks['shutdown'] = deliver
                try:
                    self.launch()
                # Judge the resulting state even if the transport has wrapped
                # the interruption as a protocol error.
                except (KeyboardInterrupt, InterruptedError, ValueError):
                    if marker.exists() and self.state == OFF and self.counts['shutdown'] == 1:
                        marker.write_text('clean')
                        os._exit(0)
                marker.write_text(repr(self.state))
                os._exit(11)
            except BaseException as exc:
                marker.write_text(f'{type(exc).__name__} {exc}')
                os._exit(12)
        _, status = os.waitpid(pid, 0)
        state = marker.read_text() if marker.exists() else 'did not reach failpoint'
        self.assertEqual((os.waitstatus_to_exitcode(status), state), (0, 'clean'),
                         f'{sig.name} at {stage} must clean up owned resources')

    def test_sigterm_before_login(self):
        self.interruption(signal.SIGTERM, 'login')

    def test_sigint_with_temporary_permission(self):
        self.interruption(signal.SIGINT, 'configure')

    def test_forwarded_duplicate_interrupt_during_rollback(self):
        self.interruption(signal.SIGINT, 'configure', repeat=True)

    def test_sigterm_after_commit_before_reply(self):
        self.interruption(signal.SIGTERM, 'commit_ack')

    def test_hangup_during_guest_boot(self):
        self.interruption(signal.SIGHUP, 'login')

    def test_hangup_after_commit_before_reply(self):
        self.interruption(signal.SIGHUP, 'commit_ack')


class Recovery:
    """Use the production journal in a private directory with the VM model."""
    def setUp(self):
        super().setUp()
        self.bind(self.node, 'DIRECTORY', self.tmp)
        self.bind(route.journal, 'boot_tag', lambda: 'a' * 12)
        self.receipt = self.tmp / 'operation.json'

    def operation(self, action):
        with route.journal.operation(self.node, self.profile, action):
            self.execute(action)

    def recover(self, stage):
        data = self.receipt.read_text()
        self.assertNotIn(self.profile['token'], data)
        self.assertEqual(json.loads(data)['stage'], stage)
        for action in ('status', 'start'):
            with self.assertRaisesRegex(ValueError, 'stop'):
                self.operation(action)
        self.operation('stop')
        self.assertEqual(self.state, OFF)
        self.assertFalse(self.receipt.exists())
        self.operation('stop')
        self.assertEqual(self.state, OFF)

    def abrupt_exit(self, step, stage, expected):
        # A simulated hypervisor persists independently of the launcher. Save
        # its state in the child and restore only the external state afterward.
        external = self.tmp / 'libvirt.json'
        pid = os.fork()
        if pid == 0:
            try:
                signal.signal(signal.SIGALRM, signal.SIG_DFL)
                signal.alarm(5)
                def stop_now():
                    external.write_text(json.dumps(self.state))
                    os._exit(79)
                self.hooks[step] = stop_now
                self.operation('start')
            finally:
                os._exit(80)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 79)
        self.bridge, self.nic, self.live, self.acl = json.loads(external.read_text())
        self.assertEqual(self.state, expected)
        self.recover(stage)

    def test_terminal_lost_before_gateway_ssh(self):
        self.abrupt_exit('login', 'create-done', (True, True, True, 'absent'))

    def test_launcher_lost_while_lease_pending(self):
        self.abrupt_exit('configure', 'configure', (True, True, True, 'pending'))

    def test_launcher_lost_after_commit_before_receipt(self):
        self.abrupt_exit('commit_ack', 'commit', ON)

    def lost_reply(self, command, stage, expected):
        # Submission took effect but libvirt never returned its result.
        def timeout(profile, *args, **kwargs):
            self.mutation(command, {'ensure_link':'bridge', 'attach':'nic', 'create':'live'}[command],
                          True)(profile, *args)
            raise subprocess.TimeoutExpired(['virsh', command], 60)
        self.bind(route.runtime, command, timeout)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.operation('start')
        self.assertEqual(self.state, expected)
        self.assertNotIn('shutdown', self.events)
        self.assertNotIn('remove_link', self.events)
        self.recover(stage)

    def test_libvirt_lost_network_reply(self):
        self.lost_reply('ensure_link', 'link', (True, False, False, 'absent'))

    def test_libvirt_lost_hotplug_reply(self):
        self.lost_reply('attach', 'attach', (True, True, False, 'absent'))

    def test_libvirt_lost_guest_create_reply(self):
        self.lost_reply('create', 'create', (True, True, True, 'absent'))

    def test_lost_stop_reply_followed_by_explicit_stop(self):
        self.installed(running=True)
        self.fail_once('disable_ack')
        with self.assertRaisesRegex(Fault, 'disable_ack'):
            self.operation('stop')
        self.assertEqual(self.state, (True, True, False, 'absent'))
        self.recover('disable')

    def test_configure_interrupted_needs_reconfigure_or_stop(self):
        self.installed(running=True)
        self.fail_once('configure')
        with self.assertRaisesRegex(Fault, 'configure'):
            self.operation('configure')
        with self.assertRaisesRegex(ValueError, 'stop'):
            self.operation('start')
        self.operation('configure')
        self.assertFalse(self.receipt.exists())
        self.assertEqual(self.state, ON)
        self.assertNotIn('shutdown', self.events)

    def test_failed_journal_writes_during_rollback_do_not_prevent_cleanup(self):
        with patch.object(route.journal, 'write_json', wraps=route.journal.write_json) as write:
            def disk_full():
                write.side_effect = OSError(28, 'no room for rollback progress')
                raise Fault('service configuration failed')
            self.hooks['configure'] = disk_full
            with self.assertRaisesRegex(Fault, 'configuration failed'):
                self.operation('start')
        self.assertEqual(self.state, OFF)
        self.assertIn('disable', self.events)
        self.recover('configure')

    def test_confirmed_rollback_allows_fresh_start(self):
        self.fail_once('check_pending')
        with self.assertRaisesRegex(Fault, 'check_pending'):
            self.operation('start')
        self.assertFalse(self.receipt.exists())
        self.assertEqual(self.state, OFF)
        self.operation('start')
        self.assertEqual(self.state, ON)
        self.assertFalse(self.receipt.exists())


class LinkAdapters:
    def test_missing_peer_stops_policy_change_before_any_write(self):
        # A stale ACL on one link must not lead to deletion of a different
        # link's rules. Reject the operation without submitting an nft batch.
        with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]), *sys.path]):
            import test_parallel_alpine_v2 as fv
        fixture = fv.Policies()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        name = self.node.NAME
        active = fixture.helpers[name]
        for peer in fixture.helpers.keys() - {name}:
            phases = {name: 'committed', peer: 'committed'}
            rules = fv.fixture(phases, fixture.helpers)
            self.assertEqual(fixture.state(name, phases).phase, 'committed')
            with patch.object(fixture.helpers[peer], 'link', side_effect=route.alpine.Refused('hotplug')), \
                    patch.object(active, 'nft', return_value=rules) as fake:
                with self.assertRaises(route.alpine.Refused):
                    active.transaction('disable', fv.TOKEN[name], fv.DEV[name])
                fake.assert_called_once_with('-a', '-y', 'list', 'ruleset')

    def test_broken_sibling_profile_cannot_authorize_unknown_hotplug(self):
        with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]), *sys.path]):
            import test_parallel_domain as dom
        profile = dict(dom.PROFILE, **self.node.metadata())
        for peer in route.profiles.NODES.values():
            if peer is self.node:
                continue
            tree = dom.alpine()
            tree.find('devices').append(dom.plugged(dom.runtime._interface(profile, 'alpine'), 'vnet2'))
            self.assertIsNotNone(dom.runtime.alpine_nic(tree, profile, dom.BIND))
            other = dict(peer.metadata(), uuid='de7e2a35-914c-4939-a19d-f99b87583857')
            tree.find('devices').append(dom.plugged(dom.runtime._interface(other, 'alpine'), 'vnet9'))
            with patch.object(peer, 'load', side_effect=FileNotFoundError('missing profile')):
                with self.assertRaises((FileNotFoundError, ValueError)):
                    dom.runtime.alpine_nic(tree, profile, dom.BIND)

    def test_competing_start_must_not_tear_down_winner(self):
        # Reuse the repository's in-memory libvirt implementation. The actual
        # ensure_link/attach/remove code now consumes the same XML as a real run.
        with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]), *sys.path]):
            import test_parallel_domain as dom
        profile = dict(dom.PROFILE, token='1' * 32, primary='primary', **self.node.metadata())
        self.bind(dom, 'p', self.node)
        self.bind(dom, 'PROFILE', profile)
        lib = dom.Runtime()
        self.addCleanup(lib.doCleanups)
        lib.setUp()
        self.bind(self.node, 'load', lambda **kw: profile)
        self.bind(self.node, 'CONFIGURED', self.tmp / 'configured.json')
        route.write_json(self.node.CONFIGURED, dom.BIND)
        self.bind(route.disk, 'provision', lambda *args: dom.BIND)
        self.bind(route, 'check_link', route.runtime.check_link)
        self.bind(route, 'policy', lambda *args: 'committed')
        for name in ('check_free', 'snapshot', 'routes_ok'):
            self.bind(route, name, lambda *args: None)
        original = route.runtime.ensure_link
        winner = []

        def other_started_first(profile, **kwargs):
            original(profile)
            route.runtime.attach(profile, dom.NET)
            route.runtime.create(profile, dom.BIND)
            self.assertTrue(route.runtime.present(profile))
            winner.extend(lib.mutations)
            return original(profile, **kwargs)

        self.bind(route.runtime, 'ensure_link', other_started_first)
        with self.assertRaises(ValueError):
            route.launch('start', self.tmp, profile, dom.BIND, SSH, {}, running=False)
        self.assertIn('create', winner)
        self.assertEqual(lib.mutations[len(winner):], [], 'rollback targeted an already-running peer')
        self.assertTrue(route.runtime.present(profile))


class Host(Isolated):
    def test_cross_checkout_guard_for_same_host(self):
        lock = self.tmp / 'host-transition.lock'
        lock.touch()
        self.bind(route.development, 'LOCK', lock)
        self.bind(route.development, 'privileged', lambda *args: None)
        self.bind(route.service_state, 'HOST_LOCK', self.tmp / 'host.lock')
        route.service_state.HOST_LOCK.touch()
        self.bind(route.service_state, 'BUILD', self.tmp / 'first')
        with route.development.development(), route.service_state.setup_lock():
            with self.assertRaises(ValueError), route.service_state.setup_lock():
                self.fail('setup_lock allowed a second writer in the same checkout')
            self.bind(route.service_state, 'BUILD', self.tmp / 'second')
            with self.assertRaises((ValueError, BlockingIOError),
                                   msg='two checkouts can both own the same host changes'):
                with route.development.development(), route.service_state.setup_lock():
                    pass


def register(node):
    """Concrete TestCase classes keep unittest IDs selectable by role."""
    role = node.node.role.replace('-', '_')
    platform = route.parallel_platform.resolve(node.node)

    def suite(name, *bases):
        if name in globals():
            raise ValueError(f'Duplicate test role {name}')
        globals()[name] = type(name, bases, dict(__module__=__name__, node=node, platform=platform))

    suite(role, Lifecycle, Readiness, Signals, Recovery, Gateway)
    suite(role + '_link', LinkAdapters, Isolated)
    if platform.dns_diagnostic:
        suite(role + '_dns', DNSAdapter, Gateway)


for _node in route.profiles.NODES.values():
    register(_node)
