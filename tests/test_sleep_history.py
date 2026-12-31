"""Synthetic journal streams for the passive sleep report. Never query the host."""
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import replace
from io import StringIO
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import gateway_nodes as registry
import sleep_history as history


BOOT, NEXT = 'a'*32, 'b'*32
WHEN = 1_800_000_000
UPLINK = registry.UPLINK


def boot(uid=BOOT, index=0):
    return dict(boot_id=uid, index=index, first_entry=(WHEN-60)*10**6, last_entry=(WHEN+60)*10**6)


def row(msg, origin='kernel', *, uid=BOOT, **fields):
    transport = origin if origin in ('kernel', 'audit') else 'journal'
    if origin == 'audit':
        fields.setdefault('_AUDIT_TYPE_NAME', msg.split()[0])
    if origin in ('systemd-logind', 'systemd-machined'):
        fields.setdefault('_SYSTEMD_UNIT', f'{origin}.service')
    fields.setdefault('__MONOTONIC_TIMESTAMP', '30000000')
    return dict(MESSAGE=msg, SYSLOG_IDENTIFIER=origin, _BOOT_ID=uid, _TRANSPORT=transport,
                __REALTIME_TIMESTAMP=str(WHEN*10**6), **fields)


def cycle(operation='suspend', *, service=None, uid=BOOT, family=None):
    service = service or operation
    def systemd(msg):
        return row(msg, 'systemd-sleep', uid=uid, SLEEP=operation,
                   _SYSTEMD_UNIT=f'systemd-{service}.service', _SYSTEMD_INVOCATION_ID='c'*32)
    family = family or ('hibernate' if operation in ('hibernate', 'hybrid-sleep') else 'suspend')
    prefix = 'PM: hibernation: hibernation' if family == 'hibernate' else 'PM: suspend'
    return [
        systemd(f"Performing sleep operation '{operation}'..."),
        row(prefix+' entry'+(' (s2idle)' if family == 'suspend' else ''), uid=uid),
        row(prefix+' exit', uid=uid),
        systemd(f"System returned from sleep operation '{operation}'."),
    ]


def report(rows):
    return history.analyze([(boot(), rows)])


def pci_start(name=UPLINK, scope=8, device='0000:01:0a.3'):
    identity = f'vm="{name}" uuid=12345678-9999-4444-8888-0123456789ab'
    return [
        row(f'New machine qemu-{scope}-{name}.', 'systemd-machined'),
        row(f'VIRT_RESOURCE pid=71 resrc=dev reason=start {identity} bus=pci device="{device}" res=success',
            'audit'),
        row(f'VIRT_CONTROL pid=71 op=start reason=booted {identity} vm-pid=88 res=success', 'audit')]


class SleepHistory(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected command')))

    def test_all_modes_and_staged_service(self):
        for mode in history.MODES:
            with self.subTest(mode=mode):
                attempt, = report(cycle(mode))['attempts']
                self.assertEqual((attempt['operation'], attempt['outcome']), (mode, 'returned'))
        staged = 'suspend-then-hibernate'
        data = report(cycle(service=staged) + cycle('hibernate', service=staged))
        self.assertEqual(data['counts']['returned'], 2)
        self.assertEqual([a['service'] for a in data['attempts']], [staged, staged])

    def test_journal_delivery_order_and_wall_clock_jump(self):
        start, entry, exit_, returned = cycle()
        returned['__REALTIME_TIMESTAMP'] = str((WHEN-20)*10**6)
        self.assertEqual(report([start, entry, returned, exit_])['counts']['returned'], 1)

    def test_completed_cycle_is_sealed_and_uses_the_installer_boot_tag(self):
        start, entry, exit_, returned = cycle()
        attempt, = report([start, entry, returned, exit_, row('PM: unrelated device failed')])['attempts']
        expected = hashlib.sha256(b'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa').hexdigest()[:12]
        self.assertEqual(attempt['boot'], expected)
        self.assertEqual(attempt['outcome'], 'returned')

    def test_all_three_confirmations_required(self):
        for idx in (1, 2, 3):
            events = cycle()
            del events[idx]
            with self.subTest(omitted=idx):
                self.assertEqual(report(events)['counts']['incomplete'], 1)

    def test_boot_mismatch_or_missing_id_never_confirms(self):
        for idx in (1, 2, 3):
            for value in (NEXT, None):
                events = cycle()
                events[idx]['_BOOT_ID'] = value
                result = report(events)
                self.assertEqual(result['counts']['incomplete'], 1)
                self.assertEqual(result['ignored'], 1)

    def test_next_boot_cannot_complete_previous_sleep(self):
        later = cycle(uid=NEXT)[2:] + [
            row('/dev/example: recovering journal', 'systemd-fsck', uid=NEXT),
            row('system.journal corrupted or uncleanly shut down', 'systemd-journald', uid=NEXT)]
        result = history.analyze([(boot(), cycle()[:2]), (boot(NEXT), later)])
        attempt, = result['attempts']
        self.assertEqual(attempt['outcome'], 'incomplete')
        self.assertTrue(attempt['next_boot']['unclean'] and attempt['next_boot']['replay'])

    def test_reset_reason_only_from_next_boot_kernel_for_last_attempt(self):
        reset = row('x86/amd: Previous system reset reason [0x08000800]: '
                    'an uncorrected error caused a data fabric sync flood event', uid=NEXT)
        other = row('x86/amd: Previous system reset reason [0x00080800]: private', uid=NEXT)
        for rows, reason in (([reset], '0x08000800 data-fabric-sync-flood'), ([], None), ([reset, reset], None),
                             ([dict(reset, _TRANSPORT='journal')], None),
                             ([other], '0x00080800')):
            with self.subTest(reason=reason):
                result = history.analyze([(boot(), cycle()[:1] + cycle()[:2]), (boot(NEXT), rows)])
                first, last = result['attempts']
                self.assertNotIn('next_boot', first)
                self.assertEqual(last['next_boot']['reset_reason'], reason)
                self.assertNotIn('private', json.dumps(result))

    def test_logind_client_requires_one_trusted_recent_matching_request(self):
        req = row("suspend requested from client PID 23 ('systemctl') (unit user@1000.service)...",
                  'systemd-logind', __MONOTONIC_TIMESTAMP='28000000')
        def replace_client(name):
            return dict(req, MESSAGE=req['MESSAGE'].replace('systemctl', name))
        for requests, expected in (([req], 'systemctl'), ([replace_client('cosmic-applet-p')], 'cosmic-applet-p'),
                                   ([req, req], None), ([replace_client('private')], None),
                                   ([dict(req, MESSAGE=req['MESSAGE'].replace('suspend', 'hibernate'))], None),
                                   ([dict(req, _SYSTEMD_UNIT='unrelated.service')], None),
                                   ([dict(req, __MONOTONIC_TIMESTAMP='10000000')], None),
                                   ([dict(req, __MONOTONIC_TIMESTAMP='31000000')], None)):
            with self.subTest(requests=requests):
                first, second = report(requests + cycle() + cycle())['attempts']
                self.assertEqual(first['requester'], expected)
                self.assertIsNone(second['requester'])
                self.assertNotIn('private', json.dumps(first))

    def test_another_operation_invocation_or_fake_kernel_is_not_a_return(self):
        for idx, key, value in ((3, '_SYSTEMD_INVOCATION_ID', 'd'*32),
                                (1, '_TRANSPORT', 'stdout'), (3, 'SLEEP', 'hibernate'),
                                (3, '_SYSTEMD_UNIT', 'systemd-hibernate.service'),
                                (2, 'MESSAGE', 'PM: hibernation: hibernation exit')):
            events = cycle()
            events[idx][key] = value
            with self.subTest(field=key):
                self.assertEqual(report(events)['counts']['incomplete'], 1)

    def test_duplicate_entry_is_ambiguous_and_new_attempt_restarts_tracking(self):
        start, entry, exit_, returned = cycle()
        result = report([start, entry, entry, exit_, returned] + cycle())
        self.assertEqual([a['outcome'] for a in result['attempts']], ['incomplete', 'returned'])

    def test_explicit_error_outweighs_kernel_exit(self):
        start, entry, exit_, returned = cycle()
        error = dict(start, MESSAGE='Failed to put system to sleep. System resumed again')
        for failure in (row('PM: Some devices failed to suspend'), error):
            result = report([start, entry, failure, exit_, returned])
            self.assertEqual(result['counts']['failed'], 1)

    def test_two_independent_vm_sources_and_generic_vfio_device(self):
        scope = row(f'New machine qemu-8-{UPLINK}.', 'systemd-machined')
        control = row(f'VIRT_CONTROL op=start something vm="{UPLINK}" res=success', 'audit')
        vfio = row('vfio-pci 0002:01:0a.3: reset done')
        item, = report([scope, control, vfio] + cycle())['attempts']
        self.assertEqual(item['sys_net'], 'observed')
        self.assertTrue(item['vfio_reset_in_net_scope'])
        self.assertEqual(item['pci'], {})
        self.assertEqual(report([scope] + cycle())['attempts'][0]['sys_net'], 'conflict')
        stop = row(f'Machine qemu-8-{UPLINK} terminated.', 'systemd-machined')
        shutdown = dict(control, MESSAGE=control['MESSAGE'].replace('start', 'stop'))
        item, = report([scope, control, vfio, stop, shutdown] + cycle())['attempts']
        self.assertEqual(item['sys_net'], 'not-observed')
        self.assertFalse(item['vfio_reset_in_net_scope'])

    def test_pci_by_role_requires_matching_start_and_ends_on_detach_or_stop(self):
        gateway = registry.ADDITIONAL[0]
        start = pci_start()
        other = pci_start(gateway.name, 9, '0002:01:1a.1')
        detach = dict(start[1], MESSAGE=start[1]['MESSAGE'].replace('reason=start', 'reason=detach'))
        stop = dict(other[2], MESSAGE=other[2]['MESSAGE'].replace('op=start', 'op=stop'))
        closed = row(f'Machine qemu-9-{gateway.name} terminated.', 'systemd-machined')
        rows = start + other + cycle() + [detach] + cycle() + [stop, closed] + cycle()
        first, second, third = report(rows)['attempts']
        self.assertEqual(first['pci'], {'uplink': ['0000:01:0a.3'], gateway.role: ['0002:01:1a.1']})
        self.assertEqual(second['pci'], {gateway.role: ['0002:01:1a.1']})
        self.assertEqual(third['pci'], {})
        self.assertNotIn('12345678-9999', json.dumps(first))

    def test_pci_missing_conflicting_or_untrusted_evidence(self):
        scope, resource, control = pci_start()
        invalid = [dict(resource, MESSAGE=resource['MESSAGE'].replace(a, b)) for a, b in (
            ('res=success', 'res=failed'), ('12345678', '11111111'), ('pid=71', 'pid=72'), ('0a.3', 'fa.3'))]
        invalid += [dict(resource, _TRANSPORT='journal'), dict(resource, _AUDIT_TYPE_NAME='OTHER')]
        samples = [[scope, entry, control] for entry in invalid]
        samples += [[resource, control], [scope, resource], [scope, control, resource],
                    [scope, resource, control, control], [scope, resource, control, scope],
                    pci_start() + pci_start(registry.PRIMARY, 9)]
        for rows in samples:
            with self.subTest(rows=rows):
                self.assertEqual(report(rows + cycle())['attempts'][0]['pci'], {})

    def test_date_window_filters_starts_only_and_preserves_prior_context(self):
        self.assertEqual(history.date_arg('2026-12-30'), history.datetime(2026,12,30).timestamp())
        self.assertEqual(history.date_arg('2026-12-30T00:00:00+03:00'), history.date_arg('2026-12-29T21:00:00Z'))
        events = [row(f'New machine qemu-8-{UPLINK}.', 'systemd-machined')] + cycle()
        events[0]['__REALTIME_TIMESTAMP'] = str((WHEN-5)*10**6)
        events[-1]['__REALTIME_TIMESTAMP'] = str((WHEN+5)*10**6)
        result = history.analyze([(boot(), events)], WHEN, WHEN+1)
        self.assertEqual(result['attempts'][0]['guests'], [UPLINK])
        self.assertEqual(result['counts']['returned'], 1)
        self.assertFalse(history.analyze([(boot(), events)], WHEN-1, WHEN)['attempts'])

    def test_only_allowlisted_data_reaches_json_or_terminal(self):
        rows = [row(f'VIRT_CONTROL op=start private-data vm="{UPLINK}" res=success', 'audit')] + cycle()
        for flags in ([], ['--json']):
            out = StringIO()
            with patch.object(history, 'records', return_value=[(boot(), rows)]), redirect_stdout(out):
                history.main(flags)
            for raw in ('private-data', BOOT, 'c'*32):
                self.assertNotIn(raw, out.getvalue())
            if flags:
                self.assertEqual(json.loads(out.getvalue())['counts']['returned'], 1)

    def test_registered_roles_distinguish_same_os_and_ignore_unregistered_domains(self):
        source = registry.ADDITIONAL[0]
        extra = (replace(source, name='node-a', role='gateway-7'),
                 replace(source, name='node-b', role='gateway-8'))
        rows = []
        names = [registry.UPLINK, registry.PRIMARY, *(node.name for node in extra)]
        for index, name in enumerate([*names, 'unregistered-domain'], 1):
            rows.append(row(f'New machine qemu-{index}-{name}.', 'systemd-machined'))
            rows.append(row(f'VIRT_CONTROL op=start something vm="{name}" res=success', 'audit'))
        out = StringIO()
        with patch.object(registry, 'ADDITIONAL', extra), redirect_stdout(out):
            result = report(rows + cycle())
            history.display(result)
        attempt, = result['attempts']
        self.assertEqual(attempt['guests'], sorted(names))
        self.assertEqual(attempt['audit'], sorted(names))
        for node in extra:
            self.assertEqual(result['roles'][node.name], node.role)
        self.assertIn('uplink,primary,gateway-7,gateway-8', out.getvalue())
        for raw in [*names, 'unregistered-domain']:
            self.assertNotIn(raw, out.getvalue())

    def test_empty_grep_is_distinct_from_unreadable_journal(self):
        with patch.object(subprocess, 'run', side_effect=[
                subprocess.CompletedProcess([], 0, json.dumps([boot()]), ''),
                subprocess.CompletedProcess([], 1, '', ''),
                subprocess.CompletedProcess([], 1, '', 'not permitted')]) as run:
            self.assertEqual(history.analyze(history.records())['attempts'], [])
            with self.assertRaises(ValueError):
                list(history.records())
            self.assertTrue(all(call.args[0][0] == 'journalctl' for call in run.call_args_list))

    def test_invalid_window_rejected_before_journal_access(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
            history.main(['--since', '2026-12-31', '--until', '2026-12-30'])
        self.assertEqual(exc.exception.code, 2)
