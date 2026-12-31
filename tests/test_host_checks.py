import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import prepare_lan as lan
import transition
import service_state as services
import recovery

class Routes(unittest.TestCase):
    def capture(self,split,source,rules):
        rows=[dict(dst=dst,dev='wifi') for dst in (lan.SPLIT if split else ('default',))]
        route=json.dumps([dict(dev='wifi',prefsrc=source)])
        with patch.object(lan,'run',side_effect=[json.dumps(rows),'[]',json.dumps(rules),route,route]):
            return lan.routes()

    def test_frozen_lookups_and_rules(self):
        for split in (True,False):
            initial=self.capture(split,'10.0.0.2',[{}])
            for new in (self.capture(split,'10.0.0.3',[{}]),self.capture(split,'10.0.0.2',[{'table':123}])):
                with patch.object(lan,'run',side_effect=AssertionError('late lookup')):
                    self.assertFalse(lan.unchanged(initial,new))

    def snap(self,addresses):
        rows=[('-4',dict(dev='wifi',dst='default',gateway=g)) for g in addresses]
        def run(*cmd):
            if cmd[0]=='nmcli':
                return 'wifi' if cmd[2]=='GENERAL.TYPE' else '12345678-1234-1234-1234-123456789abc'
            return '[{}]' if 'rule' in cmd else json.dumps([rows[0][1]])
        with patch.object(transition,'check_links'),patch.object(transition,'run',side_effect=run), \
             patch.object(transition,'defaults',return_value=rows):
            return transition.snapshot()

    def test_gateway_change_and_ambiguity(self):
        self.assertNotEqual(self.snap(['10.0.0.1']),self.snap(['10.0.0.2']))
        with self.assertRaises(ValueError):
            self.snap(['10.0.0.1','10.0.0.2'])

    def test_corrupt_snapshot_rejected_before_removal(self):
        profiles=self.snap(['10.0.0.1'])
        self.assertEqual(recovery.selected_profiles(profiles,['wifi']),profiles)
        del profiles['wifi']['context']['-4']['paths']
        with self.assertRaises(ValueError):
            recovery.selected_profiles(profiles,['wifi'])

    def test_new_dhcp_route(self):
        profiles=self.snap(['10.0.0.1'])
        row=dict(dev='wifi',gateway='10.0.0.2',dst='default')
        def run(*cmd):
            return '[{}]' if 'rule' in cmd else json.dumps([row])
        with patch.object(recovery,'defaults',return_value=[('-4',row)]),patch.object(recovery,'command',side_effect=run):
            recovery.compare_paths(profiles)
            profiles['wifi']['context']['-4']['rules']=[dict(table=123)]
            with self.assertRaises(RuntimeError):
                recovery.compare_paths(profiles)


class Services(unittest.TestCase):
    def test_partial_start_can_only_stop_own_units(self):
        units=services.UNITS[:2]
        before={u:dict(ActiveState='inactive',UnitFileState='disabled',ActiveEnterTimestampMonotonic='0') for u in units}
        after=dict(before)
        after[units[0]]=dict(before[units[0]],ActiveState='active',ActiveEnterTimestampMonotonic='1')
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(services,'inspect',side_effect=[before,after]), \
             patch.object(subprocess,'run',side_effect=subprocess.CalledProcessError(1,'systemctl')) as call:
            with self.assertRaises(subprocess.CalledProcessError):
                services.start(root,before,units)
            self.assertNotIn('enable',call.call_args.args[0])
        journal=json.loads((root/'services.json').read_text())
        with patch.object(services,'inspect',return_value=after):
            self.assertEqual(services.targets(journal),units[:1])
            after[units[0]]['ActiveEnterTimestampMonotonic']='2'
            with self.assertRaises(ValueError):
                services.targets(journal)

    def test_interrupted_journal_does_not_authorize_stop(self):
        unit=services.UNITS[0]
        before={unit:dict(ActiveState='inactive',UnitFileState='disabled')}
        active={unit:dict(ActiveState='active',UnitFileState='disabled')}
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(services,'inspect',side_effect=[before]+[ValueError('activating')]*3), \
             patch.object(services.time,'sleep'),patch.object(subprocess,'run') as run:
            with self.assertRaisesRegex(RuntimeError,unit):
                services.start(root,before,[unit])
            self.assertEqual(run.call_count,1)
        journal=json.loads((root/'services.json').read_text())
        with patch.object(services,'inspect',side_effect=[active,before]):
            with self.assertRaisesRegex(ValueError,unit):
                services.targets(journal)
            self.assertEqual(services.targets(journal),[])

    def test_retry_after_start(self):
        unit=services.UNITS[0]
        before={unit:dict(ActiveState='inactive',UnitFileState='disabled')}
        active={unit:dict(ActiveState='active',UnitFileState='disabled')}
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(services,'inspect',side_effect=[before,ValueError('starting'),active,active]), \
             patch.object(services.time,'sleep'),patch.object(subprocess,'run') as run:
            services.start(root,before,[unit])
            self.assertEqual(run.call_count,1)
            self.assertEqual(services.targets(json.loads((root/'services.json').read_text())),[unit])


class Development(unittest.TestCase):
    def setUp(self):
        import development
        self.dev=development
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(development,STATE=self.root/'state',MARKERS=(self.root/'enabled',),
                                         LOCK=self.root/'lock'))
        self.nft=self.enterContext(patch.object(subprocess,'check_output',return_value='{"nftables":[]}'))

    def test_prepare_lock_only_shares_empty_single_link_root_file(self):
        path = self.dev.LOCK
        path.touch(mode=0o600)
        inode = path.stat().st_ino
        real_stat = os.fstat
        def as_root(fd):
            fields = list(real_stat(fd))
            fields[4] = 0
            return os.stat_result(fields)
        with patch.dict(os.environ,SUDO_GID='1234'),patch.object(os,'fstat',side_effect=as_root), \
                patch.object(os,'fchown') as chown:
            self.dev.prepare_lock()
            self.assertEqual(chown.call_args.args[1:],(0,1234))
            self.assertEqual(path.stat().st_ino,inode)
            self.assertEqual(path.stat().st_mode & 0o777,0o640)
            path.chmod(0o600)
            path.write_bytes(b'private')
            with self.assertRaises(ValueError):
                self.dev.prepare_lock()
            self.assertEqual(path.read_bytes(),b'private')
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            path.write_bytes(b'')
            link = self.root/'alias'
            link.hardlink_to(path)
            with self.assertRaises(ValueError):
                self.dev.prepare_lock()
            path.unlink()
            path.symlink_to(link)
            with self.assertRaises(OSError):
                self.dev.prepare_lock()
            self.assertEqual(chown.call_count,1)
        self.nft.assert_not_called()

    def test_state_even_without_enabled(self):
        self.dev.STATE.mkdir()
        for name in ('pending','restore'):
            path=self.dev.STATE/name
            path.touch()
            with self.assertRaisesRegex(ValueError,name):
                self.dev.check()
            path.unlink()
        self.nft.assert_not_called()
        self.nft.return_value='{"nftables":[{"table":{"name":"netvm_guard"}}]}'
        with self.assertRaisesRegex(ValueError,'netvm_guard'):
            self.dev.check()
        self.nft.side_effect=PermissionError()
        with self.assertRaises(PermissionError):
            self.dev.check()

    def test_direct_lan_and_apply_refuse_unfinished_recovery(self):
        self.dev.STATE.mkdir()
        def privileged(action):
            self.assertEqual(action,'--prepare-lock')
            self.dev.check_markers()
        with patch.object(self.dev,'privileged',side_effect=privileged), \
                patch.object(subprocess,'run',side_effect=AssertionError('unexpected command')):
            for name in ('pending','restore'):
                path=self.dev.STATE/name
                path.touch()
                for script,args in (('prepare_lan.py',[]),('apply_infra.py',['plan','digest'])):
                    program = Path(lan.__file__).with_name(script)
                    with self.subTest(script=script,marker=name),patch.object(sys,'argv',[script,*args]), \
                            self.assertRaisesRegex(SystemExit,name):
                        runpy.run_path(str(program),run_name='__main__')
                path.unlink()
        self.nft.assert_not_called()

    def test_shell_guard_refusal_precedes_build_and_infra(self):
        # Restrict PATH to dirname and the simulated privileged check.
        check=self.root/'sudo'
        check.write_text('#!/bin/bash\n[[ $4 = --prepare-lock ]] || exit 99\nexit 41\n')
        check.chmod(0o700)
        (self.root/'dirname').symlink_to('/usr/bin/dirname')
        for script in ('stage_sys_net.sh','prepare_infra.sh'):
            source=Path(lan.__file__).with_name(script)
            result=subprocess.run(['/bin/bash',source],cwd=self.root,env={'PATH':str(self.root)},
                                  capture_output=True,text=True,timeout=5)
            self.assertEqual(result.returncode,41, (script,result.stderr))
        self.assertFalse((self.root/'build').exists())

    def test_without_nft_only_bootstrap_on_clean_host(self):
        with patch.object(self.dev.shutil,'which',return_value=None):
            self.dev.check(True)
            self.nft.assert_not_called()
            self.dev.STATE.mkdir()
            with self.assertRaises(ValueError):
                self.dev.check(True)
            self.dev.check()
            self.nft.assert_called_once()

    def test_exclusion(self):
        import fcntl
        with self.dev.LOCK.open('a') as other, patch.object(self.dev,'privileged') as privileged:
            with self.dev.development():
                self.assertEqual(privileged.call_args.args,('--check',))
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError,'переход'):
                with self.dev.development():
                    self.fail('unexpected entry')
