"""Guards for offline maintenance. No system disks or libvirt services."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import update_wifi as update
import register_sys_net

MAC = '52:54:00:ab:cd:ef'


class OfflineUpdate(unittest.TestCase):
    def setUp(self):
        self.config = dict(USB_PCI_BDF='0000:03:00.2', USB_PCI_ID='0001:0002',
                           USB_IOMMU_GROUP='1', USB_PCI_PATH='pci0000:00/01.0/0001:0002')
        self.record = dict(phase='started', config=self.config, uuid='ef65f12c-301b-4bfc-ac26-10097e4a957a',
                           wifi_helper_sha256='a'*64)
        self.enterContext(patch.object(update.disk,'read',return_value=self.record))
        self.publish = self.enterContext(patch.object(update.disk,'update_wifi'))
        self.pending = self.enterContext(patch.object(update.disk,'journal_pending',return_value=False))
        self.virsh = self.enterContext(patch.object(update.topology,'virsh'))

    def test_running_wrong_uuid_and_wrong_profile_fail_before_disk_access(self):
        xml = register_sys_net.xml_for(self.config['USB_PCI_BDF'],self.record['uuid'])
        self.virsh.side_effect = ['running', 'shut off', xml.replace(self.record['uuid'],'other')]
        for config in [dict(self.config,USB_IOMMU_GROUP='2'),self.config,self.config]:
            with self.assertRaises(ValueError):
                update.update(config)
        self.publish.assert_not_called()
        self.assertEqual([call.args[0] for call in self.virsh.call_args_list],
                         ['domstate','domstate','dumpxml'])

    def test_reject_dirty_filesystem_links_bad_mode_and_old_content(self):
        rows = ['ext4', 'Filesystem state: clean', 'Filesystem features: has_journal',
                update.HELPER, 'st_mode: 33261', 'st_nlink: 1', 'st_uid: 0', 'st_gid: 0',
                'a'*64, update.CONFIG, 'b'*64]
        with patch.object(update, 'guestfish',return_value=rows) as read:
            self.assertEqual(update.check_files('test','a'*64),'b'*64)
            for idx, bad in enumerate(('ext3', 'Filesystem state: dirty',
                    'Filesystem features: needs_recovery','/other','st_mode: 33279',
                    'st_nlink: 2','st_uid: 1','st_gid: 1','c'*64,'/other','bad')):
                read.return_value = rows[:idx]+[bad]+rows[idx+1:]
                with self.subTest(field=idx), self.assertRaises(ValueError):
                    update.check_files('test','a'*64)
                self.assertEqual(read.call_args.args[1],'--ro')

    def test_waiter_requires_known_version_and_safe_path_on_copy(self):
        helper = ['ext4', 'Filesystem state: clean', 'Filesystem features: has_journal',
                  update.HELPER, 'st_mode: 33261', 'st_nlink: 1', 'st_uid: 0', 'st_gid: 0',
                  'a'*64, update.CONFIG, 'b'*64]
        directory = ['st_mode: 16877', 'st_nlink: 3', 'st_uid: 0', 'st_gid: 0']
        file = ['st_mode: 33261', 'st_nlink: 1', 'st_uid: 0', 'st_gid: 0']
        current = hashlib.sha256(update.wifi_policy.waiter()).hexdigest()
        allowed = (update.LEGACY_WAITER_SHA, current)
        paths = [update.WAITER] + directory * 3 + file
        with patch.object(update, 'guestfish') as read:
            for checksum in allowed:
                read.return_value = helper + paths + [checksum]
                self.assertEqual(update.check_files('test','a'*64,waiters=allowed),'b'*64)
                self.assertEqual(read.call_args.args[1],'--ro')
                self.assertEqual([read.call_args.args[i+1] for i,v in enumerate(read.call_args.args)
                                  if v=='lstatns'],[update.HELPER,'/usr','/usr/local','/usr/local/bin',update.WAITER])
            read.return_value = helper + paths + [update.LEGACY_WAITER_SHA]
            with self.assertRaises(ValueError):
                update.check_files('test','a'*64,waiters=(current,))
            changes = {update.WAITER:'/other','st_mode: 16877':'st_mode: 16895',
                       'st_uid: 0':'st_uid: 1','st_gid: 0':'st_gid: 1',
                       'st_mode: 33261':'st_mode: 41471','st_nlink: 1':'st_nlink: 2',
                       current:'f'*64}
            valid = paths + [current]
            for i, original in enumerate(valid):
                wrong = [changes[original]] if original in changes else []
                read.return_value = helper + valid[:i] + wrong + valid[i+1:]
                with self.subTest(field=i), self.assertRaises(ValueError):
                    update.check_files('test','a'*64,waiters=allowed)

    def test_wifi_upgrade_checks_both_files_and_retains_profile(self):
        waiter = update.wifi_policy.waiter()
        helper = update.wifi_policy.render(update.SOURCE.read_bytes(), 'permanent')
        sha = hashlib.sha256(waiter).hexdigest()
        uploaded = {}
        def upload(path, mode, *args):
            self.assertEqual((path, mode), (candidate, '--rw'))
            for i, step in enumerate(args):
                if step=='upload':
                    target = args[i+2]
                    uploaded[target] = Path(args[i+1]).read_bytes()
                    self.assertEqual(args[i+3:i+12], (':','chown','0','0',target,':','chmod','0755',target))
        with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish',side_effect=upload), \
                patch.object(update.disk,'check_doas',return_value=False), \
                patch.object(update,'check_files',return_value='same') as inspect:
            candidate = Path(tmp)/'candidate.tmp'
            update.install_copy(candidate,self.record,helper)
            self.assertEqual(uploaded,{update.HELPER:helper,update.WAITER:waiter})
            before, after = inspect.call_args_list
            self.assertEqual(before.kwargs['waiters'], (update.LEGACY_WAITER_SHA, sha))
            self.assertEqual(after.kwargs['waiters'], (sha,))

    def test_wifi_mac_default_preserves_known_mode_and_allows_explicit_switch(self):
        xml = register_sys_net.xml_for(self.config['USB_PCI_BDF'],self.record['uuid'])
        source = update.SOURCE.read_bytes()
        policies = {mode:hashlib.sha256(update.wifi_policy.render(source,mode)).hexdigest()
                    for mode in ('random','permanent')}
        self.assertNotEqual(policies['random'], policies['permanent'])
        for before, requested, target in [(None,None,'random'), ('permanent',None,'permanent'),
                                          ('random',None,'random'), ('permanent','random','random'),
                                          ('random','permanent','permanent')]:
            with self.subTest(before=before, requested=requested):
                record = dict(self.record,wifi_helper_sha256=policies.get(before,'a'*64))
                updated = dict(record,wifi_helper_sha256=policies[target])
                self.virsh.side_effect = ['shut off',xml]
                update.disk.read.side_effect = [record, updated]
                self.publish.return_value = updated
                update.update(self.config,wifi_mac=requested)
                self.assertEqual(self.publish.call_args.args[:3], (record, xml, policies[target]))
                with patch.object(update,'install_copy') as install:
                    self.publish.call_args.args[3]('copy')
                    install.assert_called_once_with('copy',record,update.wifi_policy.render(source,target))

    def test_journal_requires_exact_known_ext4_state(self):
        state = ['ext4','Filesystem state: clean','Filesystem features: has_journal needs_recovery']
        self.assertTrue(update.disk.ext4_pending(state))
        self.assertFalse(update.disk.ext4_pending(['ext4','Filesystem state: clean',
                                                   'Filesystem features: has_journal']))
        for bad in (state[:2],state + [state[1]],state + [state[2]],state + ['FS Error count: 1'],
                    ['ext3',*state[1:]],state[:2]+['Filesystem features: needs_recovery'],
                    ['ext4','Filesystem state: not clean','Filesystem features: has_journal'],
                    ['ext4','Filesystem state: clean with errors',state[2]]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                update.disk.ext4_pending(bad)

    def test_replay_is_limited_to_verified_scratch_and_never_uses_automatic_fsck(self):
        self.pending.return_value = True
        with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish') as run, \
                patch.object(update.disk,'_guest_rows',return_value=['b'*64]), \
                patch.object(update.disk,'check_wifi') as check:
            backup = Path(tmp)/'original.qcow2'
            backup.write_bytes(b'old disk')
            copy = Path(tmp)/'candidate.tmp'
            with self.assertRaises(ValueError):
                update.replay_copy(backup,self.record)
            run.assert_not_called()
            with update.disk.qcow.copy_checked(backup,copy,update.disk.digest(backup)):
                with self.assertRaises(ValueError):
                    update.replay_copy(copy,dict(self.record,phase='registered'))
                run.assert_not_called()
                run.side_effect = ValueError('failed e2fsck')
                with self.assertRaisesRegex(ValueError,'failed e2fsck'):
                    update.install_copy(copy,self.record,b'helper')
                run.side_effect = None
                with self.assertRaisesRegex(ValueError,'восстановление ext4'):
                    update.replay_copy(copy,self.record)
                check.assert_not_called()
                self.pending.side_effect = [True,False]
                self.assertEqual(update.replay_copy(copy,self.record),'b'*64)
                check.assert_called_once_with(copy,self.record['wifi_helper_sha256'])
                for call in run.call_args_list:
                    self.assertEqual(call.args,(copy,'--rw','run',':','mount-vfs','ro','ext4',
                                               '/dev/sda3','/',':','umount-all',':','sync',':',
                                               'e2fsck','/dev/sda3','forceno:true'))
                self.pending.side_effect = None
                copy.write_bytes(b'other disk')
                with self.assertRaisesRegex(ValueError,'резервная копия'):
                    update.replay_copy(copy,self.record)
            self.assertEqual(backup.read_bytes(),b'old disk')

    def test_replay_profile_drift_stops_before_writing_helpers(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish') as run, \
                patch.object(update,'replay_copy',return_value='before'), \
                patch.object(update,'check_files',return_value='different'):
            with self.assertRaisesRegex(ValueError,'изменился профиль Wi-Fi'):
                update.install_copy(Path(tmp)/'candidate.tmp',self.record,b'helper')
            run.assert_not_called()

    def test_check_profile_after_upload_and_keep_receipt_private(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish') as run, \
                patch.object(update.disk,'check_doas',return_value=False), \
                patch.object(update,'check_files',side_effect=['before','after']) as check:
            dest = Path(tmp)/'candidate.tmp'
            with self.assertRaisesRegex(ValueError,'профиль Wi-Fi изменился'):
                update.install_copy(dest,self.record,b'script')
            self.assertEqual(check.call_args.args,(dest,hashlib.sha256(b'script').hexdigest()))
            self.assertEqual(run.call_args.args[:2],(dest,'--rw'))
            self.assertNotIn(update.CONFIG,run.call_args.args)
            self.assertEqual((dest.parent/'before-wifi.json').stat().st_mode & 0o777,0o600)

    def test_parallel_requires_unmodified_doas_and_safe_paths(self):
        disk = update.disk
        setup = (ROOT/'scripts/alpine_guest_setup.sh').read_bytes()
        self.assertIn(b"<<'DOASEOF'\n"+disk.WIFI_RULE+b'DOASEOF\n',setup)
        self.assertEqual(disk.PARALLEL_RULES, disk.WIFI_RULE +
                         b'permit nopass alpine as root cmd /usr/local/sbin/netvm-parallel args\n')
        directory = [f'st_mode: {stat.S_IFDIR | 0o755}', 'st_uid: 0', 'st_gid: 0','st_nlink: 3']
        doas = [f'st_mode: {stat.S_IFREG | 0o600}', 'st_uid: 0', 'st_gid: 0','st_nlink: 1']
        helper = [f'st_mode: {stat.S_IFREG | 0o755}', *doas[1:]]
        for expected,legacy in [(None,False),(None,True),('f'*64,False),('f'*64,True)]:
            rules = disk.PARALLEL_RULES if expected else disk.WIFI_RULE
            mac = MAC if expected else None
            dropin = [f'st_mode: {stat.S_IFDIR | 0o750}', 'st_uid: 0', 'st_gid: 0','st_nlink: 2']
            active = [f'st_mode: {stat.S_IFREG | 0o644}',*doas[1:]] if legacy else doas
            listing = 'wheel.conf\n' if legacy else 'netvm.conf\n'
            attrs = directory*4 + dropin + doas + active + helper + (helper+doas if expected else [])
            tail = [hashlib.sha256(data).hexdigest() for data in
                    (rules,b'permit nopass :wheel\n' if legacy else rules)] + (
                [expected,hashlib.sha256((MAC+'\n').encode()).hexdigest()] if expected else ['false']*4)
            rows = attrs + tail
            with patch.object(subprocess,'check_output',side_effect=[listing,'\n'.join(rows)]) as run:
                self.assertIs(disk.check_doas(Path('/synthetic'),expected,mac,allow_legacy=legacy),legacy)
                self.assertIn('--ro',run.call_args.args[0])
                self.assertIn('checksum sha256 /etc/doas.conf',run.call_args.kwargs['input'])
                self.assertIn('checksum sha256 /etc/doas.d/'+listing,run.call_args.kwargs['input'])
                for idx, row in enumerate(rows):
                    if row == 'st_nlink: 3':
                        continue
                    bad = (row.split(':')[0]+': 1' if row.endswith(': 0') else 'st_nlink: 2'
                           if row.endswith(': 1') else 'st_mode: 16895' if row.startswith('st_mode') else 'true')
                    run.side_effect = [listing,'\n'.join(rows[:idx] + [bad] + rows[idx+1:])]
                    with self.subTest(expected=bool(expected),idx=idx), self.assertRaises(ValueError):
                        disk.check_doas(Path('/synthetic'),expected,mac,allow_legacy=legacy)

    def test_only_known_wheel_can_be_migrated_and_never_accepted_for_boot(self):
        for files in ([],['wheel.conf','netvm.conf'],['netvm.conf','.hidden'],['other.conf'],['wheel.conf']):
            with patch.object(update.disk,'_guest_rows',return_value=files) as read, self.assertRaises(ValueError):
                update.disk.check_doas('image',None,None,allow_legacy=files!=['wheel.conf'])
            read.assert_called_once_with('image',['ls /etc/doas.d'])

    def test_only_explicit_migration_removes_exact_wheel_file_on_copy(self):
        disk = update.disk
        for parallel in (False,True):
            with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish') as run, \
                    patch.object(update,'check_files',return_value='same'), \
                    patch.object(disk,'check_doas',return_value=True) as inspect:
                dest = Path(tmp)/'candidate.tmp'
                update.install_copy(dest,self.record,b'helper',parallel=parallel,mac=MAC if parallel else None)
                inspect.assert_called_once_with(dest,None,None,allow_legacy=True)
                args = run.call_args.args
                self.assertEqual(args[:2],(dest,'--rw'))
                self.assertEqual(args[args.index('rm')+1],'/etc/doas.d/wheel.conf')
                self.assertEqual(args.count('rm'),1)
                self.assertIn(disk.DOAS,args)
                self.assertIn(disk.DOAS_POLICY,args)
                self.assertEqual(disk.PARALLEL_HELPER in args,parallel)
                self.assertNotIn(update.CONFIG,args)

    def test_parallel_edits_only_copy_and_preserves_wifi(self):
        disk = update.disk
        for previous in [None,'b'*64]:
            record = self.record if previous is None else dict(self.record,parallel_helper_sha256=previous,parallel_mac=MAC)
            uploads = []
            def write(path, mode, *args):
                self.assertEqual((path,mode),(candidate,'--rw'))
                self.assertNotIn(update.CONFIG,args)
                self.assertNotIn(update.HELPER,args)
                for index,key in enumerate(args):
                    if key=='upload':
                        uploads.append((args[index+2],Path(args[index+1]).read_bytes()))
            with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish',side_effect=write), \
                    patch.object(update,'check_files',return_value='same') as check, \
                    patch.object(disk,'check_doas',return_value=False) as inspect:
                candidate = Path(tmp)/'candidate.tmp'
                update.install_copy(candidate,record,b'helper',parallel=True,mac=MAC)
                self.assertEqual(uploads, [(disk.PARALLEL_HELPER,b'helper')] +
                                 ([] if previous else [(disk.MAC_FILE,(MAC+'\n').encode()),
                                                       (disk.DOAS,disk.PARALLEL_RULES),
                                                       (disk.DOAS_POLICY,disk.PARALLEL_RULES)]))
                inspect.assert_called_once_with(candidate,previous,MAC if previous else None,allow_legacy=True)
                self.assertEqual([x.args for x in check.call_args_list],[(candidate,'a'*64)]*2)
                self.assertEqual((candidate.parent/'before-parallel.json').stat().st_mode & 0o777,0o600)

    def test_parallel_refuses_existing_unknown_helper_before_upload(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish') as run, \
                patch.object(update,'check_files'), patch.object(update.disk,'check_doas',side_effect=ValueError):
            with self.assertRaises(ValueError):
                update.install_copy(Path(tmp)/'copy',self.record,b'helper',parallel=True,mac=MAC)
            run.assert_not_called()

    def test_parallel_source_selected_explicitly_after_shutdown(self):
        xml = register_sys_net.xml_for(self.config['USB_PCI_BDF'],self.record['uuid'])
        self.virsh.side_effect = ['running','shut off',xml]
        checksum = update.disk.digest(update.PARALLEL_SOURCE)
        updated = dict(self.record, parallel_helper_sha256=checksum,parallel_mac=MAC)
        update.disk.read.side_effect = [self.record,self.record,updated]
        with patch.object(update.disk,'update_parallel',return_value=updated) as publish, \
                patch.object(update,'_parallel_options',return_value=dict(mac=MAC)):
            with self.assertRaises(ValueError):
                update.update(self.config,parallel=True)
            publish.assert_not_called()
            update.update(self.config,parallel=True)
            self.assertEqual(publish.call_args.args[:3],(self.record,xml,checksum))
            self.assertEqual(publish.call_args.kwargs,dict(mac=MAC))
        self.publish.assert_not_called()

    def prepare_two_peers(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(update.disk,'STATE',state))
        self.enterContext(patch('parallel_slots._offline'))
        self.enterContext(patch('parallel_alpine_v2.source',return_value=b'archive'))
        peers = {'sys-openbsd':dict(mac=MAC,token='a'*32),
                 'sys-netbsd':dict(mac='52:54:00:11:33:77',token='b'*32)}
        self.enterContext(patch.object(update,'_parallel_options',return_value=dict(mac=MAC,peers=peers)))
        self.record.update(parallel_mac=MAC,parallel_helper_sha256='a'*64)
        updated = dict(self.record,parallel_peers=peers,parallel_helper_sha256=hashlib.sha256(b'archive').hexdigest())
        update.disk.read.side_effect = [self.record,updated]
        self.publish = self.enterContext(patch.object(update.disk,'update_parallel',return_value=updated))
        self.validate = self.enterContext(patch.object(subprocess,'run'))
        xml = register_sys_net.xml_for(self.config['USB_PCI_BDF'],self.record['uuid'])
        self.xml = xml.replace('<devices>',"""<devices>
            <controller type="pci" index="0" model="pcie-root"/>
            <controller type="pci" index="1" model="pcie-root-port"/>""")
        self.virsh.side_effect = ['shut off',self.xml]

    def test_both_xml_schemas_required_before_disk_publication(self):
        self.prepare_two_peers()
        for responses in ([FileNotFoundError('virt-xml-validate')],[None,subprocess.CalledProcessError(1,'validator')]):
            self.virsh.side_effect = ['shut off',self.xml]
            self.validate.side_effect = responses
            with self.assertRaises((FileNotFoundError,subprocess.CalledProcessError)):
                update.update(self.config,parallel=True)
            self.publish.assert_not_called()
        self.assertEqual(self.virsh.call_count,4)

    def test_failed_define_reports_verified_disk_and_backup(self):
        self.prepare_two_peers()
        def verify_before_publication(*args,**kwargs):
            paths = [Path(c.args[0][1]) for c in self.validate.call_args_list]
            self.assertEqual([p.name for p in paths],['sys-net.xml','proposed.xml'])
            self.assertEqual(paths[0].read_text(),self.xml)
            self.assertEqual(self.virsh.call_count,2)
            return self.publish.return_value
        self.publish.side_effect = verify_before_publication
        self.virsh.side_effect = ['shut off',self.xml,ValueError('define failed'),self.xml]
        with self.assertRaisesRegex(ValueError,'регистрация подтверждены.*портов Q35.*sys-net.xml.*define failed'):
            update.update(self.config,parallel=True)
        self.assertEqual(self.validate.call_count,2)
        self.publish.assert_called_once()
        self.assertEqual(self.virsh.call_args_list[2].args[:2],('define','--validate'))

    def test_parallel_is_opt_in_for_privileged_phase(self):
        with patch.object(update.os,'geteuid',return_value=0), patch.object(update.disk,'locked'), \
                patch.object(update.development,'check'), patch.object(update,'update') as install:
            for flag in [[],['--parallel'],['--wifi-mac','random'],['--wifi-mac','permanent']]:
                update.main([*flag,'--offline',*(self.config[k] for k in update.profiles.FIELDS)])
                install.assert_called_with(self.config,parallel=flag==['--parallel'],
                                           wifi_mac=flag[1] if len(flag)==2 else None)
            for wrong in [['--parallel'],['--parallel','--parallel'],['--offline','--parallel'],
                          ['--wifi-mac'], ['--wifi-mac','invalid'], ['--parallel','--wifi-mac','random'],
                          ['--wifi-mac','random','--wifi-mac','permanent']]:
                with self.assertRaises(ValueError):
                    update.main(wrong)

    def test_parallel_privileged_invocation_is_explicit_and_credential_free(self):
        check = self.enterContext(patch.object(update,'_parallel_options'))
        with tempfile.TemporaryDirectory() as tmp, patch.object(update.os,'geteuid',return_value=1000), \
                patch.object(update.sys.stdin,'isatty',return_value=True), patch.dict(os.environ,{},clear=True), \
                patch.object(update.development,'development'), patch.object(update.service_state,'setup_lock'), \
                patch.object(update.profiles,'STORE',Path(tmp)), patch.object(update.profiles,'current_entry',
                return_value=self.config), patch.object(subprocess,'run') as command:
            (Path(tmp)/'lock').touch()
            for flag in [[],['--parallel'],['--wifi-mac','random'],['--wifi-mac','permanent']]:
                update.main(flag)
                self.assertEqual(command.call_args.args[0],
                                 ['sudo','python3','-I','-B',str(Path(update.__file__).resolve()),*flag,
                                  '--offline',*(self.config[k] for k in update.profiles.FIELDS)])
            check.assert_called_once_with(verify=True)
            command.reset_mock()
            for wrong in [['--wifi-mac'], ['--wifi-mac','arbitrary'], ['--parallel','--wifi-mac','random'],
                          ['--wifi-mac','random','--native'],['--wifi-mac','random','--wifi-mac','permanent']]:
                with self.assertRaises(ValueError):
                    update.main(wrong)
            for name in ('SSH_CONNECTION','NETVM_INPUT_FD'):
                with patch.dict(os.environ,{name:'set'}), self.assertRaises(ValueError):
                    update.main(['--parallel'])
            command.assert_not_called()

    def test_parallel_mac_bound_to_alpine_and_same_profile_on_repeat(self):
        from parallel_profile import OPENBSD as profile
        uid = self.record['uuid']
        with patch('parallel_profile.NODES',{'sys-openbsd':profile}), \
                patch.object(profile,'load',return_value={'uuid':uid,'token':'1'*32}), \
                patch.object(profile,'check_manifest'), patch.object(profile,'receipt'), \
                patch.object(update.os.path,'lexists',return_value=True):
            self.assertEqual(update._parallel_options(),dict(mac=profile.mac(uid,'alpine')))
            self.record['parallel_mac'] = profile.mac(uid,'wan')
            self.virsh.side_effect = ['shut off',register_sys_net.xml_for(self.config['USB_PCI_BDF'],uid)]
            with patch.object(update.disk,'update_parallel') as publish, self.assertRaisesRegex(ValueError,'MAC'):
                update.update(self.config,parallel=True)
            publish.assert_not_called()

    def test_action_rejects_options_or_inherited_credentials_before_sudo(self):
        for args,extra in ((['--wifi-ssid','private'],{}),(['--wifi-mac'],{}),
                           (['--wifi-mac','private'],{}),(['--wifi-mac','random','--wifi-mac','permanent'],{}),
                           (['--wifi-mac','permanent'],{'NETVM_INPUT_FD':'4'}),([],{'NETVM_INPUT_FD':'4'})):
            result = subprocess.run([ROOT/'install.sh','--update-wifi',*args],
                                    env=dict(os.environ,**extra),capture_output=True,timeout=4)
            self.assertEqual(result.returncode,2)
            self.assertNotIn(b'private',result.stderr)
