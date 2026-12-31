import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import register_sys_net as reg
import sys_net_disk as disk
import topology
import ssh_access as access
import endpoint
import recovery
import transition

BDF = '0000:03:00.2'
UUID = '12345678-1234-1234-1234-123456789abc'


class Wiring(unittest.TestCase):
    def test_bad_drives(self):
        xml = reg.xml_for(BDF,UUID)
        topology.domain(xml,'sys-net',BDF)
        for before, after in (('qcow2','raw'),('sys-net.qcow2','other.qcow2'),
                              ('</devices>',"<disk device='cdrom'/></devices>")):
            with self.assertRaises(ValueError):
                topology.domain(xml.replace(before,after),'sys-net',BDF)
        root = ET.fromstring(xml)
        root.find('devices').remove(root.find('devices/disk'))
        with self.assertRaises(ValueError):
            topology.domain(ET.tostring(root),'sys-net',BDF)

    def test_extra_tap(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ('virbr-netvm','virbr-netwan'):
            (tmp/name/'brif').mkdir(parents=True)
        xml = """<domain><devices><interface><source network="netvm-wan" bridge="virbr-netwan"/>
                 <target dev="vnet42"/></interface></devices></domain>"""
        (tmp/'virbr-netwan/brif/vnet42').touch()
        topology.check_members([xml],tmp)
        (tmp/'virbr-netvm/brif/eth0').touch()
        with self.assertRaises(ValueError):
            topology.check_members([xml],tmp)


@unittest.skipUnless(shutil.which('qemu-img') and shutil.which('virt-xml-validate'),'libvirt tools')
class Registration(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))/'registration'
        root.mkdir(mode=0o700)
        self.source = root/'source'
        subprocess.run(['qemu-img','create','-q','-f','qcow2',str(self.source),'4M'],check=True)
        self.sha = disk.digest(self.source)
        self.enterContext(patch.multiple(disk,STATE=root,RECORD=root/'record',DISK=root/'disk'))
        self.xml = ''
        self.fail = ''
        self.count = 0
        self.enterContext(patch.object(reg,'check'))
        self.enterContext(patch.object(reg,'check_autostart'))
        self.enterContext(patch.object(reg,'virsh',side_effect=self.virsh))
        # A blank, standalone QCOW2 fixture has no guest filesystem.
        self.check_wifi = self.enterContext(patch.object(disk,'check_wifi'))
        self.enterContext(patch.object(disk,'check_doas',return_value=False))
        run = subprocess.run
        def safe(args,**kw):
            if args[0]=='restorecon':
                if self.fail=='restorecon':
                    raise OSError('restorecon')
                return
            self.assertIn(args[0],['virt-xml-validate','qemu-img'])
            return run(args,**kw)
        self.enterContext(patch.object(subprocess,'run',side_effect=safe))

    def virsh(self,cmd,*args):
        if cmd=='list':
            return 'sys-net' if self.xml and len(args)==2 else ''
        if cmd=='define':
            self.count += 1
            self.xml = Path(args[-1]).read_text()
            if self.fail=='define':
                raise OSError('define')
            return
        return {'dumpxml':self.xml, 'domstate':'shut off','net-list':'netvm-wan',
                'net-dumpxml':"<network><name>netvm-wan</name><bridge name='virbr-netwan'/></network>"}[cmd]

    def register(self):
        reg.register(self.source,self.sha,{'USB_PCI_BDF':BDF})

    def test_legacy_registration_is_never_promoted(self):
        self.register()
        record = disk.read()
        helper = record.pop('wifi_helper_sha256')
        self.assertEqual(helper,disk.digest(Path(disk.__file__).with_name('netvm_wifi.py')))
        self.assertEqual(record.pop('wifi_control'),disk.WIFI_CONTROL)
        self.assertEqual(self.check_wifi.call_args.args[1],helper)
        for phase in ('pending','registered','starting','started'):
            with self.subTest(phase=phase):
                disk.save(dict(record,phase=phase))
                original = disk.RECORD.read_bytes()
                with self.assertRaisesRegex(ValueError,'веб-панель'):
                    self.register()
                for running in (False,True):
                    with self.assertRaisesRegex(ValueError,'веб-панель'):
                        disk.verified(record['uuid'],record['config'],running=running,reconcile=True)
                self.assertEqual(original,disk.RECORD.read_bytes())
        self.assertEqual(self.count,1)

    def test_unverified_cli_blocks_registration_and_later_starts(self):
        self.check_wifi.side_effect = ValueError('legacy')
        with self.assertRaisesRegex(ValueError,'legacy'):
            self.register()
        self.assertFalse(disk.RECORD.exists())
        self.assertFalse(disk.DISK.exists())
        self.assertEqual(self.count,0)
        self.check_wifi.side_effect = None
        self.register()
        record = disk.read()
        self.check_wifi.side_effect = ValueError('legacy')
        for phase in ('registered', 'started'):
            disk.save(dict(record,phase=phase))
            with self.assertRaisesRegex(ValueError,'legacy'):
                disk.verified(record['uuid'],record['config'])

    def test_resume(self):
        for failure in ('restorecon','define'):
            self.fail = failure
            with self.assertRaisesRegex(OSError,failure):
                self.register()
            self.assertEqual(disk.read()['phase'],'pending')
            self.assertEqual(disk.digest(disk.DISK),self.sha)
        self.fail = ''
        self.register()
        self.register()
        self.assertEqual(self.count,1)
        uuid = disk.read()['uuid']
        disk.verified(uuid,{'USB_PCI_BDF':BDF})
        with disk.DISK.open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(ValueError,'First boot'):
            disk.verified(uuid,{'USB_PCI_BDF':BDF})
        disk.DISK.unlink()
        disk.DISK.symlink_to(self.source)
        with self.assertRaises(ValueError):
            disk.verified(uuid,{'USB_PCI_BDF':BDF})

    def test_publication_sync_failures_resume_without_early_define(self):
        images = disk.STATE/'images'
        images.mkdir()
        self.enterContext(patch.object(disk,'DISK',images/'disk'))
        fsync = os.fsync
        def interrupt(fd):
            st = os.fstat(fd)
            if os.path.samestat(st,images.stat()):
                self.assertEqual(self.count,0)
                if not disk.DISK.exists():
                    self.assertFalse(disk.RECORD.exists())
                    if failure == 'staging directory':
                        raise OSError(failure)
                    return fsync(fd)
                self.assertEqual(disk.read()['phase'],'pending')
                if disk.DISK.stat().st_nlink == 2:
                    if failure == 'both names':
                        raise OSError(failure)
                else:
                    raise OSError('published directory')
            elif disk.DISK.exists() and os.path.samestat(st,disk.DISK.stat()):
                self.assertEqual(st.st_nlink,1)
                if failure == 'published file':
                    raise OSError(failure)
            return fsync(fd)
        for failure in ('staging directory','both names','published file','published directory'):
            with self.subTest(failure=failure), patch.object(os,'fsync',side_effect=interrupt):
                with self.assertRaisesRegex(OSError,failure):
                    self.register()
                self.assertEqual(self.count,0)
                if failure == 'staging directory':
                    self.assertFalse(disk.RECORD.exists())
                    self.assertEqual(list(images.iterdir()),[])
                    continue
                record = disk.read()
                self.assertEqual(record['phase'],'pending')
                self.assertEqual(disk.identity(disk.DISK),record['file'])
                self.assertEqual((images/record['temporary']).exists(),failure=='both names')
        self.register()
        self.assertEqual(self.count,1)
        self.assertEqual(disk.read()['phase'],'registered')
        self.assertEqual(disk.identity(disk.DISK),record['file'])

    def test_pending_copy_with_unexpected_links_is_preserved(self):
        save = disk.save
        def interrupted(record):
            save(record)
            raise OSError('receipt sync')
        with patch.object(disk,'save',side_effect=interrupted), self.assertRaisesRegex(OSError,'receipt sync'):
            self.register()
        temp = disk.DISK.parent/disk.read()['temporary']
        marker = disk.STATE/'sys-net-copy.json'
        note = json.loads(marker.read_text())
        reg.write_json(marker,dict(note,file=[1,2]))
        with self.assertRaisesRegex(ValueError,'marker differs'):
            self.register()
        self.assertTrue(marker.exists())
        self.assertEqual(disk.identity(temp),note['file'])
        reg.write_json(marker,note)
        extra = temp.with_name('extra')
        extra.hardlink_to(temp)
        with self.assertRaisesRegex(ValueError,'Interrupted copy'):
            self.register()
        self.assertFalse(marker.exists())
        self.assertFalse(disk.DISK.exists())
        disk.DISK.hardlink_to(temp)
        with self.assertRaisesRegex(ValueError,'Temporary link'):
            self.register()
        self.assertEqual(temp.stat().st_nlink,3)
        self.assertEqual(self.count,0)
        extra.unlink()
        self.register()
        self.assertFalse(temp.exists())
        self.assertEqual(disk.DISK.stat().st_nlink,1)
        self.assertEqual(self.count,1)

    def abandon_copy(self):
        # Exit the child in the middle of copying, bypassing Python cleanup.
        def partial(src,dst):
            dst.write(src.read(8192))
            dst.flush()
            os._exit(23)
        pid = os.fork()
        if not pid:
            try:
                with patch.object(reg.shutil,'copyfileobj',side_effect=partial):
                    reg.publish(self.source,{})
            finally:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]),23)
        marker = disk.STATE/'sys-net-copy.json'
        note = json.loads(marker.read_text())
        temp = disk.DISK.parent/note['temporary']
        self.assertEqual(disk.identity(temp),note['file'])
        self.assertEqual(temp.stat().st_size,8192)
        self.assertFalse(disk.RECORD.exists())
        return marker,temp

    def test_interrupted_initial_copy_cleans_only_recorded_inode(self):
        marker,temp = self.abandon_copy()
        other = temp.with_name('.netvm-copy-foreign')
        other.write_bytes(b'other')
        self.register()
        self.assertFalse(marker.exists())
        self.assertFalse(temp.exists())
        self.assertEqual(other.read_bytes(),b'other')
        self.assertEqual(disk.digest(disk.DISK),self.sha)
        self.assertEqual(self.count,1)

    def test_interrupted_initial_copy_rejects_replaced_or_shared_file(self):
        marker,temp = self.abandon_copy()
        other = temp.with_name('other')
        other.hardlink_to(temp)
        with self.assertRaisesRegex(ValueError,'temporary disk changed'):
            self.register()
        self.assertTrue(temp.samefile(other))
        temp.unlink()
        temp.touch(mode=0o600)
        with self.assertRaisesRegex(ValueError,'temporary disk changed'):
            self.register()
        self.assertTrue(temp.exists())
        self.assertTrue(marker.exists())
        self.assertFalse(disk.DISK.exists())
        self.assertEqual(self.count,0)

    def test_copy_never_begins_before_marker_commit(self):
        with patch.object(reg,'write_json',side_effect=OSError('marker write')), \
             patch.object(reg.shutil,'copyfileobj') as copy, self.assertRaisesRegex(OSError,'marker write'):
            self.register()
        copy.assert_not_called()
        self.assertFalse(disk.RECORD.exists())
        self.assertEqual(list(disk.DISK.parent.glob('.netvm-copy-*')),[])

    def test_receipt_write_failure_cleans_only_our_unpublished_copy(self):
        def fail(record):
            temp = disk.DISK.parent/record['temporary']
            if replaced:
                temp.unlink()
                temp.symlink_to(self.source)
            raise OSError('receipt write')
        for replaced in (False,True):
            with self.subTest(replaced=replaced), patch.object(disk,'save',side_effect=fail):
                with self.assertRaisesRegex(OSError,'receipt write'):
                    self.register()
                self.assertFalse(disk.RECORD.exists())
                self.assertFalse(disk.DISK.exists())
                copies = list(disk.DISK.parent.glob('.netvm-*'))
                if replaced:
                    self.assertEqual([path.readlink() for path in copies],[self.source])
                else:
                    self.assertEqual(copies,[])
                self.assertEqual(self.count,0)

    def test_bad_image_never_starts(self):
        self.register()
        with disk.DISK.open('ab') as stream:
            stream.write(b'changed')
        def query(cmd,*args):
            if cmd=='dumpxml':
                return self.xml if args[0]=='sys-net' else '''<domain><name>sys-firewall</name><uuid>fw</uuid><devices>
                  <interface type="network"><source network="netvm-isolated"/><model type="virtio"/></interface>
                  <interface type="network"><source network="netvm-wan"/><model type="virtio"/></interface>
                  </devices></domain>'''
            if cmd=='domstate':
                return 'running' if args[0]=='sys-firewall' else 'shut off'
            return {'list':'','net-dumpxml':'','net-list':'netvm-isolated\nnetvm-wan'}[cmd]
        with patch.object(topology,'virsh',side_effect=query) as virsh, patch.object(topology,'network'), \
             patch.object(topology,'check_autostart'), patch.object(topology,'live_members'), \
             patch.object(topology,'check'), patch('builtins.input',return_value='y'), \
             patch('prepare_lan.routes',return_value={'-4':[{'dst':'default'}],'-6':[]}):
            with self.assertRaisesRegex(ValueError,'First boot'):
                topology.verify({'USB_PCI_BDF':BDF},initial_state='shut off',
                                expected={'sys-firewall':'fw','sys-net':disk.read()['uuid']})
            self.assertFalse(any(c.args[0]=='start' for c in virsh.call_args_list))

    def test_first_boot_interrupted(self):
        self.register()
        record=dict(disk.read(),phase='starting')
        disk.save(record)
        with disk.DISK.open('ab') as stream:
            stream.write(b'guest changes')
        with self.assertRaisesRegex(ValueError,'First boot'):
            disk.verified(record['uuid'],record['config'],reconcile=True)
        def query(cmd,*args):
            return {'dumpxml':self.xml, 'domstate':'running'}[cmd]
        with patch.object(topology,'virsh',side_effect=query) as virsh, \
             patch.object(topology,'check') as check, patch.object(topology,'live_members'):
            check.side_effect=ValueError('bad driver')
            with self.assertRaisesRegex(ValueError,'bad driver'):
                topology.reconcile_running(record['config'])
            self.assertEqual(disk.read()['phase'],'starting')
            check.side_effect=None
            topology.reconcile_running(record['config'])
            self.assertEqual(disk.read()['phase'],'started')
            check.assert_called_with(record['config'],running=True)
            self.assertFalse(any(c.args[0]=='start' for c in virsh.call_args_list))

    def test_foreign(self):
        disk.DISK.write_text('other')
        with self.assertRaises(ValueError):
            self.register()
        self.assertEqual(disk.DISK.read_text(),'other')
        self.assertFalse(disk.RECORD.exists())

    def test_wrong_uuid(self):
        self.register()
        self.xml = self.xml.replace(disk.read()['uuid'],UUID)
        with self.assertRaisesRegex(ValueError,'UUID'):
            self.register()


class Access(unittest.TestCase):
    def setUp(self):
        self.ep = endpoint.Endpoint('10.137.0.44',19457)
        self.enterContext(patch.object(endpoint,'deployed',return_value=self.ep))

    def test_radio_wait_uses_bound_wpa_socket_without_directory_access(self):
        self.enterContext(patch('ssh_access.observe_wifi'))
        with patch.object(access,'pinned',return_value=(UUID,None,'known')), \
             patch.object(access,'identity',return_value=UUID), patch.object(access,'configure'), \
             patch.object(access,'wifi_request'), patch.object(access.subprocess,'run') as run:
            access.main(['wifi'],wait_radio=True)
        wait, = [call.args[0][-1] for call in run.call_args_list if call.args[0][-2]==access.NET]
        self.assertIn('/proc/net/unix',wait)
        self.assertNotIn('test -S',wait)
        # Exercise the actual Alpine shell condition with a single local iteration.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root/'grep').symlink_to(shutil.which('grep'))
        wait = (wait.replace('/run/netvm-radio-error','radio-error')
                    .replace('/sys/class/net/wlan0/phy80211','phy80211')
                    .replace('/sys/bus/usb/devices/','usb/')
                    .replace('/proc/net/unix','unix'))
        self.assertNotIn('/sys/',wait)
        shell = '''seq() { echo 1; }
sleep() { :; }
ip() { test "$*" = "-br link show wlan0"; }
''' + wait
        sock = '/run/wpa_supplicant/wlan0'
        for path, radio, ok in [(sock,True,True),('/var'+sock,True,True),
                                (sock+'1',True,False),('/other'+sock,True,False),
                                (sock,False,False)]:
            with self.subTest(path=path,radio=radio):
                (root/'unix').write_text('0000: 00000002 00000000 00000000 0002 01 123 '+path+'\n')
                if radio:
                    (root/'phy80211').touch()
                else:
                    (root/'phy80211').unlink(missing_ok=True)
                result = subprocess.run(['/bin/sh','-c',shell],cwd=root,env={'PATH':str(root)},
                                        capture_output=True,text=True,timeout=3)
                self.assertEqual(result.returncode,0 if ok else 1,result.stderr)
                self.assertEqual(result.stderr,'' if ok else 'wlan0 or wpa_supplicant missing\n')
        (root/'usb/3-0:1.0').mkdir(parents=True)
        for plugged in (False,True):
            if plugged:
                (root/'usb/3-1').mkdir()
            result = subprocess.run(['/bin/sh','-c',shell.replace('echo 1;', 'echo 10;')],cwd=root,
                                    env={'PATH':str(root)},capture_output=True,text=True,timeout=3)
            self.assertEqual(result.returncode,1)
            self.assertEqual('Вставьте' in result.stdout,not plugged)
            self.assertEqual('Оставьте' in result.stdout,plugged)

    def test_mismatch(self):
        scan = subprocess.CompletedProcess([],0,access.NET+' ssh-ed25519 abc','')
        with patch.object(access.subprocess,'run',return_value=scan), \
             patch.object(access,'output',return_value='ssh-ed25519 def'), \
             patch.object(sys.stdin,'isatty',return_value=True), patch.object(access.verify,'approve') as approve:
            with self.assertRaises(ValueError):
                access.first_net(['ssh'],UUID,None,self.ep.ip)
            approve.assert_not_called()

    def test_alpine_ssh_banner_is_not_part_of_the_key(self):
        key = access.NET+' ssh-ed25519 abc'
        scan = subprocess.CompletedProcess([],0,'# '+access.NET+':22 SSH-2.0-OpenSSH\n'+key+'\n','')
        with patch.object(access.subprocess,'run',return_value=scan), \
             patch.object(access,'output',return_value='ssh-ed25519 abc'), \
             patch.object(sys.stdin,'isatty',return_value=True), patch.object(access,'identity',return_value=UUID), \
             patch.object(access.verify,'compare_keys') as compare, patch.object(access.verify,'approve') as approve, \
             patch.object(access.verify,'accepted',return_value=True):
            access.first_net(['ssh'],UUID,None,self.ep.ip)
        compare.assert_called_once_with(key,['ssh-ed25519 abc'],access.NET)
        approve.assert_called_once_with(None,key,persistent=True)

    def test_config(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root/'key').touch()
        with patch.dict(access.os.environ,SSH_PUB_KEY=str(root/'key.pub')):
            access.configure(root/'config',root/'fw',root/'net',self.ep.ip)
        for host, key in [(self.ep.ip,'fw'),(access.NET,'net')]:
            settings = access.output('ssh','-G','-T','-F',str(root/'config'),host)
            self.assertIn('userknownhostsfile '+str(root/key),settings)
            self.assertIn('stricthostkeychecking true',settings)
            if host==access.NET:
                self.assertIn('proxyjump root@'+self.ep.ip,settings.replace('[','').replace(']',''))

    # DEPRECATED. CGI disabled.
    # def test_wrong_page(self):
    #     with patch.object(access.http.client,'HTTPConnection') as conn:
    #         response = conn.return_value.getresponse.return_value
    #         response.status = 200
    #         response.read.return_value = b'wrong page'
    #         with self.assertRaises(ValueError):
    #             access.check_panel(8080)

    def test_dns_answer_required_before_configure(self):
        self.enterContext(patch('ssh_access.observe_wifi'))
        # A mocked role invocation must not compete with a real installation's lock.
        sandbox = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(access.ROOT/'ansible/roles',sandbox/'ansible/roles')
        (sandbox/'socks-blocklist.txt').write_text('blocked.test\n')
        for name in ('ansible.cfg','site.yml'):
            shutil.copyfile(access.ROOT/'ansible'/name,sandbox/'ansible'/name)
        self.enterContext(patch.object(access,'ROOT',sandbox))
        page = b'NETVM_WIFI_OK\n'
        self.enterContext(patch.object(access.socks_auth,'load',return_value=None))
        host = dict(ansible_host=self.ep.ip,socks_port=self.ep.port,upstream_dns='9.9.9.9')
        data = {'all':{'hosts':{'sys-firewall':host}}}
        self.enterContext(patch.object(access,'inventory_v1',return_value=data))
        for answer, ok in [(';; rcode: SERVFAIL',False), (';; rcode: NOERROR',False),
                           (';; rcode: NOERROR\n;; ANSWER SECTION:\npkg.freebsd.org. 60 IN A 1.1.1.1\n',True)]:
            with patch.object(access,'pinned',return_value=('id',None,'known')), \
                 patch.object(access,'identity',return_value='id'),patch.object(access,'configure'), \
                 patch.object(access,'output',return_value=answer), \
                 patch.object(access.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout=page)) as run:
                if ok:
                    access.main(['configure'])
                else:
                    with self.assertRaises(ValueError):
                        access.main(['configure'])
                self.assertEqual(sum(call.args[0][0]=='ansible-playbook' for call in run.call_args_list),
                                 2 if ok else 0)

    def test_https_fail(self):
        with patch.object(recovery,'command',return_value='302') as command:
            with self.assertRaises(RuntimeError):
                recovery.check_connectivity()
            self.assertEqual(command.call_count,2)

    def test_same_socks_on_timeout(self):
        route = dict(dev='virbr-netvm',prefsrc='10.137.0.2',dst=self.ep.ip)
        pair = dict(user='proxy-client',password=' :$"\\#@ ')
        for credentials in (None,pair):
            with patch.object(transition.socks_auth,'load',return_value=credentials) as load, \
                    patch.object(transition,'require_auth') as check, \
                    patch.object(transition,'run',side_effect=[json.dumps([route]),subprocess.TimeoutExpired('curl',5),
                                 f'1.1.1.1\n200 10.137.0.2 {self.ep.ip} {self.ep.port}']) as run:
                transition.probe(self.ep)
                load.assert_called_once_with(self.ep)
                first,second = run.call_args_list[1:]
                self.assertEqual(first.args[:-1],second.args[:-1])
                self.assertEqual(first.kwargs,second.kwargs)
                self.assertIn(self.ep.uri,first.args)
                if credentials is None:
                    check.assert_not_called()
                    self.assertNotIn('--config',first.args)
                else:
                    self.assertEqual(check.call_count,2)
                    self.assertEqual(first.args[-4:-1],('--socks5-basic','--config','-'))
                    self.assertNotIn(pair['user'],' '.join(first.args))
                    self.assertNotIn(pair['password'],' '.join(first.args))
                    self.assertEqual(first.kwargs['data'],'proxy-user = '+json.dumps(pair['user']+':'+pair['password'])+'\n')
        with patch.object(transition.socks_auth,'load',return_value=pair), \
                patch.object(transition,'require_auth',side_effect=ValueError('iponly')), \
                patch.object(transition,'run',return_value=json.dumps([route])) as run:
            with self.assertRaisesRegex(ValueError,'iponly'):
                transition.probe(self.ep)
            self.assertEqual(run.call_count,1)
