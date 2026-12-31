"""OS selection, image publication and release cache. Only temporary local files."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from jinja2 import Environment, StrictUndefined

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import cli_options
import endpoint
import firewall_os as guest
import prepare_openbsd as image
from state_file import write_json
import verified_download as release


PAIR = endpoint.Endpoint('10.137.0.49', 54321)
ADMIN = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' + 'A'*43
HOST = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' + 'B'*43
DATA = b'synthetic image'
DIGEST = hashlib.sha256(DATA).hexdigest()
RECORD = dict(version='8.0',lan_ip=PAIR.ip,admin=ADMIN,host_key=HOST,base_sha256=DIGEST)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root/'infra').mkdir()
        (self.root/'build').mkdir(mode=0o700)
        self.choice = self.root/guest.SELECTION
        self.receipt = self.root/guest.RECEIPT
        self.enterContext(patch.dict(os.environ,SUDO_UID=str(os.getuid())))
        self.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected process')))


class Selection(Fixture):
    def test_setup_cli_checks_existing_os_before_any_secret_prompt(self):
        self.enterContext(patch.object(endpoint,'ROOT',self.root))
        prompt = self.enterContext(patch.object(cli_options,'secret',side_effect=AssertionError('unexpected prompt')))
        args = ['--firewall-os','openbsd','--socks-ip',PAIR.ip,'--socks-port',str(PAIR.port)]
        self.assertEqual(cli_options.parse('--setup',args),
                         dict(firewall_os='openbsd',address=dict(ip=PAIR.ip,port=PAIR.port)))
        self.assertFalse(self.choice.exists())
        (self.root/'infra/terraform.tfstate').touch()
        with self.assertRaises(cli_options.InvalidOption):
            cli_options.parse('--setup',args+['--wifi-ssid','temporary'])
        prompt.assert_not_called()
        self.assertFalse(self.choice.exists())

    def test_selection_not_repeated_or_combined_with_runtime_commands(self):
        self.enterContext(patch.object(endpoint,'ROOT',self.root))
        for action,args in (('--setup',['--firewall-os','freebsd','--firewall-os','openbsd']),
                            ('--setup',['--firewall-os','invalid']),
                            ('--dev',['--firewall-os','openbsd']),
                            ('--wifi',['--firewall-os','openbsd']),
                            ('configure',['--firewall-os','openbsd'])):
            with self.subTest(action=action), self.assertRaises(SystemExit) as exc:
                cli_options.parse(action,args)
            self.assertEqual(exc.exception.code,2)
        self.assertFalse(self.choice.exists())

    def test_existing_freebsd_installation_stays_implicit(self):
        for marker in ('infra/terraform.tfstate','infra/terraform.tfstate.backup',
                       'infra/.terraform.tfstate.lock.info','build/freebsd-power.json'):
            with self.subTest(marker=marker):
                path = self.root/marker
                path.touch()
                self.assertEqual(guest.choose(None,self.root,save=True),'freebsd')
                self.assertEqual(guest.choose('freebsd',self.root,save=True),'freebsd')
                with self.assertRaises(ValueError):
                    guest.choose('openbsd',self.root,save=True)
                self.assertFalse(self.choice.exists())
                path.unlink()

    def test_preview_then_save_once_and_resume(self):
        self.assertEqual(guest.current(self.root),'freebsd')
        self.assertEqual(guest.choose('openbsd',self.root),'openbsd')
        self.assertFalse(self.choice.exists())
        self.assertEqual(guest.choose('openbsd',self.root,save=True),'openbsd')
        first = self.choice.stat()
        self.assertEqual(first.st_mode & 0o777,0o600)
        self.assertEqual(json.loads(self.choice.read_text()),{'firewall_os':'openbsd'})
        for requested in (None,'openbsd'):
            self.assertEqual(guest.choose(requested,self.root,save=True),'openbsd')
        for requested in ('freebsd','OpenBSD','',False,[]):
            with self.subTest(requested=requested), self.assertRaises(ValueError):
                guest.choose(requested,self.root,save=True)
        self.assertEqual(self.choice.stat().st_ino,first.st_ino)

    def test_saved_default_is_also_fixed(self):
        self.assertEqual(guest.choose(None,self.root,save=True),'freebsd')
        with self.assertRaises(ValueError):
            guest.choose('openbsd',self.root,save=True)

    def test_invalid_selection_never_falls_back_to_freebsd(self):
        self.choice.touch(mode=0o600)
        for value in ('','null','{}','[]','{"firewall_os":[]}','{"firewall_os":"linux"}',
                      '{"firewall_os":"openbsd","firewall_os":"freebsd"}',
                      '{"firewall_os":"freebsd","unexpected":true}',' '*4096+'{}'):
            self.choice.write_text(value)
            with self.subTest(value=value[:32]), self.assertRaises(ValueError):
                guest.choose(None,self.root,save=True)
            self.assertEqual(self.choice.read_text(),value)
        self.choice.unlink()
        self.receipt.touch()
        with self.assertRaises(ValueError):
            guest.current(self.root)

    def test_private_regular_files_required_for_both_records(self):
        guest.choose('openbsd',self.root,save=True)
        write_json(self.receipt,RECORD)
        for path in (self.choice,self.receipt):
            with self.subTest(path=path):
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    guest.receipt(PAIR,ADMIN,self.root)
                path.chmod(0o600)
                other = path.rename(path.with_suffix('.other'))
                path.symlink_to(other)
                with self.assertRaises((ValueError,OSError)):
                    guest.receipt(PAIR,ADMIN,self.root)
                path.unlink()
                other.rename(path)

    def test_selection_never_published_through_symlinked_infra(self):
        infra = self.root/'infra'
        other = infra.rename(self.root/'other')
        infra.symlink_to(other,target_is_directory=True)
        with self.assertRaises(ValueError):
            guest.choose('openbsd',self.root,save=True)
        self.assertFalse((other/guest.SELECTION.name).exists())

    def test_receipt_digest_key_and_endpoint_binding(self):
        guest.choose('openbsd',self.root,save=True)
        write_json(self.receipt,RECORD)
        expected = hashlib.sha256(self.receipt.read_bytes()).hexdigest()
        self.assertEqual(guest.receipt(PAIR,ADMIN+' local label',self.root,expected_hash=expected),RECORD)
        with self.assertRaises(ValueError):
            guest.receipt(PAIR,ADMIN,self.root,expected_hash='0'*64)
        for field,value in (('version','7.9'),('lan_ip','10.137.0.99'),('admin',HOST),
                            ('host_key',ADMIN),('host_key','ssh-rsa fake'),('host_key',HOST+'\n'+ADMIN),
                            ('base_sha256','X'*64),('base_sha256',False),('other',True)):
            write_json(self.receipt,dict(RECORD,**{field:value}))
            with self.subTest(field=field), self.assertRaises(ValueError):
                guest.receipt(PAIR,ADMIN,self.root)
        self.receipt.write_text('{"admin":"duplicate",'+json.dumps(RECORD)[1:])
        with self.assertRaises(ValueError):
            guest.receipt(PAIR,ADMIN,self.root)


class Installation(Fixture):
    def setUp(self):
        super().setUp()
        guest.choose('openbsd',self.root,save=True)
        write_json(self.root/endpoint.PROFILE,PAIR.variables())
        self.pub = self.root/'admin.pub'
        self.pub.write_text(ADMIN+' test\n')
        self.base = self.root/'base.qcow2'
        self.stage = self.root/'stage'
        self.marker = self.root/image.PENDING
        self.info = {'virtual-size':8*1024**3,'format':'qcow2'}
        self.owner = '0:qemu:640'
        self.enterContext(patch.object(image,'BASE',self.base))
        image_os = self.enterContext(patch.object(image,'os',wraps=os,
                                                  O_DIRECTORY=os.O_DIRECTORY,O_NOFOLLOW=os.O_NOFOLLOW))
        image_os.geteuid.return_value = 1000
        self.enterContext(patch.object(image.admin_key,'public_key',return_value=self.pub))
        self.run = self.enterContext(patch.object(image,'privileged',side_effect=self.privileged))
        self.fetch = self.enterContext(patch.object(image,'fetch',return_value=self.root/'test.iso'))
        self.builder = Mock(side_effect=self.build)
        self.enterContext(patch.dict(sys.modules,openbsd_image=SimpleNamespace(build=self.builder)))

    def build(self,iso,path,ip,key):
        self.assertEqual((iso,ip,key),(self.fetch.return_value,PAIR.ip,ADMIN))
        path.write_bytes(DATA)
        return HOST+' root@sys-firewall'

    def privileged(self,cmd,*args):
        path = args[-1]
        if cmd == 'test':
            ok = {('!','-e'):not path.exists(), ('!','-L'):not path.is_symlink(),
                  ('-f',):path.is_file()}[args[:-1]]
            if not ok:
                raise subprocess.CalledProcessError(1,'test')
        elif cmd == 'stat':
            self.assertEqual(args[:-1],('-c','%u:%G:%a'))
            return self.owner
        elif cmd == 'sha256sum':
            return release.sha256(path)
        elif cmd == 'qemu-img':
            if args[0]=='info':
                return json.dumps(self.info)
            self.assertEqual(args,('check','-q','-f','qcow2',path))
        elif cmd == 'mktemp':
            self.stage = Path(str(path).removesuffix('XXXXXXXX')+'Ab12cd34')
            self.assertEqual(self.stage.parent,self.root)
            self.stage.touch(mode=0o600,exist_ok=False)
            return str(self.stage)
        elif cmd == 'find':
            self.assertEqual(args,(self.root,'-mindepth','1','-maxdepth','1',
                                   '-name',args[6],'-printf','%y:%i:%n'))
            path = self.root/args[6]
            if os.path.lexists(path):
                st = path.lstat()
                kind = 'l' if path.is_symlink() else 'f' if path.is_file() else 'd'
                return f'{kind}:{st.st_ino}:{st.st_nlink}'
        elif cmd == 'sync':
            self.assertEqual(path,self.root)
            self.assertTrue(all(p.exists() for p in args))
        elif cmd == 'install':
            self.assertEqual(path,self.stage)
            self.assertEqual(args[:-2],('-o','root','-g','qemu','-m','0640'))
            path.write_bytes(args[-2].read_bytes())
        elif cmd == 'ln':
            self.assertEqual(args,('-T',self.stage,self.base))
            os.link(self.stage,self.base)
        elif cmd == 'unlink':
            self.assertEqual(path,self.stage)
            self.stage.unlink()
        else:
            self.assertIn(cmd,('getent','restorecon'))
        return ''

    def test_publish_once_then_reverify_without_rebuilding(self):
        image.prepare(self.root)
        self.assertEqual(self.base.read_bytes(),DATA)
        self.assertFalse(self.stage.exists())
        self.assertFalse(self.marker.exists())
        self.assertEqual(guest.receipt(PAIR,ADMIN,self.root),RECORD)
        self.run.reset_mock()
        image.prepare(self.root)
        self.fetch.assert_called_once_with(self.root,image.ISO_URL,image.ISO_SHA256)
        self.builder.assert_called_once()
        self.assertIn(('qemu-img','check','-q','-f','qcow2',self.base),[c.args for c in self.run.call_args_list])
        self.assertFalse(any(c.args[0] in ('install','ln') for c in self.run.call_args_list))

    def interrupt(self,at):
        def stop(cmd,*args):
            if cmd=='ln' and at=='before-link':
                raise InterruptedError(at)
            result = self.privileged(cmd,*args)
            if ((cmd=='ln' and at=='after-link') or (cmd=='unlink' and at=='after-unlink')
                    or (cmd=='sync' and args[0]==self.base and at=='before-receipt')):
                raise InterruptedError(at)
            return result
        self.run.side_effect = stop
        with self.assertRaises(InterruptedError):
            image.prepare(self.root)
        self.run.side_effect = self.privileged
        self.assertEqual(self.marker.stat().st_mode & 0o777,0o600)
        self.assertEqual(json.loads(self.marker.read_text())['record'],RECORD)
        self.assertEqual(self.stage.exists(),at!='after-unlink')
        self.assertEqual(self.base.exists(),at!='before-link')
        self.assertEqual(self.receipt.exists(),at=='after-unlink')

    def resume(self):
        inode = (self.base if self.base.exists() else self.stage).stat().st_ino
        self.run.reset_mock()
        image.prepare(self.root)
        self.builder.assert_called_once()
        self.fetch.assert_called_once()
        self.assertEqual(self.base.stat().st_ino,inode)
        self.assertEqual(self.base.stat().st_nlink,1)
        self.assertEqual(guest.receipt(PAIR,ADMIN,self.root),RECORD)
        self.assertFalse(self.stage.exists() or self.marker.exists())
        self.assertFalse(any(c.args[0]=='install' for c in self.run.call_args_list))

    def test_interruption_before_link_resumes_same_verified_disk(self):
        self.interrupt('before-link')
        self.resume()
        self.assertIn(('ln','-T',self.stage,self.base),[c.args for c in self.run.call_args_list])

    def test_interruption_after_link_keeps_both_names_until_receipt(self):
        self.interrupt('after-link')
        self.resume()
        self.assertFalse(any(c.args[0]=='ln' for c in self.run.call_args_list))

    def test_interruption_after_cleanup_requires_matching_final_receipt(self):
        self.interrupt('after-unlink')
        write_json(self.receipt,dict(RECORD,base_sha256='0'*64))
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.assertTrue(self.marker.exists())
        write_json(self.receipt,RECORD)
        self.resume()

    def test_no_space_for_receipt_resumes_without_reinstall(self):
        def no_space(path,*args,**kwargs):
            if path==self.receipt:
                raise OSError('no space left')
            write_json(path,*args,**kwargs)
        with patch.object(image,'write_json',side_effect=no_space), self.assertRaises(OSError):
            image.prepare(self.root)
        self.assertTrue(self.base.samefile(self.stage) and self.marker.exists())
        self.resume()

    def test_journal_write_failure_before_publication_removes_only_stage(self):
        with patch.object(image,'write_json',side_effect=OSError('no space left')), self.assertRaises(OSError):
            image.prepare(self.root)
        self.assertFalse(any(os.path.lexists(p) for p in (self.base,self.marker,self.stage,self.receipt)))

    def test_journal_sync_error_after_link_keeps_stage_until_durable_retry(self):
        def partial_write(*args,**kwargs):
            write_json(*args,**kwargs)
            raise OSError('directory fsync failed')
        with patch.object(image,'write_json',side_effect=partial_write), self.assertRaises(OSError):
            image.prepare(self.root)
        with patch.object(image,'sync_directory',side_effect=OSError('sync failed')), self.assertRaises(OSError):
            image.prepare(self.root)
        self.assertTrue(self.stage.exists() and self.marker.exists())
        self.assertFalse(self.base.exists() or self.receipt.exists())
        self.resume()

    def test_cleanup_error_leaves_receipt_and_marker_for_retry(self):
        def deny_unlink(cmd,*args):
            if cmd=='unlink':
                raise subprocess.CalledProcessError(1,'sudo')
            return self.privileged(cmd,*args)
        self.run.side_effect = deny_unlink
        with self.assertRaises(subprocess.CalledProcessError):
            image.prepare(self.root)
        self.run.side_effect = self.privileged
        self.assertTrue(self.stage.samefile(self.base) and self.marker.exists())
        receipt_inode = self.receipt.stat().st_ino
        self.resume()
        self.assertEqual(self.receipt.stat().st_ino,receipt_inode)

    def test_unsafe_journal_rejected_before_root_calls(self):
        self.interrupt('before-link')
        self.run.reset_mock()
        other = self.marker.rename(self.root/'other')
        self.marker.symlink_to(other)
        with self.assertRaises(OSError):
            image.prepare(self.root)
        self.marker.unlink()
        other.rename(self.marker)
        self.marker.chmod(0o644)
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.run.assert_not_called()
        self.marker.chmod(0o600)
        self.resume()

    def test_journal_never_adopts_another_base_even_if_identical(self):
        self.interrupt('before-link')
        self.base.write_bytes(DATA)
        other = self.base.stat().st_ino
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.assertEqual(self.base.stat().st_ino,other)
        self.assertTrue(self.marker.exists() and self.stage.exists())
        self.assertFalse(self.receipt.exists())
        self.builder.assert_called_once()

    def test_changed_disk_key_or_journal_never_accepted(self):
        self.interrupt('after-link')
        note = json.loads(self.marker.read_text())
        self.base.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.base.write_bytes(DATA)
        for invalid in (dict(note,stage='../outside'),dict(note,inode='0'),dict(note,other=True),
                        dict(note,record=dict(RECORD,host_key=HOST[:-1]+'C'))):
            with self.subTest(invalid=invalid):
                write_json(self.marker,invalid)
                with self.assertRaises(ValueError):
                    image.prepare(self.root)
                self.assertTrue(self.base.samefile(self.stage))
                self.assertFalse(self.receipt.exists())
        write_json(self.marker,note)
        self.resume()

    def test_missing_stage_before_publication_does_not_regenerate_host_key(self):
        self.interrupt('before-link')
        self.stage.unlink()
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.assertTrue(self.marker.exists())
        self.assertFalse(self.receipt.exists() or self.base.exists())
        self.builder.assert_called_once()

    def test_drift_between_attempts_requires_original_profile_and_no_state(self):
        self.interrupt('before-receipt')
        state = self.root/'infra/terraform.tfstate'
        state.touch()
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        state.unlink()
        self.pub.write_text(HOST)
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.pub.write_text(ADMIN)
        write_json(self.root/endpoint.PROFILE,endpoint.LEGACY.variables())
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.assertTrue(self.base.samefile(self.stage))
        self.assertFalse(self.receipt.exists())
        write_json(self.root/endpoint.PROFILE,PAIR.variables())
        self.resume()

    def test_refuse_unrecorded_base_or_dangling_link(self):
        self.base.write_bytes(DATA)
        with self.assertRaises(subprocess.CalledProcessError):
            image.prepare(self.root)
        self.assertEqual(self.base.read_bytes(),DATA)
        self.base.unlink()
        self.base.symlink_to(self.root/'gone')
        with self.assertRaises(subprocess.CalledProcessError):
            image.prepare(self.root)
        self.fetch.assert_not_called()
        self.builder.assert_not_called()

    def test_bad_record_or_changed_base_never_rebuilt(self):
        self.base.write_bytes(b'changed')
        write_json(self.receipt,RECORD)
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.base.write_bytes(DATA)
        self.owner = '0:other:640'
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.run.reset_mock()
        self.pub.write_text(HOST)
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.run.assert_not_called()
        self.fetch.assert_not_called()
        self.builder.assert_not_called()

    def test_invalid_stage_is_removed_before_publication(self):
        for changes in ({'virtual-size':1}, {'backing-filename':'foreign.qcow2'}, {'encrypted':True},
                        {'snapshots':[{}]}, {'format-specific':{'data':{'data-file':'external'}}}):
            with self.subTest(changes=changes):
                self.info = {'virtual-size':8*1024**3,'format':'qcow2',**changes}
                with self.assertRaises(ValueError):
                    image.prepare(self.root)
                self.assertFalse(any(p.exists() for p in (self.stage,self.base,self.receipt)))

    def test_concurrent_base_publication_preserves_winner(self):
        def race(*args):
            self.base.write_bytes(b'other writer')
            return self.build(*args)
        self.builder.side_effect = race
        with self.assertRaises((FileExistsError,subprocess.CalledProcessError)):
            image.prepare(self.root)
        self.assertEqual(self.base.read_bytes(),b'other writer')
        self.assertFalse(self.receipt.exists() or self.stage.exists())

    def test_receipt_appears_during_build_stops_before_publishing_disk(self):
        def race(*args):
            self.receipt.write_text('other writer')
            return self.build(*args)
        self.builder.side_effect = race
        with self.assertRaises(ValueError):
            image.prepare(self.root)
        self.assertEqual(self.receipt.read_text(),'other writer')
        self.assertFalse(self.base.exists() or self.stage.exists())
        self.assertFalse(any(c.args[0]=='install' for c in self.run.call_args_list))

    def test_existing_or_concurrent_state_aborts_before_publication(self):
        for name in ('terraform.tfstate','terraform.tfstate.backup','.terraform.tfstate.lock.info'):
            marker = self.root/'infra'/name
            with self.subTest(name=name):
                marker.touch()
                with self.assertRaises(ValueError):
                    image.prepare(self.root)
                marker.unlink()
                def race(*args):
                    marker.touch()
                    return self.build(*args)
                self.builder.side_effect = race
                with self.assertRaises(ValueError):
                    image.prepare(self.root)
                marker.unlink()
                self.assertFalse(self.base.exists() or self.receipt.exists())

    def test_drift_while_installer_runs(self):
        for changed in ('admin','ip','os','host_key'):
            with self.subTest(changed=changed):
                def race(*args):
                    key = self.build(*args)
                    if changed=='admin':
                        self.pub.write_text(HOST)
                    elif changed=='ip':
                        write_json(self.root/endpoint.PROFILE,endpoint.LEGACY.variables())
                    elif changed=='os':
                        write_json(self.choice,{'firewall_os':'freebsd'})
                    else:
                        return ADMIN
                    return key
                self.builder.side_effect = race
                with self.assertRaises(ValueError):
                    image.prepare(self.root)
                self.assertFalse(self.base.exists() or self.receipt.exists())
                self.pub.write_text(ADMIN)
                write_json(self.choice,{'firewall_os':'openbsd'})
                write_json(self.root/endpoint.PROFILE,PAIR.variables())


class Downloads(Fixture):
    def setUp(self):
        super().setUp()
        self.path = self.root/'build/releases/install80.iso'
        self.curl = self.enterContext(patch.object(release.subprocess,'run',side_effect=self.download))

    def download(self,args,*,check):
        self.assertTrue(check)
        self.assertEqual(args[:2],['curl','-q'])
        for flag in ('--proto','--proto-redir'):
            self.assertEqual(args[args.index(flag)+1],'=https')
        self.assertEqual(args[-3:-1],[image.ISO_URL,'-o'])
        Path(args[-1]).write_bytes(DATA)

    def fetch(self,digest=DIGEST):
        return release.fetch(self.root,image.ISO_URL,digest)

    def test_download_then_reverify_cache_and_reject_corruption(self):
        self.assertEqual(self.fetch(),self.path)
        self.assertEqual(self.fetch(),self.path)
        self.path.write_bytes(b'wrong')
        with self.assertRaises(ValueError):
            self.fetch()
        self.assertEqual(self.path.read_bytes(),b'wrong')
        self.curl.assert_called_once()

    def test_failed_validation_never_publishes(self):
        with self.assertRaises(ValueError):
            self.fetch('0'*64)
        self.assertFalse(list(self.path.parent.iterdir()))

    def test_user_group_umask_does_not_create_invalid_cached_release(self):
        previous = os.umask(0o002)
        try:
            path = self.fetch()
        finally:
            os.umask(previous)
        self.assertFalse(path.stat().st_mode & 0o022)
        self.assertEqual(self.fetch(),path)
        self.curl.assert_called_once()

    def test_links_and_writable_cache_rejected(self):
        self.path.parent.mkdir(mode=0o700)
        other = self.root/'other.iso'
        other.write_bytes(DATA)
        self.path.symlink_to(other)
        with self.assertRaises(ValueError):
            self.fetch()
        self.path.unlink()
        self.path.write_bytes(DATA)
        self.path.chmod(0o666)
        with self.assertRaises(ValueError):
            self.fetch()
        self.path.parent.chmod(0o777)
        with self.assertRaises(ValueError):
            self.fetch()
        self.curl.assert_not_called()

    def test_no_cache_is_created_inside_unsafe_build_directory(self):
        build = self.root/'build'
        build.chmod(0o777)
        with self.assertRaises(ValueError):
            self.fetch()
        self.assertFalse(self.path.parent.exists())
        build.chmod(0o700)
        other = build.rename(self.root/'other')
        build.symlink_to(other,target_is_directory=True)
        with self.assertRaises(ValueError):
            self.fetch()
        self.assertFalse((other/'releases').exists())
        self.curl.assert_not_called()

    def test_concurrent_publication_preserves_winner(self):
        def race(*args,**kwargs):
            self.download(*args,**kwargs)
            self.path.write_bytes(b'other writer')
        self.curl.side_effect = race
        with self.assertRaises(FileExistsError):
            self.fetch()
        self.assertEqual(self.path.read_bytes(),b'other writer')


class GatewayRules(unittest.TestCase):
    def test_interface_mapping_and_ipv4_normalization_on_both_systems(self):
        env = Environment(undefined=StrictUndefined)
        for os_name,role,lan,wan,seed in (
                ('freebsd','freebsd_gateway','vtnet0','vtnet1',True),
                ('openbsd','openbsd_socks','vio0','vio1',False)):
            with self.subTest(os=os_name):
                profile = guest.SYSTEMS[os_name]
                self.assertEqual((profile.lan,profile.wan,profile.seed),(lan,wan,seed))
                self.assertEqual(profile.base.name,os_name+'-base.qcow2')
                source = (ROOT/'ansible/roles'/role/'templates/pf.conf.j2').read_text()
                rendered = env.from_string(source).render(
                    lan_ip=PAIR.ip,socks_port=PAIR.port,upstream_gw='10.137.1.1',
                    wan_ip='10.137.1.2',allow_direct_dns=False)
                rules = [s.strip() for s in rendered.splitlines() if s.strip() and not s.startswith('#')]
                for field in (lan,wan,PAIR.ip,str(PAIR.port)):
                    self.assertIn(field,rendered)
                block = rules.index('block drop log all')
                self.assertIn('set reassemble yes',rules[:block])
                self.assertIn('match inet all scrub (random-id)',rules[:block])
                self.assertIn('match inet proto tcp all scrub (random-id reassemble tcp)',rules[:block])
                self.assertFalse(any(s.startswith('pass ') for s in rules[:block]))
                self.assertFalse(any(opt in s for s in rules for opt in ('no-df','max-mss','port 53')))
