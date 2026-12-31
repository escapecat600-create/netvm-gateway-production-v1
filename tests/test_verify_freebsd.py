from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import verify_freebsd as verify


class Verify(unittest.TestCase):
    def setUp(self):
        self.ep = verify.endpoint.Endpoint('10.137.0.73',23016)
        self.enterContext(patch.object(verify.endpoint,'deployed',return_value=self.ep))

    def test_wait(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'bridge').mkdir()
            (root/'master').symlink_to(root/'bridge')
            (root/'brport').mkdir()
            state = root/'brport/state'
            state.write_text('2')
            with patch.object(verify.guest.time,'sleep',side_effect=lambda _:state.write_text('3')):
                verify.guest.wait_port(root,'bridge')
            with self.assertRaises(ValueError):
                verify.guest.wait_port(root,'other')
            for n in ('4','0'):
                state.write_text(n)
                with self.assertRaises(ValueError):
                    verify.guest.wait_port(root,'bridge',timeout=0)

    def test_compare(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            key = Path(d)/'id'
            subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True)
            row=key.with_suffix('.pub').read_text().strip()
        line=self.ep.ip+' '+' '.join(row.split()[:2])
        verify.compare_keys(line,[row])
        verify.compare_keys(line,["",row,"  "])
        for bad in ([],[row,row],['ssh-ed25519 other']):
            with self.assertRaises(ValueError):
                verify.compare_keys(line,bad)

    def test_strict_login(self):
        with tempfile.TemporaryDirectory() as d:
            key=Path(d)/'id'
            key.touch()
            with patch.dict(verify.os.environ,SSH_PUB_KEY=str(key)+'.pub'), patch.object(verify.subprocess,'run') as call:
                verify.login(self.ep.ip+' ssh-ed25519 test')
            args=call.call_args.args[0]
            self.assertIn('StrictHostKeyChecking=yes',args)
            self.assertIn('BatchMode=yes',args)
            self.assertIn('ForwardAgent=no',args)
            self.assertIn('root@'+self.ep.ip,args)
            self.assertIn('inet '+self.ep.ip+' netmask',args[-1])

    def test_login_denies_old_pin(self):
        with patch.object(verify.subprocess,'run') as command, self.assertRaises(ValueError):
            verify.login('10.137.0.10 ssh-ed25519 test')
        command.assert_not_called()

    def test_missing_live_key(self):
        with patch.object(verify.disk,'root_partition',return_value='/dev/sda5'), patch.object(verify.disk,'fish',return_value=['false']):
            self.assertIsNone(verify.disk_key())

    def cold_setup(self, answer):
        def mock(obj, name, **kwargs):
            return self.enterContext(patch.object(obj,name,**kwargs))
        self.enterContext(patch('builtins.input',return_value=answer))
        xml = '<domain><name>sys-firewall</name><uuid>uuid</uuid></domain>'
        mock(verify,'virsh',side_effect=lambda cmd,*args: '' if cmd=='list' else xml)
        mock(verify.disk,'verify_disk')
        mock(verify.deploy,'postcheck')
        self.enterContext(patch.object(verify.cold,'POWER',Path(self.enterContext(tempfile.TemporaryDirectory()))/'journal'))
        mock(verify.cold,'_identity',return_value={'uuid':'uuid','xml':verify.cold.hashlib.sha256(xml.encode()).hexdigest()})
        mock(verify.cold,'check_disk_chain')
        mock(verify.cold,'_instance',return_value=['boot','1'])
        mock(verify.cold,'state',side_effect=lambda uuid:'shut off' if self.action.call_count==1 else 'running')
        self.action=mock(verify.lan,'virsh')

    def test_cancel_cold(self):
        self.cold_setup('')
        with self.assertRaises(ValueError):
            verify.cold_key('uuid',{}, {})
        self.action.assert_not_called()

    def test_restart_after_missing(self):
        self.cold_setup('COLD')
        with patch.object(verify,'disk_key',return_value=None), self.assertRaisesRegex(ValueError,'не найден'):
            verify.cold_key('uuid',{}, {})
        self.action.assert_called_with('start','uuid')

    def test_explicit_pin(self):
        with tempfile.TemporaryDirectory() as d:
            pin = Path(d)/'pin'
            self.assertFalse(verify.accepted(pin,'original'))
            with patch('builtins.input',return_value='TRUST'):
                verify.approve(pin,'original')
            self.assertFalse(pin.exists())
            with patch('builtins.input',return_value='PIN'):
                verify.approve(pin,'original')
                with self.assertRaises(FileExistsError):
                    verify.approve(pin,'other')
            self.assertTrue(verify.accepted(pin,'original'))
            with self.assertRaises(ValueError):
                verify.accepted(pin,'other')
            pin.chmod(0o644)
            with self.assertRaises(ValueError):
                verify.accepted(pin,'original')

    def test_reject_pin_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'pin'
            path.symlink_to(Path(d)/'missing')
            with self.assertRaises(ValueError):
                verify.accepted(path,'original')
