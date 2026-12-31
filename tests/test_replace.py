from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import replace_freebsd as r


class Replace(unittest.TestCase):
    def test_receipt(self):
        text = '[OK] Проверенная автономная копия /tmp/a/standalone.qcow2\nSHA-256 '+'a'*64+'\n[OK] Прежняя ВМ запущена. Замена не выполнялась.\n'
        self.assertEqual(r.backup_digest(Path('/tmp/a'),text),'a'*64)
        for bad in (text.replace('/tmp/a','/tmp/b'),text+'[FAIL]',text+text):
            with self.assertRaises(ValueError):
                r.backup_digest(Path('/tmp/a'),bad)

    def test_new_plan(self):
        data = {'resource_changes':[{'address':'test','change':{'actions':['no-op']}}]}
        r.same_changes(data,data)
        with self.assertRaises(ValueError):
            r.same_changes(data,{'resource_changes':[{'address':'test','change':{'actions':['delete']}}]})

    def test_reconstruct(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            base=str(folder/'base.qcow2')
            source=str(folder/'standalone.qcow2')
            run=r.plan.run
            for path in (base,source):
                run('qemu-img','create','-f','qcow2',path,'32M')
            run('qemu-io','-f','qcow2','-c','write -P 23 0 4096',base)
            run('qemu-io','-f','qcow2','-c','write -P 42 8192 4096',source)
            with patch.object(r.plan,'BASE',base),patch.object(r.plan,'run',side_effect=lambda *cmd:run(*cmd[1:])):
                r.rehearse(folder)

    def setup_mocks(self,answer):
        def mock(obj,name,**kwargs):
            return self.enterContext(patch.object(obj,name,**kwargs))
        self.enterContext(patch('builtins.input',return_value=answer))
        mock(r.plan,'run',return_value='xml')
        mock(r,'virsh',side_effect=lambda cmd,*a: {'dumpxml':'xml','domuuid':'uuid','list':'','snapshot-list':''}[cmd])
        mock(r.deploy,'postcheck')
        mock(r.cold,'check_files',return_value='save.tfplan')
        self.enterContext(patch.object(r.cold,'POWER',Path(self.enterContext(tempfile.TemporaryDirectory()))/'journal'))
        mock(r.cold,'state',side_effect=lambda uuid:'shut off' if self.action.call_count==1 else 'running')
        mock(r.cold,'_identity',return_value={'uuid':'uuid','xml':r.cold.hashlib.sha256(b'xml').hexdigest()})
        mock(r.cold,'check_disk_chain')
        mock(r.cold,'_instance',return_value=['boot','1'])
        mock(r.cold,'backup')
        self.rehearse=mock(r,'rehearse')
        self.action=mock(r.lan,'virsh')
        self.apply=mock(r.subprocess,'run')

    def test_cancel(self):
        self.setup_mocks('')
        with self.assertRaisesRegex(ValueError,'Отмена'):
            r.replace(Path('/tmp'),'digest','uuid',{}, {})
        self.action.assert_not_called()
        self.apply.assert_not_called()

    def test_failed_rehearsal(self):
        self.setup_mocks('REPLACE sys-firewall')
        self.rehearse.side_effect=ValueError('bad copy')
        with self.assertRaisesRegex(ValueError,'bad copy'):
            r.replace(Path('/tmp'),'digest','uuid',{}, {})
        self.action.assert_called_with('start','uuid')
        self.apply.assert_not_called()

    def test_partial_apply(self):
        self.setup_mocks('REPLACE sys-firewall')
        self.apply.side_effect=OSError('partial')
        with self.assertRaisesRegex(OSError,'partial'):
            r.replace(Path('/tmp'),'digest','uuid',{}, {})
        self.action.assert_called_once_with('shutdown','uuid','--mode','acpi')
        self.apply.assert_called_once()
        self.assertEqual(r.cold.power_record()['phase'],'applying')
        with self.assertRaisesRegex(ValueError,'замена'):
            r.cold.resume('uuid')
        self.action.assert_called_once_with('shutdown','uuid','--mode','acpi')
