"""A role selects a driver. The caller supplies an independent authenticated copy."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import disk_audit as audit


class Audit(unittest.TestCase):
    def setUp(self):
        self.build = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.build/'private'
        self.folder.mkdir(mode=0o700)
        self.image = self.folder/'copy.qcow2'
        self.image.write_bytes(b'QFI\xfb\0\0\0\x03'+bytes(96))
        self.image.chmod(0o600)
        self.expected = audit.qcow.digest(self.image)
        self.load = self.enterContext(patch.object(audit,'import_module'))
        self.check = self.load.return_value.check
        self.check.return_value = {'p1':'PASS','p3':'PASS'}
        self.enterContext(patch.object(audit.os,'geteuid',return_value=1000))
        self.enterContext(redirect_stdout(io.StringIO()))

    def invoke(self,role='uplink',base=None):
        return audit.audit(self.build,role,self.image,self.expected,base)

    def report(self):
        path, = self.build.glob('disk-audit-*/summary.json')
        self.assertFalse(path.stat().st_mode & 0o077)
        return json.loads(path.read_text())

    def test_exact_partitions_and_verified_sha(self):
        self.assertEqual(self.invoke(),0)
        self.assertEqual(self.report(),dict(role='uplink',status='PASS',sha256=self.expected,
                                            partitions=self.check.return_value))
        self.load.assert_called_once_with('check_alpine_fs')

    def test_dynamic_roles(self):
        node = audit.gateway_nodes.ADDITIONAL[0]
        from dataclasses import replace
        again = replace(node,role='gateway-7',name='extra')
        with patch.object(audit.gateway_nodes,'ADDITIONAL',(node,again)):
            self.assertEqual(audit.platform(again.role),node.system)
            self.assertEqual(audit.platform(node.role),node.system)
            with self.assertRaises(ValueError):
                audit.platform(again.name)

    def test_no_missing_or_duplicate_base(self):
        with patch.object(audit.firewall_os,'current',return_value='freebsd'):
            for role,base in [('primary',None),('primary',self.image),('uplink',self.image)]:
                with self.assertRaises(ValueError):
                    self.invoke(role,base)
        with patch.object(audit.firewall_os,'current',return_value='openbsd'), self.assertRaises(ValueError):
            self.invoke('primary')
        self.load.assert_not_called()

    def test_links_external_files_and_wrong_sha_refused_before_driver(self):
        self.expected = '0'*64
        with self.assertRaises(ValueError):
            self.invoke()
        for index in (15,19,79):
            data = bytearray(b'QFI\xfb\0\0\0\x03'+bytes(96))
            data[index]=4
            self.image.write_bytes(data)
            self.expected=audit.qcow.digest(self.image)
            with self.assertRaisesRegex(ValueError,'автономная'):
                self.invoke()
        link = self.folder/'link'
        os.link(self.image,link)
        with self.assertRaisesRegex(ValueError,'ссылок'):
            self.invoke()
        link.unlink()
        self.image.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'владельцу'):
            self.invoke()
        self.load.assert_not_called()

    def test_changed_during_check(self):
        def changed(*args):
            self.image.write_bytes(self.image.read_bytes()+b'x')
            return {'p1':'PASS','p3':'PASS'}
        self.check.side_effect=changed
        with self.assertRaisesRegex(ValueError,'изменилась'):
            self.invoke()
        self.assertEqual(self.report()['status'],'FAIL')

    def test_missing_partition(self):
        self.check.return_value={'p3':'PASS'}
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.report()['status'],'FAIL')

    def test_interrupted_is_incomplete(self):
        self.check.side_effect=KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.invoke()
        self.assertEqual(self.report()['status'],'INCOMPLETE')

    def test_no_command_line_in_report(self):
        self.check.side_effect=subprocess.CalledProcessError(1,['private'])
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertNotIn('private',str(self.report()))
