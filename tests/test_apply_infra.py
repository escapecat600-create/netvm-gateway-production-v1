"""No system calls to libvirt or OpenTofu."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import apply_infra as app

FILE = '/run/netvm-plan.12345678/first.tfplan'
SHA = 'a'*64


class Apply(unittest.TestCase):
    def setUp(self):
        self.invoke = self.enterContext(patch.object(subprocess,'run'))
        self.read = self.enterContext(patch.object(app.plan,'run'))
        self.read.side_effect = lambda *a: {'stat':'0:700', 'sha256sum':SHA, 'tofu':'{}'}.get(a[1],'')
        self.enterContext(patch.object(app.sys.stdin,'isatty',return_value=True))
        self.enterContext(patch.dict(app.os.environ, SSH_CONNECTION='', SSH_PUB_KEY='/tmp/example.pub'))
        self.enterContext(patch.object(Path,'is_file',return_value=True))
        self.enterContext(patch.object(Path,'read_text',return_value='key'))
        self.enterContext(patch.object(app.plan,'review'))
        self.checked = self.enterContext(patch.object(app.plan,'check_parameters',return_value=app.endpoint.LEGACY))
        self.deployed = self.enterContext(patch.object(app.endpoint,'deployed',return_value=app.endpoint.LEGACY))
        self.enterContext(patch.object(app,'backup'))
        self.before = self.enterContext(patch.object(app,'preflight',return_value=({'-4':[],'-6':[]},{})))
        self.after = self.enterContext(patch.object(app,'postcheck'))

    def test_digest(self):
        with self.assertRaises(ValueError):
            app.deploy(FILE, 'b'*64)
        self.invoke.assert_not_called()

    def test_guest_lan_address_cannot_overlap_host_or_foreign_tap(self):
        pair=app.endpoint.Endpoint('10.137.0.143',65535)
        bridge=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (bridge/'brif').mkdir()
        links=[dict(ifname=app.lan.BRIDGE,addr_info=[dict(local='10.137.0.2')])]
        with patch.object(app.lan,'run',side_effect=lambda *cmd:json.dumps(links)):
            app.check_free_address(pair,bridge)
            links.append(dict(ifname='extra',addr_info=[dict(local=pair.ip)]))
            with self.assertRaisesRegex(ValueError,'уже используется'):
                app.check_free_address(pair,bridge)
            links.pop()
            (bridge/'brif'/'other').touch()
            with self.assertRaisesRegex(ValueError,'посторонние'):
                app.check_free_address(pair,bridge)

    def test_cancel(self):
        with patch('builtins.input',return_value=''), self.assertRaises(ValueError):
            app.deploy(FILE,SHA)
        self.assertEqual(self.invoke.call_count,1)
        self.assertIn('show', self.invoke.call_args.args[0])

    def test_changed_plan(self):
        with patch('builtins.input',return_value='APPLY'), patch.object(app,'verify_file',side_effect=[None,ValueError()]), self.assertRaises(ValueError):
            app.deploy(FILE,SHA)
        self.assertEqual(self.invoke.call_count,1)

    def test_confirm(self):
        with patch('builtins.input',return_value='APPLY'):
            app.deploy(FILE,SHA)
        self.assertEqual(self.before.call_count,2)
        self.assertEqual(self.invoke.call_args.args[0], [*app.TOFU,'apply','-input=false','-no-color',FILE])
        self.after.assert_called_once()
        self.deployed.assert_called_once()

    def test_pair_changed_during_confirmation(self):
        self.checked.side_effect = [app.endpoint.LEGACY, app.endpoint.Endpoint('10.137.0.4',14231)]
        with patch('builtins.input',return_value='APPLY'),self.assertRaisesRegex(ValueError,'SOCKS'):
            app.deploy(FILE,SHA)
        self.assertEqual(self.invoke.call_count,1)
        self.after.assert_not_called()

    def test_partial(self):
        self.invoke.side_effect = [None,subprocess.CalledProcessError(1,'fake')]
        with patch('builtins.input',return_value='APPLY'), self.assertRaises(subprocess.CalledProcessError):
            app.deploy(FILE,SHA)
        self.assertEqual(self.invoke.call_count,2)
        self.after.assert_not_called()
