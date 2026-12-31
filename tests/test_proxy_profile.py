"""Pinned service inputs without host downloads, a guest, or a live package manager."""
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import gateway_service as service


class ServiceProfile(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_platform_versions(self):
        for system,release,version in [('freebsd','15.1','0.9.5_2'),('openbsd','8.0','1.0.6'),
                                       ('netbsd','11.1','1.0.6')]:
            self.assertEqual(service.expected_release(system),release)
            self.assertEqual(service.expected_version(system),version)
        with self.assertRaises(ValueError):
            service.expected_version('alpine')

    def test_missing_assets_do_not_break_import_or_allow_deployment(self):
        script = self.root/'scripts/gateway_service.py'
        script.parent.mkdir()
        shutil.copy(service.__file__,script)
        spec = importlib.util.spec_from_file_location('detached_service',script)
        detached = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(detached)
        with self.assertRaises(ValueError):
            detached.prepare_source(self.root,detached.SERVICES['socks']['freebsd'])

    def test_reject_unsafe_substitutions_before_staging(self):
        path = self.root/'profile.json'
        for section,key,value in [('freebsd_pkg','url',"https://pkg.freebsd.org/'"),
                                  ('source','url','http://example.test/3proxy.tar.gz'),
                                  ('source','version','2.3.4'),('source','sha256','incorrect'),
                                  ('releases','netbsd','11.1;exit 0'),('freebsd_pkg','version',None)]:
            data = json.loads(service.PROFILE_FILE.read_bytes())
            data[section][key] = value
            path.write_text(json.dumps(data))
            with self.subTest(section=section,key=key),self.assertRaises(ValueError):
                service.read_profile(path)

    def test_freebsd_snapshot_does_not_download_on_the_host(self):
        shutil.copytree(ROOT/'ansible',self.root/'ansible')
        path = self.root/service.PACKAGE
        path.parent.mkdir(parents=True)
        name = 'roles/freebsd_gateway/files/3proxy.pkg'
        with patch.object(service,'fetch',side_effect=AssertionError('unexpected network')):
            files = service.snapshot(self.root,'socks',os_id='freebsd')
            self.assertNotIn(name,files)
            tasks = files['roles/freebsd_gateway/tasks/main.yml'].decode()
            for key in ('version','url','sha256','binary_sha256'):
                self.assertIn(service.PROFILE['freebsd_pkg'][key],tasks)
            self.assertNotIn('pkg install -y 3proxy',tasks)
            path.write_bytes(b'wrong')
            with self.assertRaises(ValueError):
                service.snapshot(self.root,'socks',os_id='freebsd')
            with patch.object(service,'verify_package') as verify:
                cached = service.snapshot(self.root,'socks',os_id='freebsd')
                verify.assert_called_with(cached[name])
            path.write_bytes(b'changed')
            self.assertEqual(cached[name],b'wrong')
