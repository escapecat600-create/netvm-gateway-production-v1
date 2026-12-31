"""Installer paths with isolated fake commands. No DNF or network calls."""
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Install(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bin = Path(tmp.name)
        for cmd in ('bash', 'dirname', 'python3'):
            (self.bin / cmd).symlink_to('/usr/bin/' + cmd)
        # A simulated failure must never replace the operator's last-failed.log.
        self.project = self.bin/'project'
        (self.project/'scripts').mkdir(parents=True)
        for file in ('install.sh','config.env','scripts/run_log.py','scripts/deploy_tools.sh','scripts/endpoint.py',
                     'scripts/firewall_os.py','scripts/state_file.py','scripts/verified_download.py',
                     'scripts/development.py','scripts/service_state.py','scripts/profiles.py','scripts/locations.py','scripts/pci_audit.py','scripts/uplink.py'):
            shutil.copy(ROOT/file,self.project/file)
        self.log = self.bin/'commands'
        self.stub('sudo', 'echo "$*" >> "$LOG"; exit 42')
        self.stub('curl', 'echo "$*" >> "$LOG"; [[ "$*" != *.asc ]]')

    def stub(self, cmd, script):
        p = self.bin / cmd
        p.write_text('#!/bin/bash\n' + script + '\n')
        p.chmod(0o700)

    def invoke(self, action):
        return subprocess.run([self.project/'install.sh', action], cwd=self.project, capture_output=True, text=True,
                              env=dict(os.environ, PATH=str(self.bin), LOG=str(self.log)))

    def test_check_only(self):
        result = self.invoke('--check-tools')
        self.assertEqual(result.returncode, 1)
        self.assertIn('opentofu ansible-core /usr/bin/virt-customize', result.stdout)
        self.assertFalse(self.log.exists())

    def test_package_transaction_failure(self):
        self.stub('tofu', 'exit 1')
        helper=self.project/'scripts/development.py'
        lock=self.bin/'mode.lock'
        lock.touch()
        helper.write_text(helper.read_text().replace('/run/netvm-transition.lock',str(lock)))
        writer=self.bin/'writer.lock'
        writer.touch()
        services=self.project/'scripts/service_state.py'
        services.write_text(services.read_text().replace('/run/netvm-setup.lock',str(writer)))
        self.stub('sudo', 'if [[ $1 == python3 ]]; then exit 0; fi; echo "$*" >> "$LOG"; exit 42')
        result = self.invoke('--install-tools')
        self.assertEqual(result.returncode, 42)
        args = self.log.read_text().split()
        self.assertEqual(args[:2], ['dnf', 'install'])
        self.assertNotIn('opentofu', args)
        self.assertNotIn('-y', args)
        self.assertEqual(args.count('openssh-clients'), 1)

    def test_check_downloads(self):
        result = self.invoke('--check-downloads')
        self.assertEqual(result.returncode, 1)
        urls = self.log.read_text().splitlines()
        self.assertEqual(len(urls), 5)
        self.assertTrue(all('-fsSIL' in row for row in urls))
        self.assertIn('.qcow2.asc', result.stderr)

    def test_openbsd_downloads_use_selected_iso_and_service_source(self):
        for path in (ROOT/'scripts').glob('*.py'):
            shutil.copyfile(path,self.project/'scripts'/path.name)
        (self.project/'services/socks').mkdir(parents=True)
        shutil.copy(ROOT/'services/socks/profile.json',self.project/'services/socks')
        (self.project/'infra').mkdir()
        profile = self.project/'infra/netvm-firewall.auto.tfvars.json'
        profile.write_text('{"firewall_os":"openbsd"}')
        profile.chmod(0o600)
        result = self.invoke('--check-downloads')
        self.assertIn('.qcow2.asc',result.stderr)
        urls = self.log.read_text()
        self.assertIn('OpenBSD/8.0/amd64/install80.iso',urls)
        self.assertIn('3proxy-1.0.6.tar.gz',urls)
        self.assertNotIn('FreeBSD',urls)
