from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import wifi_adapter as wifi

USB = 'usb:v1234p5678d0100dc00dsc00dp00icFFiscFFipFFin00'


class WifiAdapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.driver = 'kernel/drivers/net/wireless/vendor/test-usb.ko.gz'
        self.dep = 'kernel/drivers/net/wireless/vendor/common.ko.gz'
        for path in (self.driver,self.dep):
            (self.root/path).parent.mkdir(exist_ok=True,parents=True)
            (self.root/path).touch()
        (self.root/'modules.alias').write_text('alias usb:v1234p5678d*icFFiscFFipFFin* test_usb\n')
        (self.root/'modules.dep').write_text(f'{self.driver}: {self.dep}\n')

    def test_driver_and_dependencies_from_guest(self):
        self.assertEqual(wifi.modules(self.root,USB),[self.root/self.driver,self.root/self.dep])
        (self.root/self.dep).unlink()
        with self.assertRaises(ValueError):
            wifi.modules(self.root,USB)

    def test_unknown_or_wrong_interface(self):
        for alias in (USB.replace('1234','9876'), USB.replace('icFF','ic00'), 'usb:*'):
            with self.assertRaises(ValueError):
                wifi.modules(self.root,alias)

    def test_ambiguous_module(self):
        with (self.root/'modules.alias').open('a') as f:
            f.write('alias usb:v1234p5678* common\n')
        with (self.root/'modules.dep').open('a') as f:
            f.write(self.dep+':\n')
        with self.assertRaises(ValueError):
            wifi.modules(self.root,USB)

    def test_select_unbound_interface(self):
        for port in ['3-1:1.0','5-3.1:1.0']:
            (self.root/port).mkdir()
            (self.root/port/'modalias').write_text(USB)
        with self.assertRaises(ValueError):
            wifi.select('1234:5678', self.root)
        self.assertEqual(wifi.select('5-3.1:1.0',self.root),USB)

    def test_dynamic_firmware_names(self):
        available = {'linux-firmware-vendor','linux-firmware-other'}
        self.assertEqual(wifi.packages(['vendor/f.bin','vendor/foo/bar'],available),['linux-firmware-vendor'])
        self.assertEqual(wifi.packages(['fw.bin'],available),['linux-firmware-other'])
        self.assertEqual(wifi.packages([],available),[])
        for bad in ('../bad','/abs'):
            with self.assertRaises(ValueError):
                wifi.packages([bad],available)
        with self.assertRaises(ValueError):
            wifi.packages(['missing/f.bin'],set())

    def test_driver_for_other_device_type_is_rejected(self):
        (self.root/'modules.dep').write_text('kernel/drivers/net/usb/test-usb.ko.gz:\n')
        with self.assertRaises(ValueError):
            wifi.modules(self.root,USB)

    def test_failed_stage_never_reuses_previous_selection(self):
        import subprocess
        import shutil
        project = Path(__file__).resolve().parents[1]
        (self.root/'scripts').mkdir()
        (self.root/'scripts/development.sh').write_text('netvm_require_development() { return 0; }\n')
        for name in ('stage_sys_net.sh','wifi_adapter.py','alpine_image.sh','admin_key.py','pci_audit.py'):
            shutil.copyfile(project/'scripts'/name,self.root/'scripts'/name)
        (self.root/'config.env').touch()
        (self.root/'build').mkdir()
        selection = self.root/'build/sys-net-selected'
        selection.write_text('a'*64+'\n')
        key = self.root/'admin'
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',key],check=True)
        for args in (['--probe'], []):
            result = subprocess.run(['bash',self.root/'scripts/stage_sys_net.sh','nonexistent-interface',*args],
                                    env={'PATH':'/usr/bin:/bin','SSH_PUB_KEY':str(key)+'.pub'},
                                    text=True,capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('--list-adapters',result.stderr)
            self.assertEqual(bool(selection.read_text()),bool(args))

    def test_missing_after_install_is_fatal(self):
        from unittest.mock import patch
        alias = self.root/'adapter.alias'
        alias.write_text(USB)
        tree = self.root/'test-lts'
        tree.mkdir()
        def mapped(name):
            return {'/tmp/adapter.alias': alias, '/lib/modules': self.root,
                    '/etc/netvm-adapter':self.root/'receipt'}.get(name,Path(name))
        with patch.object(wifi, 'Path', side_effect=mapped), patch.object(wifi,'modules',return_value=[self.root/self.driver]), \
             patch.object(wifi,'output',side_effect=[['vendor/missing.bin'],['linux-firmware-vendor']]), \
             patch.object(wifi,'installed',return_value=False), patch.object(wifi.subprocess,'run') as apk:
            with self.assertRaisesRegex(ValueError,'missing.bin'):
                wifi.provision()
            apk.assert_called_once_with(['apk','add','linux-firmware-vendor'], check=True, timeout=600)
        self.assertFalse((self.root/'receipt').exists())

    def test_hotplug_excludes_host_and_ambiguous_devices(self):
        import wait_usb_adapter as waiter
        current = ('3-1:1.0', USB, '1234:5678', [], '-')
        before = {current[:2]}
        new = ('7-1:1.0', *current[1:])
        self.assertIsNone(waiter.added(before,[current]))
        self.assertEqual(waiter.added(before,[current,new]),new)
        for port in ('7-1:1.1','8-2:1.0'):
            with self.assertRaises(ValueError):
                waiter.added(before,[current,new,(port,*current[1:])])

    def test_hotplug_timeout(self):
        from unittest.mock import patch
        import wait_usb_adapter as waiter
        with patch.object(waiter,'interfaces',return_value=[]), patch.object(waiter.time,'monotonic',side_effect=[0,91]):
            with self.assertRaises(ValueError):
                waiter.wait()
