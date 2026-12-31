"""Only inactive XML fixtures. A guard must pass before any simulated definition."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_slots as slots

XML="""<domain type="kvm">
  <name>sys-net</name><uuid>86fc44c8-c8df-41ac-835d-82b02d46c9b0</uuid>
  <memory unit="MiB">768</memory><vcpu>1</vcpu>
  <os><type arch="x86_64" machine="pc-q35-11.1">hvm</type></os>
  <devices>
    <controller type="pci" index="0" model="pcie-root"/>
    <controller type="pci" index="1" model="pcie-root-port"/>
    <controller type="pci" index="2" model="pcie-root-port"/>
    <controller type="pci" index="3" model="pcie-root-port"/>
    <interface type="network">
      <source network="netvm-wan"/><model type="virtio"/>
      <address type="pci" domain="0x0000" bus="0x01" slot="0x00" function="0x0"/>
    </interface>
    <hostdev mode="subsystem" type="pci" managed="yes">
      <source><address domain="0x0000" bus="0x03" slot="0x00" function="0x0"/></source>
      <address type="pci" domain="0x0000" bus="0x02" slot="0x00" function="0x0"/>
    </hostdev>
  </devices>
</domain>"""


class Hotplug(unittest.TestCase):
    def setUp(self):
        self.temp=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.xml=XML
        self.uid=ET.fromstring(XML).findtext('uuid')
        self.writes=[]
        self.tamper=False

    def virsh(self,*args):
        if args[0]=='dumpxml':
            self.assertEqual(args,('dumpxml',self.uid,'--inactive'))
            return self.xml
        self.assertEqual(args[:2],('define','--validate'))
        self.xml=Path(args[-1]).read_text()
        self.writes.append(self.xml)
        if self.tamper and len(self.writes)==1:
            self.xml=self.xml.replace('netvm-wan','unexpected')

    def test_guest_bus_never_confused_with_host_bdf(self):
        self.assertEqual(slots.free_ports(ET.fromstring(XML)),{3})
        self.assertIsNone(slots.plan(XML,1))
        expanded=slots.plan(XML,2)
        slots.check_change(XML,expanded,2)
        self.assertIsNone(slots.plan(expanded,2))
        self.assertEqual(slots.free_ports(ET.fromstring(expanded)),{3,4})
        with self.assertRaises(ValueError):
            slots.check_change(XML,expanded.replace('managed="yes"','managed="no"'),2)

    def test_foreign_machine_and_invalid_controllers(self):
        for before in (XML.replace('sys-net','other'), XML.replace('pc-q35-11.1','other'),
                       XML.replace('index="3"','index="5"')):
            with self.assertRaises(ValueError):
                slots.plan(before,2)

    def test_running_guest_never_redefined(self):
        with patch.object(slots,'_offline',side_effect=ValueError('busy')), self.assertRaises(ValueError):
            slots.reserve(XML,self.uid,2,self.temp,self.virsh)
        self.assertFalse(self.writes)

    def test_prepared_files_must_match_at_publication(self):
        for name in ('sys-net.xml','proposed.xml'):
            with self.subTest(name=name),patch.object(slots,'_offline'),patch.object(slots.subprocess,'run') as validate:
                backup=slots.prepare(XML,self.uid,2,self.temp)
                self.assertEqual(validate.call_count,2)
                (backup/name).write_text('unexpected')
                with self.assertRaisesRegex(ValueError,'Изменился проверенный XML'):
                    slots.reserve(XML,self.uid,2,self.temp,self.virsh,backup=backup)
                self.assertFalse(self.writes)

    def test_guest_must_still_be_offline_after_disk_update(self):
        with patch.object(slots,'_offline',side_effect=[None,ValueError('busy')]),patch.object(slots.subprocess,'run'):
            backup=slots.prepare(XML,self.uid,2,self.temp)
            with self.assertRaisesRegex(ValueError,'busy'):
                slots.reserve(XML,self.uid,2,self.temp,self.virsh,backup=backup)
        self.assertFalse(self.writes)

    @unittest.skipUnless(shutil.which('virt-xml-validate'),'libvirt schema required')
    def test_backup_schema_and_only_missing_port(self):
        with patch.object(slots,'_offline') as check:
            slots.reserve(XML,self.uid,2,self.temp,self.virsh)
            slots.reserve(self.xml,self.uid,2,self.temp,self.virsh)
        self.assertEqual(len(self.writes),1)
        self.assertEqual(check.call_count,3)
        backup,=self.temp.glob('*/sys-net.xml')
        self.assertEqual(backup.stat().st_mode & 0o777,0o600)
        self.assertEqual(backup.read_text(),XML)

    def test_foreign_change_preserved_for_manual_review(self):
        self.tamper=True
        with patch.object(slots,'_offline'),patch.object(slots.subprocess,'run'),self.assertRaisesRegex(ValueError,'восстановление XML'):
            slots.reserve(XML,self.uid,2,self.temp,self.virsh)
        self.assertIn('unexpected',self.xml)
        self.assertEqual(len(self.writes),1)

    def test_failed_define_is_never_retried_over_concurrent_change(self):
        def concurrent(*args):
            if args[0]=='define':
                self.writes.append(args)
                self.xml=slots.plan(XML,2)
                raise ValueError('conflict')
            return self.virsh(*args)
        with patch.object(slots,'_offline'),patch.object(slots.subprocess,'run'),self.assertRaisesRegex(ValueError,'восстановление XML'):
            slots.reserve(XML,self.uid,2,self.temp,concurrent)
        self.assertEqual(len(self.writes),1)
        self.assertNotEqual(self.xml,XML)

    def test_disabled_added_port_restores_unchanged_original(self):
        def disabled(*args):
            result=self.virsh(*args)
            if args[0]=='define' and len(self.writes)==1:
                root=ET.fromstring(self.xml)
                ET.SubElement(root.find('devices/controller[@index="4"]'),'target',hotplug='off')
                self.xml=ET.tostring(root,encoding='unicode')
            return result
        with patch.object(slots,'_offline'),patch.object(slots.subprocess,'run'),self.assertRaisesRegex(ValueError,'портов'):
            slots.reserve(XML,self.uid,2,self.temp,disabled)
        self.assertEqual(self.xml,XML)
        self.assertEqual(len(self.writes),2)
