"""Synthetic journal windows, selected profile and USB sysfs. No host access."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import host_watch as watch


def row(message, stamp=100000000, **fields):
    data = dict(MESSAGE=message, __REALTIME_TIMESTAMP=str(stamp), SYSLOG_IDENTIFIER='kernel',
                _TRANSPORT='kernel', PRIORITY='6')
    data.update(fields)
    return json.dumps(data).encode()


class HostWatch(unittest.TestCase):
    def setUp(self):
        self.run = self.enterContext(patch.object(subprocess,'run'))

    def collect(self,*lines,rc=0,stderr=b''):
        self.run.return_value = subprocess.CompletedProcess([],rc,b'\n'.join(lines),stderr)
        return watch.collect(100,160)

    def test_usb_alert_only_for_selected_controller_and_trusted_probe(self):
        profile=dict(USB_PCI_BDF='0000:53:01.2',USB_PCI_ID='cafe:0001',USB_PCI_PATH='path')
        device=Path('/sys/devices/pci0000:00')/profile['USB_PCI_BDF']
        msg=f'checking bus 32, device 2: "{device}/usb32/32-1"'
        def probe(text=msg,**fields):
            return row(text, SYSLOG_IDENTIFIER='mtp-probe',_TRANSPORT='syslog',
                       **(dict(_COMM='mtp-probe',_UID='0')|fields))
        with patch.object(watch.profiles,'current_entry',return_value=profile) as entry, \
             patch.object(watch.pci,'PCI',device.parent), patch.object(Path,'resolve',return_value=device), \
             patch.object(watch.pci,'identity',return_value=('cafe:0001','path')):
            self.collect(row('usb 32-1: new high-speed USB device'))
            entry.assert_not_called()
            self.assertEqual(self.collect(probe(),probe(_SYSTEMD_UNIT='systemd-udevd.service'))['counts'],
                             {'uplink_usb_attach_warning':1})
            self.assertFalse(self.collect(probe(_UID='1000'),probe(_COMM='other'),
                                          probe(_SYSTEMD_UNIT='other.service'),probe(msg.replace('01.2','01.1')),
                                          probe(msg.replace('usb32','usb33')))['counts'])
            entry.side_effect=ValueError('private')
            self.assertEqual(self.collect(probe())['gaps'],{'uplink_usb_profile':1})

    def test_exact_half_open_interval_and_source(self):
        msg = 'PM: suspend entry (s2idle)'
        result = self.collect(row(msg,99999999),row(msg),row(msg,159999999),row(msg,160000000),
                              row(msg,_TRANSPORT='stdout'))
        self.assertEqual(result,dict(counts={'kernel_sleep':2},roles={},gaps={}))
        cmd, = self.run.call_args.args
        self.assertEqual(cmd[0],'journalctl')
        for arg in ('--system','--since=@100','--until=@160','--output=json'):
            self.assertIn(arg,cmd)
        for args in ((1,1),(True,2),(-1,0),(2,1)):
            with self.assertRaises(ValueError):
                watch.collect(*args)
        self.run.assert_called_once()

    def test_virt_control_only_for_registered_roles(self):
        def event(name,reason='crashed',result='success',transport='audit'):
            return row(f'VIRT_CONTROL pid=5 op=stop reason={reason} vm="{name}" uuid=secret res={result}',
                       _TRANSPORT=transport,_AUDIT_TYPE_NAME='VIRT_CONTROL',SYSLOG_IDENTIFIER='audit')
        name = watch.registry.UPLINK
        self.assertEqual(self.collect(event(name),event(name,'shutdown'),event('unknown'),
                                      event(name,transport='stdout'),event(name,result='failed')),
                         dict(counts={},roles={'uplink':{'stop':1,'crash':1,'stop_failed':1}},gaps={}))

    def test_diagnostics_have_no_text(self):
        result = self.collect(row('xhci_hcd secret timeout'),row('AMD-Vi: IOMMU error secret'),
                              row('virbr-test: failure secret'),row('vfio-pci failed secret'),
                              row('machine check: fatal'),row('qemu unexpected error secret',_TRANSPORT='journal',
                                  _SYSTEMD_UNIT='virtqemud.service'),
                              row("System returned from sleep operation 'suspend'.",_TRANSPORT='journal',
                                  SYSLOG_IDENTIFIER='systemd-sleep',_SYSTEMD_UNIT='systemd-suspend.service'),
                              row('PM: suspend exit'))
        self.assertEqual(result['counts'],dict(xhci_error=1,iommu_error=1,bridge_error=1,vfio_error=1,
                                                hardware_error=1,libvirt_error=1,wake=1,kernel_wake=1))
        self.assertNotIn('secret',json.dumps(result))

    def test_gaps_block_silent_success(self):
        with patch.object(watch,'LIMIT',3):
            result = self.collect(b'bad',row(None),row('callbacks suppressed'),row('secret'),rc=1,stderr=b'secret')
        self.assertEqual(result['gaps'],dict(invalid_record=1,unreadable_message=1,kernel_dropped=1,
                                             journal_incomplete=1,limit=1))
        self.assertNotIn('secret',json.dumps(result))
        self.run.side_effect = subprocess.TimeoutExpired('journalctl',12)
        self.assertEqual(watch.collect(100,160)['gaps'],{'journal_unavailable':1})
