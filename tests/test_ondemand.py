"""Run the v1 start sequence twice with virsh's in-process test driver.

The driver has no QEMU, PCI, physical bridges or network traffic. Substitute the
host/SSH calls, leaving actual domain checks, CLI output parsing and QCOW2 checks.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, call
from xml.etree import ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import firewall_start as fw
import first_setup as first
import qcow_recovery as qcow
import register_sys_net as reg
import setup_wifi as wifi
import topology
import transition
import verify_freebsd as verify

FW='10000000-0000-4000-8000-000000000001'
NET='20000000-0000-4000-8000-000000000002'
BDF='0000:03:00.2'
GUESTS={'sys-firewall':FW,'sys-net':NET}
RUN=subprocess.run


@unittest.skipUnless(shutil.which('virsh') and shutil.which('qemu-img'),'requires virsh and qemu-img')
class OnDemand(unittest.TestCase):
    def setUp(self):
        self.home=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.home/'build').mkdir()
        self.node=self.home/'node.xml'
        self.starts=[]
        self.routes={'-4':[{'dst':'default','dev':'primary'}],'-6':[],'observed':{}}
        base,disk,seed=(str(self.home/name) for name in ('base.qcow2','fw.qcow2','seed.iso'))
        RUN(['qemu-img','create','-q','-f','qcow2',base,'32M'],check=True)
        RUN(['qemu-img','create','-q','-f','qcow2','-F','qcow2','-b',base,disk,'8G'],check=True)
        for obj,name,value in ((fw.lan,'ROOT',self.home),(wifi,'ROOT',self.home),
                (fw.cold,'STATE',self.home/'terraform.tfstate'),(fw.cold,'POWER',self.home/'power'),
                (fw.cold,'DISK',disk),(fw.cold,'SEED',seed),(verify.disk,'DISK',disk),
                (fw.cold.plan,'BASE',base),(topology.disk,'DISK',self.home/'net.qcow2')):
            self.enterContext(patch.object(obj,name,value))
        self.enterContext(patch.dict(os.environ,SSH_CONNECTION='',LC_ALL='C',HOME=str(self.home),
                                     XDG_CACHE_HOME=str(self.home)))
        node=ET.Element('node')
        node.append(ET.parse(ROOT/'scripts/isolated.xml').getroot())
        node.append(ET.fromstring('<network><name>netvm-wan</name><bridge name="virbr-netwan"/></network>'))
        node.append(ET.fromstring(f"""<domain type="kvm"><name>sys-firewall</name><uuid>{FW}</uuid>
          <memory>524288</memory><os><type>hvm</type><boot dev="hd"/></os><devices>
          <disk type="file" device="disk"><source file="{disk}"/><driver type="qcow2"/><target dev="hda"/></disk>
          <disk type="file" device="cdrom"><source file="{seed}"/><driver type="raw"/><target dev="hdb"/><readonly/></disk>
          <interface type="network"><model type="virtio"/><source network="netvm-isolated"/></interface>
          <interface type="network"><model type="virtio"/><source network="netvm-wan"/></interface>
          </devices></domain>"""))
        node.append(ET.fromstring(reg.xml_for(BDF,NET)))
        for index,nic in enumerate(node.findall('domain/devices/interface')):
            ET.SubElement(nic,'mac',address=f'52:54:00:12:34:0{index}')
            # The test driver otherwise allocates testnet0 independently in each domain.
            ET.SubElement(nic,'target',dev=f'lab{index}')
        for domain in node.findall('domain'):
            domain.set('xmlns:test','http://libvirt.org/schemas/domain/test/1.0')
            ET.SubElement(domain,'test:runstate').text='5'  # shut off
        ET.ElementTree(node).write(self.node)

    def virsh(self,*args):
        # Each virsh process gets a fresh in-memory node. Replay only prior starts.
        if args[0]=='net-dumpxml':
            args=args[:2]  # the test driver has only one network definition
        cmd='; '.join(['start '+uuid for uuid in self.starts]+[' '.join(args)])
        result=RUN(['virsh','-q','-c','test://'+str(self.node),cmd],capture_output=True,
                   text=True,check=True,timeout=10)
        if args[0]=='start':
            self.starts.append(args[1])
        return result.stdout.strip()

    def local(self,*args):
        if args[-2:]==('dominfo',FW):
            return self.virsh('dominfo',FW)
        if args[-1]=='--phase':
            return 'started'
        if args[-1]=='--resume-info':
            return json.dumps({'uuid':NET})
        if args[:3]==('sudo','python3','-I') and args[-1].endswith('check_autostart.py'):
            return ''
        if args[:3]==('sudo','qemu-img','info'):
            return RUN(args[1:],check=True,capture_output=True,text=True).stdout
        self.fail(args)

    def invoke(self,cmd,**kwargs):
        if cmd[:4]==['sudo','python3','-I','-B'] and Path(cmd[4]).name=='qcow_recovery.py':
            self.assertEqual(self.starts,[])
            qcow.recover(Path(fw.cold.DISK),Path(fw.cold.plan.BASE),
                         lambda:qcow.offline('sys-firewall',*cmd[5:]))
            return
        if cmd[:4]==['virsh','-r','-c','qemu:///system']:
            return subprocess.CompletedProcess(cmd,0,self.virsh(*cmd[4:]))
        if cmd[0]=='qemu-img':
            self.assertTrue(Path(cmd[-1]).is_relative_to(self.home))
            return RUN(cmd,**kwargs)
        if cmd[:3]==['sudo','qemu-img','check']:
            self.assertIn(cmd[-1],(fw.cold.DISK,fw.cold.plan.BASE))
            return RUN(cmd[1:],**kwargs)
        if cmd[:3]==['sudo','python3','-B'] and Path(cmd[3]).name=='topology.py':
            topology.main(cmd[4:])
            return
        self.assertIn(Path(cmd[0]).name,('backup_state.sh','preflight.sh','status_audit.sh'))

    def test_leaks_before_cold_start(self):
        disk=Path(fw.cold.DISK)
        with disk.open('r+b') as image:
            image.seek(48)
            image.seek(int.from_bytes(image.read(8),'big'))
            refcounts=int.from_bytes(image.read(8),'big')
            image.seek(refcounts+2*8)
            image.write(b'\x00\x01\x00\x01')
            image.truncate(10*65536)
        original=disk.read_bytes()
        self.start_twice()
        backup,=(self.home/'.netvm-recovery').glob('*/original.qcow2')
        self.assertEqual(backup.read_bytes(),original)
        RUN(['qemu-img','check','-q','-f','qcow2',str(disk)],check=True)

    def test_cold_then_repeat(self):
        self.start_twice()
        self.assertFalse((self.home/'.netvm-recovery').exists())

    def start_twice(self):
        def fake(obj,field,**kwargs):
            return self.enterContext(patch.object(obj,field,**kwargs))
        for obj in (fw.lan,topology,verify):
            fake(obj,'virsh',side_effect=self.virsh)
        fake(fw.lan,'routes',return_value=self.routes)
        fake(fw.lan,'run',side_effect=self.local)
        fake(verify.plan,'run',side_effect=self.local)
        fake(fw.cold,'state',side_effect=lambda u:self.virsh('domstate',u))
        fake(subprocess,'run',side_effect=self.invoke)
        fake(wifi.endpoint,'deployed',return_value=wifi.endpoint.LEGACY)
        fake(first.socks_auth,'load',return_value=None)
        fake(fw.infra,'check_free_address')
        fake(verify.deploy,'postcheck')
        fake(verify.guest,'guest',return_value='mac')
        fake(verify.guest,'probe',return_value='key')
        fake(verify,'accepted',return_value=True)
        login=fake(verify,'login')
        fake(wifi.access,'pinned',return_value=(FW,None,'key'))
        access=fake(wifi.access,'main')
        fake(wifi,'resume_adapter')
        fake(wifi,'development')
        fake(sys.stdin,'isatty',return_value=True)
        store=fake(wifi.profiles,'STORE',new=self.home)
        (store/'lock').touch()
        fake(wifi.profiles,'machine',return_value='host')
        profile=dict(zip(wifi.profiles.FIELDS,(BDF,'1234:abcd','2','pci0000:00/01.0/1234:abcd')))
        (store/'host.json').write_text(json.dumps(dict(version=1,machine='host',profiles={'active':profile},active='active')))
        fake(topology,'check_autostart')
        fake(topology.pci_sleep,'ensure')
        fake(topology.pci_sleep,'verify')
        fake(qcow,'check_autostart')
        fake(topology,'check')
        fake(topology,'check_members')  # no host TAPs
        fake(topology.disk,'locked')
        fake(topology.disk,'identity',return_value=[1,1])
        fake(topology.disk,'verified',return_value=dict(phase='started',file=[1,1],uuid=NET,
             wifi_helper_sha256=topology.disk.digest(ROOT/'scripts/netvm_wifi.py')))
        confirm=fake(topology,'confirm_controller')
        fake(topology,'check_connectivity')
        fake(first,'check_connectivity')
        fake(transition,'check_proxy_route')
        probe=fake(transition,'probe')
        for _ in range(2):
            first.dev_stack({},self.routes,firewall_uuid=FW,start_only=True)
            self.assertEqual(self.starts,[FW,NET])
        confirm.assert_called_once()
        self.assertEqual(login.call_count,2)
        self.assertEqual(probe.call_count,2)
        self.assertEqual(access.call_args_list,[
            call(['wifi'],wait_radio=True,options={'wifi':None},expected=GUESTS,prompt_adapter=insert)
            for insert in (True,False)])
