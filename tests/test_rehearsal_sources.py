"""Private report bundles backed by small synthetic QCOW2 headers."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rehearsal_sources as src


def write(path,data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)


class Sources(unittest.TestCase):
    def setUp(self):
        self.build = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(src,'BUILD',self.build))
        self.enterContext(patch.object(src.firewall_os,'current',return_value='freebsd'))
        self.snapshot = self.build/'offline-test'
        self.lab = self.snapshot/'lab'
        self.private = self.snapshot/'private-test'
        self.index = self.snapshot/'fs-checks.json'
        self.protected = self.snapshot/'protected.json'
        self.peer = self.private/'manifest.json'
        for folder in (self.snapshot,self.lab,self.private,self.lab/'second'):
            folder.mkdir(mode=0o700)
        self.data,self.pairs,protected = {},{},{}
        for role in src.gateway_nodes.ROLES.values():
            images = (self.lab/f'{role}.qcow2',self.lab/'second'/f'{role}.qcow2')
            self.pairs[role] = images
            self.data[role] = {}
            for path,(side,status) in zip(images,src.SIDES,strict=True):
                path.write_bytes(b'QFI\xfb\0\0\0\x03'+bytes(96)+f'{role} {side}'.encode())
                path.chmod(0o600)
                digest = src.qcow.digest(path)
                folder = self.build/f'disk-audit-{role}-{side}'
                folder.mkdir(mode=0o700)
                self.data[role][side] = dict(path=str(path.relative_to(self.snapshot)),
                                            folder=folder.name,sha256=digest,status=status)
                if side=='original':
                    row = dict(role=role,status=status,error='unclean')
                    if role!='primary':
                        protected[path.name] = dict(size=path.stat().st_size,sha256=digest)
                else:
                    parts = src.disk_audit.LAYOUTS[src.disk_audit.platform(role)]
                    row = dict(role=role,status=status,sha256=digest,partitions=dict.fromkeys(parts,'PASS'))
                write(folder/'summary.json',row)
        write(self.index,self.data)
        write(self.protected,dict(directory=self.private.name,files=protected))
        os.link(self.protected,self.peer)
        self.info = self.enterContext(patch.object(src.qcow,'image_info',return_value=(4096,512,{})))
        self.check = self.enterContext(patch.object(src.qcow,'check',return_value=0))
        self.digest = self.enterContext(patch.object(src.qcow,'digest',wraps=src.qcow.digest))

    def reject(self):
        with self.assertRaises(ValueError):
            src.load(self.snapshot)

    def test_exact_registry_pairs_one_hash_each_and_no_repairs(self):
        self.assertEqual(src.manifest(self.snapshot),self.data)
        self.digest.assert_not_called()
        self.assertEqual(src.load(self.snapshot),self.pairs)
        images = [p for pair in self.pairs.values() for p in pair]
        self.assertEqual([c.args for c in self.digest.call_args_list],[(p,) for p in images])
        self.assertEqual([c.args for c in self.info.call_args_list],[(p,None) for p in images])
        self.assertEqual([c.args for c in self.check.call_args_list],[(p,) for p in images])
        self.assertTrue(all(not c.kwargs for c in self.check.call_args_list))

    def test_index_rejects_ambiguous_names_and_duplicate_fields(self):
        for key,value in (('path','../escape.qcow2'),('path','/root/test.qcow2'),
                          ('path','saved/copy.qcow2'),('path','private-test/other.qcow2'),
                          ('path','lab/uplink.qcow2'),('folder','disk-audit-x/..'),
                          ('status','INCOMPLETE'),('sha256','not-a-digest')):
            with self.subTest(key=key,value=value),patch.dict(self.data['primary']['candidate'],{key:value}):
                write(self.index,self.data)
                self.reject()
        self.index.write_text('{"primary":{},'+json.dumps(self.data)[1:])
        self.reject()
        write(self.index,{k:v for k,v in self.data.items() if k!='primary'})
        self.reject()
        self.digest.assert_not_called()

    def test_outside_build_world_access_and_links(self):
        with patch.object(src.os,'geteuid',return_value=0):
            self.reject()
        with patch.object(src,'BUILD',self.snapshot):
            self.reject()
        for path in (self.snapshot,self.lab,self.lab/'second',self.private,self.index,self.protected):
            mode = path.stat().st_mode & 0o777
            path.chmod(mode|0o040)
            self.reject()
            path.chmod(mode)
        self.digest.assert_not_called()

    def test_protected_manifest_requires_both_named_links_to_the_same_inode(self):
        self.peer.unlink()
        self.reject()
        os.link(self.protected,self.snapshot/'wrong')
        self.reject()
        self.peer.symlink_to(self.protected)
        self.reject()
        self.peer.unlink()
        write(self.peer,json.loads(self.protected.read_text()))
        os.link(self.peer,self.private/'other')
        self.reject()
        self.digest.assert_not_called()

    def test_protected_receipt_and_source_identity_required(self):
        receipt = json.loads(self.protected.read_text())
        for record in ({},dict(size=99,sha256='a'*64)):
            with patch.dict(receipt['files'],{'uplink.qcow2':record}):
                write(self.protected,receipt)
                self.reject()
        write(self.protected,dict(receipt,directory='../private-test'))
        self.reject()
        self.info.assert_not_called()

    def test_missing_or_unrelated_audit_never_reaches_qemu(self):
        row = self.data['primary']['candidate']
        path = self.build/row['folder']/'summary.json'
        report = json.loads(path.read_text())
        for change in (dict(status='FAIL'),dict(partitions={'p2':'PASS'}),
                       dict(role='uplink'),dict(sha256='b'*64)):
            write(path,dict(report,**change))
            self.reject()
        path.unlink()
        self.reject()
        self.info.assert_not_called()

    def test_tampering_or_external_references_rejected_before_qemu(self):
        first = self.pairs['uplink'][0]
        copy = first.read_bytes()
        for offset in (15,19,79):
            data = bytearray(copy)
            data[offset] = 4
            first.write_bytes(data)
            self.reject()
        self.digest.assert_not_called()
        first.write_bytes(copy[:-1]+b'!')
        self.reject()
        self.digest.assert_called_once_with(first)
        first.write_bytes(copy)
        os.link(first,self.lab/'alias')
        self.reject()
        first.unlink()
        first.symlink_to(self.lab/'alias')
        self.reject()
        self.info.assert_not_called()

    def test_changed_during_validation_and_qemu_failures(self):
        self.info.side_effect = [(4096,512,{}),(8192,512,{})]
        self.reject()
        self.info.side_effect = None
        self.check.side_effect = subprocess.CalledProcessError(1,['qemu-img'])
        self.reject()
        for path in (self.index,self.pairs['uplink'][0]):
            def change(other):
                if other==self.pairs['primary'][1]:
                    path.write_bytes(path.read_bytes())
            self.check.side_effect = change
            self.reject()
