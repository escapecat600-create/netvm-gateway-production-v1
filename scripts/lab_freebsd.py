"""Build a disposable FreeBSD guest with an explicit list of test assets."""
import hashlib
import shutil
import subprocess
from string import Template

from jinja2 import Environment, StrictUndefined

import endpoint
from pci_audit import require
from plan_infra import check_network_config
import trace_freebsd as vm

ROOT = vm.BUILD.parent


def inventory():
    return endpoint.inventory_v1(ROOT, allow_template=True)['all']['hosts']['sys-firewall']


def denied_ip(values):
    # Keep the second test client distinct even when FreeBSD received its old address.
    return '10.137.0.4' if values['lan_ip']=='10.137.0.3' else '10.137.0.3'


def endpoint_line(values):
    return f"{values['lan_ip']} {values['socks_port']} {denied_ip(values)}\n"


def render(name, values):
    template = (ROOT/('services/socks' if name=='3proxy.cfg.j2' else 'ansible/roles/freebsd_gateway/templates')/name).read_text()
    return Environment(undefined=StrictUndefined,trim_blocks=True).from_string(template).render(values)+'\n'


def network(values):
    template = (ROOT/'infra/network-config.yaml.tftpl').read_text()
    raw = Template(template).substitute(values)
    check_network_config(raw)
    return raw


def prepare(work, probe, assets, *, values=None):
    raw = network(inventory() if values is None else values)
    files_lab = ['probe.sh', *assets]
    with open(vm.BASE,'rb') as src:
        require(hashlib.file_digest(src,'sha256').hexdigest()==vm.RECEIPT.read_text().strip(),'Изменился образ FreeBSD.')
    subprocess.run(['qemu-img','create','-q','-f','qcow2','-F','qcow2','-b',vm.BASE,'test.qcow2','8G'],cwd=work,check=True)
    (work/'meta-data').write_text('instance-id: lab-proxy\nlocal-hostname: proxy-test\n')
    (work/'network-config').write_text(raw)
    shutil.copyfile(ROOT/"scripts"/probe,work/'probe.sh')
    cmd = 'mkdir -p /mnt/test && mount_cd9660 /dev/cd1 /mnt/test && sh /mnt/test/probe.sh >/dev/ttyu0 2>&1'
    (work/'user-data').write_text('#cloud-config\nssh_pwauth: false\nruncmd:\n  - '+cmd+'\n')
    for out,label,files in [('seed.iso','CIDATA',['user-data','meta-data','network-config']),
                            ('lab.iso','PROXYTEST',files_lab)]:
        subprocess.run(['xorriso','-as','mkisofs','-quiet','-V',label,'-R','-o',out,*files],cwd=work,check=True)


if __name__ == '__main__':
    # The Alpine LAN image is assembled before the FreeBSD image.
    print(endpoint_line(inventory()), end='')
