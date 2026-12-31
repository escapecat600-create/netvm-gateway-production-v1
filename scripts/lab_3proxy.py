"""3proxy package and settings for disposable FreeBSD labs."""
import shutil
import subprocess

import socks_auth
import gateway_service
from lab_freebsd import inventory, render, vm

PACKAGE = vm.BUILD.parent/gateway_service.PACKAGE


def config(lab_dns=False, *, values=None):
    values = inventory() if values is None else dict(values)
    if 'netvm_socks_user' in values or 'netvm_socks_password' in values:
        socks_auth.validate(values.get('netvm_socks_user'), values.get('netvm_socks_password'))
    if lab_dns:
        values['upstream_dns'] = '192.0.2.10'
    return render('3proxy.cfg.j2', values)


def stage(work, settings):
    if not PACKAGE.exists():
        url = gateway_service.PROFILE['freebsd_pkg']['url']
        subprocess.run(['curl','-q','--proto','=https','--proto-redir','=https','-fsSL','--max-time','90',
                        url,'-o',str(work/'proxy.pkg')],check=True)
    else:
        shutil.copyfile(PACKAGE,work/'proxy.pkg')
    gateway_service.verify_package((work/'proxy.pkg').read_bytes())
    if not PACKAGE.exists():
        PACKAGE.parent.mkdir(exist_ok=True)
        with PACKAGE.open('xb') as dst:
            dst.write((work/'proxy.pkg').read_bytes())
    (work/'proxy.cfg').write_text(settings)
    (work/'socks_log_dir.sh').write_bytes(gateway_service.socks_log_dir())
    return ['proxy.pkg', 'proxy.cfg', 'socks_log_dir.sh']
