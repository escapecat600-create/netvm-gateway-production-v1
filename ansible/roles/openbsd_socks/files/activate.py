"""OpenBSD guest only. A detached worker owns both PF reload and rollback."""
import fcntl
import grp
import hashlib
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile
import time


PF = Path('/etc/pf.conf')
RC = Path('/etc/rc.d/netvmproxy')
CONFIG = Path('/usr/local/etc/3proxy.cfg')
BINARY = Path('/usr/local/sbin/3proxy')
LOCAL = Path('/etc/rc.conf.local')
LOCK = Path('/var/run/netvmproxy.lock')


def run(*args, allowed=(0,)):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            text=True, timeout=16)
    if result.returncode not in allowed:
        raise RuntimeError(f'{args[0]} failed ({result.returncode})')
    return result


def running():
    return RC.exists() and run('rcctl','-f','check',RC.name,allowed=(0,1)).returncode == 0


def channel_open(ip, client_port):
    table = run('netstat','-an','-f','inet').stdout
    for line in table.splitlines():
        row = line.split()
        if (len(row)>=6 and row[0] in ('tcp','tcp4') and row[5]=='ESTABLISHED'
                and row[3]==f'{ip}.22' and row[4]==f'10.137.0.2.{client_port}'):
            return True
    return False


def service_group():
    account = pwd.getpwnam('_netvmproxy')
    group = grp.getgrnam('_netvmproxy')
    if (account.pw_uid==0 or account.pw_gid!=group.gr_gid or account.pw_shell!='/sbin/nologin'
            or set(group.gr_mem)-{'_netvmproxy'}):
        raise RuntimeError('Unsafe 3proxy account')
    return group.gr_gid


def publish(source, target, mode, gid=0):
    with tempfile.NamedTemporaryFile(dir=target.parent,delete=False) as tmp:
        try:
            with source.open('rb') as src:
                shutil.copyfileobj(src,tmp)
            tmp.flush()
            os.fchown(tmp.fileno(),0,gid)
            os.fchmod(tmp.fileno(),mode)
            os.fsync(tmp.fileno())
            os.replace(tmp.name,target)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def install_marker():
    return CONFIG.with_name('.netvmproxy-install')


def fingerprint(target, source):
    return target.name+' '+hashlib.sha256(source.read_bytes()).hexdigest()


def begin_install():
    # The next attempt may build different bytes. Record the previous verified
    # files too, so another interruption or a rollback can leave either version.
    hashes = []
    for path in (BINARY,CONFIG):
        hashes.append(fingerprint(path,Path(path.name)))
        if path.exists():
            hashes.append(fingerprint(path,path))
    with Path('install-hashes').open('x') as out:
        out.write('NetVM first install\n'+'\n'.join(hashes)+'\n')
    publish(Path('install-hashes'),install_marker(),0o600)
    os.sync()


def snapshot():
    originals = {}
    for path in (PF,RC,CONFIG,BINARY,LOCAL):
        if not os.path.lexists(path):
            originals[path] = None
            continue
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022 or st.st_nlink!=1:
            raise RuntimeError(f'Unsafe original {path}')
        backup = Path('old-'+path.name)
        publish(path,backup,0o600)
        originals[path] = (backup,stat.S_IMODE(st.st_mode),st.st_gid)
    if RC.exists() and b'# Managed by NetVM.' not in RC.read_bytes():
        raise RuntimeError('Foreign rc.d script')
    marker = install_marker()
    hashes = []
    if os.path.lexists(marker):
        st = marker.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o600):
            raise RuntimeError('Unsafe installation journal')
        lines = marker.read_text().splitlines()
        if not lines or lines[0]!='NetVM first install':
            raise RuntimeError('Foreign installation journal')
        hashes = lines[1:]
    if not RC.exists() or os.path.lexists(marker):
        for path in (CONFIG,BINARY):
            if path.exists() and fingerprint(path,path) not in hashes:
                raise RuntimeError('Unmanaged 3proxy installation')
    os.sync()
    return originals


def restore(path, old):
    if old is None:
        path.unlink(missing_ok=True)
    else:
        backup, mode, gid = old
        publish(backup,path,mode,gid)


def rules_active():
    info = run('pfctl','-si').stdout
    rules = run('pfctl','-sr').stdout
    if 'Status: Enabled' not in info or not all(label in rules for label in ('netvm-ssh','netvm-socks')):
        raise RuntimeError('Unexpected active PF rules')
    if 'table <netvm_nonpublic>' in Path('pf.conf').read_text():
        # A plain SSH/SOCKS ruleset does not isolate a parallel gateway.
        labels = ('netvm-wan-deny','netvm-private-deny','netvm-dns','netvm-external')
        offsets = [rules.find(f'label "{label}"') for label in labels]
        if min(offsets)<0 or offsets!=sorted(offsets):
            raise RuntimeError('Unexpected parallel PF rules')


def listener(ip, port):
    if not running():
        raise RuntimeError('Service not running')
    sockets = run('fstat','-n','-u','_netvmproxy').stdout
    # fstat appends an arrow and the remote endpoint to connected TCP sockets.
    bound = {row[-1] for row in map(str.split,sockets.splitlines())
             if len(row)>4 and row[1]=='3proxy' and 'tcp' in row
             and '-->' not in row and '<--' not in row}
    table = run('netstat','-an','-f','inet').stdout
    active = any(len(row)>=6 and row[0] in ('tcp','tcp4') and row[3]==f'{ip}.{port}'
                 and row[5]=='LISTEN' for row in map(str.split,table.splitlines()))
    if bound!={f'{ip}:{port}'} or not active:
        raise RuntimeError('3proxy listener not confirmed')


def wait_for(name, seconds):
    deadline = time.monotonic()+seconds
    while not Path(name).exists():
        if Path('failed').exists() or time.monotonic() >= deadline:
            raise RuntimeError(f'{name} not confirmed. Inspect {Path.cwd()}/activation.log')
        time.sleep(0.2)


def activate(ip, port):
    gid = service_group()
    run('pfctl','-nf',str(PF))
    run('pfctl','-nf','pf.conf')
    if 'Status: Enabled' not in run('pfctl','-si').stdout:
        raise RuntimeError('Expected active PF before rollout')
    previous = snapshot()
    was_running = running()
    # TCP normalisation must see a fresh handshake. Wait for the initiating
    # non-multiplexed channel to close before changing the running ruleset.
    deadline = time.monotonic()+10
    while channel_open(ip,Path('channel').read_text()):
        if time.monotonic() >= deadline:
            raise RuntimeError('Initial SSH session still active')
        time.sleep(0.2)
    changed = False
    try:
        # Never clear states or replace boot rules before a new pinned SSH login.
        run('pfctl','-f','pf.conf')
        rules_active()
        Path('ready').touch(exist_ok=False)
        wait_for('confirmed',45)
        rules_active()
        if previous[RC] is None or install_marker().exists():
            begin_install()
        changed = True
        if was_running:
            run('rcctl','-f','stop',RC.name)
        publish(Path('3proxy'),BINARY,0o755)
        publish(Path('3proxy.cfg'),CONFIG,0o640,gid)
        publish(Path('netvmproxy'),RC,0o755)
        run('rcctl','-f','start',RC.name)
        time.sleep(1)
        listener(ip,port)
        run('rcctl','enable',RC.name)
        listener(ip,port)
        rules_active()
        publish(Path('pf.conf'),PF,0o600)
        os.sync()
        Path('committed').touch(exist_ok=False)
    except BaseException:
        # Restore SSH access independently of any failure in the service rollback.
        errors = []
        def attempt(call, *args):
            try:
                call(*args)
            except Exception as error:
                errors.append(str(error))
        attempt(run,'pfctl','-f',str(previous[PF][0]))
        if changed:
            def stop():
                if running():
                    run('rcctl','-f','stop',RC.name)
            attempt(stop)
            for path, old in previous.items():
                attempt(restore,path,old)
            if was_running:
                attempt(run,'rcctl','-f','start',RC.name)
        os.sync()
        if errors:
            raise RuntimeError(f'Rollback incomplete: {errors}')
        print('Rollback completed')
        raise
    else:
        # The service and boot policy are durable. Cleanup must not signal a
        # rollback to the SSH client after it observed a successful commit.
        try:
            install_marker().unlink(missing_ok=True)
            os.sync()
        except OSError as error:
            print(f'Installation journal cleanup pending: {error}')


def main(action, ip, port):
    os.chdir(Path(__file__).resolve().parent)
    os.umask(0o077)
    os.environ.update(PATH='/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin', LC_ALL='C')
    if action=='worker':
        try:
            with LOCK.open('a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
                activate(ip,port)
        except BaseException:
            Path('failed').touch()
            raise
        return
    source, client_port, server, ssh_port = os.environ['SSH_CONNECTION'].split()
    if (source,server,ssh_port)!=('10.137.0.2',ip,'22') or not channel_open(ip,client_port):
        raise RuntimeError('Unexpected management channel')
    if action=='prepare':
        with Path('channel').open('x') as stream:
            stream.write(client_port)
        with Path('activation.log').open('x') as log:
            subprocess.Popen([sys.executable,'-I','-B',__file__,'worker',ip,port],
                             stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
    elif action=='confirm':
        if Path('channel').read_text()==client_port or not Path('ready').exists() or Path('failed').exists():
            raise RuntimeError('Expected fresh SSH after PF activation')
        rules_active()
        Path('confirmed').touch(exist_ok=False)
        wait_for('committed',100)
    else:
        raise ValueError('Unknown deployment action')


if __name__=='__main__':
    main(*sys.argv[1:])
