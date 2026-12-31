"""Exercise the role's SSH handoff inside disposable FreeBSD, with a stub filter."""
from pathlib import Path
import os
import subprocess
import tempfile
import time

import lab_freebsd as lab
from pci_audit import require

WORKER = lab.ROOT/'ansible/roles/freebsd_gateway/files/activate-pf.sh'

# A dedicated server listens only on guest loopback. All keys stay on the overlay.
PROBE = r'''#!/bin/sh
set -eu
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
umask 077
echo HANDOFF_START
trap 'echo HANDOFF_END' EXIT
dir=$(mktemp -d /root/netvm-test.XXXXXXXX)
cd "$dir"
ssh-keygen -q -t ed25519 -N '' -f host
ssh-keygen -q -t ed25519 -N '' -f client
printf '[127.0.0.1]:2222 %s\n' "$(cat host.pub)" >known_hosts
cat >sshd_config <<EOF
ListenAddress 127.0.0.1:2222
HostKey $dir/host
PidFile $dir/pid
AuthorizedKeysFile $dir/client.pub
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers root
UseDNS no
EOF
/usr/sbin/sshd -E "$dir/sshd.log" -f "$dir/sshd_config"
remote() {
    timeout 20 ssh -4 -F /dev/null -p 2222 -o ConnectTimeout=5 -o BatchMode=yes \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" \
        -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i "$dir/client" root@127.0.0.1 "$@" ||
        { tail -5 "$dir/sshd.log"; exit 1; }
}
for pass in first repeat; do
    mkdir "$pass"
    cp /mnt/test/activate-pf.sh "$pass/"
    echo test >"$pass/rules"
    path="$dir/$pass/activate-pf.sh"
    remote "/bin/sh $path prepare && test ! -f $dir/$pass/activated && sleep 1 && test ! -f $dir/$pass/activated"
    echo HANDOFF_SESSION_"$pass"
    sleep 12
    remote "/bin/sh $path verify"
    test "$(grep -c '^-f$' "$pass/calls")" = 1
    echo HANDOFF_VERIFIED_"$pass"
done
test "$(grep -c '^-e$' first/calls)" = 1 || { echo HANDOFF_FAILED_FIRST_ENABLE; exit 1; }
test "$(grep -c '^-e$' repeat/calls)" = 0 || { echo HANDOFF_FAILED_REPEAT_ENABLE; exit 1; }
echo HANDOFF_OK
'''

STUB = r'''
test_filter() {
    printf '%s\n' "$1" >>calls
    case "$1" in
      -nf|-f) test -s "$2" ;;
      -si) if test -f ../enabled; then echo 'Status: Enabled'; else echo 'Status: Disabled'; fi ;;
      -e) touch ../enabled ;;
      *) exit 2 ;;
    esac
}
'''


def prepare(work):
    source = WORKER.read_text()
    require('pfctl ' in source and 'test "$dport" = 22' in source, 'Изменился формат обработчика PF')
    script = source.replace('pfctl ', 'test_filter ').replace('/etc/pf.conf','rules')
    script = script.replace('test "$dport" = 22','test "$dport" = 2222')
    require('pfctl' not in script and '/etc/pf.conf' not in script, 'Невозможно изолировать PF')
    (work/'activate-pf.sh').write_text(STUB+script)
    (work/'guest.sh').write_text(PROBE)
    lab.prepare(work, work/'guest.sh', ['activate-pf.sh'])


def run(work):
    args = lab.vm.command(os.access('/dev/kvm',os.R_OK | os.W_OK))
    args = args[:args.index('-netdev')] + ['-nic','none']
    args.extend(['-drive','file=lab.iso,if=ide,index=3,media=cdrom,format=raw,readonly=on'])
    log = work/'console'
    log.touch(mode=0o600)
    with subprocess.Popen(args,cwd=work,stdin=subprocess.DEVNULL) as vm:
        try:
            end = time.monotonic()+300
            while vm.poll() is None and time.monotonic()<end:
                require(log.stat().st_size<8*1024**2,'Слишком большой журнал загрузки.')
                if b'HANDOFF_END' in log.read_bytes():
                    break
                time.sleep(1)
            lines = log.read_text(errors='replace').splitlines()
            expected = ['START','SESSION_first','VERIFIED_first','SESSION_repeat','VERIFIED_repeat','OK','END']
            known = {'HANDOFF_'+v for v in expected+['FAILED_FIRST_ENABLE','FAILED_REPEAT_ENABLE']}
            for row in lines:
                if row in known:
                    print('[LAB] FreeBSD',row,flush=True)
            for prefix in ('ssh:', 'sshd:', 'daemon:', 'timeout:', 'PF activation','Authentication refused'):
                if any(row.startswith(prefix) for row in lines):
                    print('[INFO] Диагностическое сообщение гостя',prefix)
            require([s for s in lines if s.startswith('HANDOFF_')]==['HANDOFF_'+v for v in expected],
                    'Не подтверждена передача управления в FreeBSD')
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()
                    raise


if __name__=='__main__':
    require(os.geteuid()!=0,'Стенд запускается обычным пользователем')
    lab.vm.BUILD.mkdir(mode=0o700,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=lab.vm.BUILD,prefix='handoff.') as path:
        print('[STEP] Подготовка одноразовой FreeBSD с имитацией управления PF',flush=True)
        prepare(Path(path))
        print('[STEP] Первый и повторный сеанс SSH в госте, до 300 с',flush=True)
        run(Path(path))
    print('[OK] Первый и повторный сеансы FreeBSD проверены. PF имитирован, сеть хоста не подключалась.')
