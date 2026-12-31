"""Install a service on an already authenticated NetBSD guest in Development."""
import hashlib
import io
import os
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import time

from jinja2 import Environment, StrictUndefined

import endpoint
from gateway_service import PROXY_SHA256, PROXY_URL, expected_release, expected_version, socks_log_dir, socks_template
from netbsd_platform import DNS, NODE, login_checks, npf_policy
from pci_audit import require
import socks_blocklist
import transition
from verified_download import fetch

ROOT = Path(__file__).resolve().parents[1]
ASSETS = Path(__file__).with_suffix('')


def prepare_source(root):
    expected_release('netbsd')
    return fetch(root,PROXY_URL,PROXY_SHA256)


def payload(profile,source,*,node=NODE):
    """Single immutable input, including a snapshot of the common ACL."""
    ep = endpoint.validated(profile['ip'],profile['port'])
    archive = Path(source).read_bytes()
    require(hashlib.sha256(archive).hexdigest()==PROXY_SHA256,'Изменился архив 3proxy')
    # Match the whitespace of the Ansible-rendered file, including the logging block.
    config = Environment(undefined=StrictUndefined,trim_blocks=True,keep_trailing_newline=True).from_string(
        socks_template().decode()).render(lan_ip=ep.ip,socks_port=ep.port,wan_ip=node.address,
                                     upstream_dns=DNS,allow_direct_dns=False,
                                     netvm_socks_deny=socks_blocklist.load(ROOT)).encode()
    rules = npf_policy(ep.ip,ep.port,node=node).encode()
    files = {'3proxy.tar.gz':archive,'npf.conf':rules,'3proxy.cfg':config,'socks_log_dir.sh':socks_log_dir()}
    for name in ('prepare.sh','activate.sh','netvmproxy'):
        path = ASSETS/name
        require(path.resolve(strict=True)==path and path.is_file(),f'Проверьте файл {name}')
        files[name] = (path.read_text().replace('@SOURCE@',PROXY_SHA256)
                       .replace('@VERSION@',expected_version('netbsd'))
                       .replace('@RELEASE@',expected_release('netbsd'))
                       .replace('@POLICY@',hashlib.sha256(rules).hexdigest())
                       .replace('@LOGDIR@',hashlib.sha256(files['socks_log_dir.sh']).hexdigest())
                       .replace('@CONFIG@',hashlib.sha256(config).hexdigest()).encode())
    data = io.BytesIO()
    with tarfile.open(fileobj=data,mode='w',format=tarfile.USTAR_FORMAT) as tar:
        for name,content in files.items():
            entry = tarfile.TarInfo(name)
            entry.mode = 0o600
            entry.size = len(content)
            tar.addfile(entry,io.BytesIO(content))
    return data.getvalue()


def _ssh(config,ip,script,*,data=b'',timeout=30):
    # No PTY, agent forwarding, shared control socket or host-key enrollment.
    result = subprocess.run(['ssh','-T','-F',str(config),'-S','none','-o','BatchMode=yes',
                             '-o','StrictHostKeyChecking=yes','-o','ClearAllForwardings=yes',
                             '-o','ForwardAgent=no',ip,shlex.join(['/bin/sh','-eu','-c',script])],
                            input=data,capture_output=True,timeout=timeout)
    if result.returncode:
        # Remote output could contain private deployment information.
        raise RuntimeError(f'SSH NetBSD завершился с кодом {result.returncode}')
    return result.stdout.strip()


def configure(config,profile,source,*,node=NODE):
    require(os.geteuid()!=0,'Настройка NetBSD выполняется обычным пользователем')
    ep = endpoint.validated(profile['ip'],profile['port'])
    bundle = payload(profile,source,node=node)
    check = login_checks(ep.ip,node=node)
    transition.check_proxy_route(ep)
    folder = _ssh(config,ep.ip,check+'umask 077\nmktemp -d /root/netvmproxy.XXXXXXXXXX')
    require(re.fullmatch(rb'/root/netvmproxy\.[A-Za-z0-9]{10}',folder),
            'Некорректный каталог подготовки службы NetBSD')
    directory = folder.decode('ascii')
    enter = f'cd {directory}\n'
    print('[STEP] Сборка 3proxy в NetBSD. Закрытый каталог',directory,flush=True)
    stage = 'сборка 3proxy и проверка NPF'
    pending = False
    try:
        _ssh(config,ep.ip,check+enter+'umask 077\nexec >prepare.log 2>&1\ntar -xf -\nsh -x prepare.sh',
             data=bundle,timeout=460)
        stage = 'пробная загрузка правил и запуск службы'
        print('[STEP] Временные правила NPF и проверка нового входа SSH',flush=True)
        pending = True
        _ssh(config,ep.ip,check+enter+'umask 077\necho "$2" >channel\n'
             f'nohup sh activate.sh {ep.ip} {ep.port} </dev/null >activation.log 2>&1 &')
        # A *fresh* connection must succeed after the candidate rules are active.
        deadline = time.monotonic()+55
        while True:
            state = _ssh(config,ep.ip,enter+'if test -f failed; then exit 1; fi\n'
                        'if test -f ready; then echo ready; else echo pending; fi')
            if state==b'ready':
                break
            require(state==b'pending' and time.monotonic()<deadline,'Нет подтверждения старта NPF')
            time.sleep(1)
        stage = 'проверка HTTPS через новый прокси и подтверждение NPF'
        transition.probe(ep)
        _ssh(config,ep.ip,check+enter+'''test "$2" != "$(cat channel)"
test -f ready
test ! -f failed
touch confirmed
i=0
while test "$i" -lt 20; do
    test ! -f failed
    if test -f committed; then exit 0; fi
    sleep 1
    i=$((i+1))
done
exit 1''',timeout=35)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyboardInterrupt) as error:
        outcome = 'Пробный запуск ещё не начинался.'
        if pending:
            # Ask the worker to revert promptly before the parent stops a new
            # domain. Its own deadline still applies if transport is lost.
            try:
                _ssh(config,ep.ip,enter+'''test ! -f confirmed
touch cancel
i=0
while test "$i" -lt 30; do
    test ! -f rollback-incomplete
    if test -f failed; then exit 0; fi
    sleep 1
    i=$((i+1))
done
exit 1''',timeout=45)
                outcome = 'Остановка пробного запуска подтверждена.'
            except (OSError,RuntimeError,subprocess.SubprocessError):
                outcome = 'Откат не подтверждён. Сверьте состояние службы перед повторным запуском.'
        raise RuntimeError(f'NetBSD, этап «{stage}». Проверьте prepare.log, build.log и '
                           f'activation.log в {directory}. {outcome} {error}') from error
    print('[OK] NetBSD, запуск службы SOCKS и правил NPF подтверждён.')
