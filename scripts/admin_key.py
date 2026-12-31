"""Manage the local administrator identity without overwriting existing keys."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from pci_audit import require

ROOT = Path(__file__).resolve().parents[1]


def public_key():
    if 'SSH_PUB_KEY' in os.environ:
        return Path(os.environ['SSH_PUB_KEY'])
    folder = Path.home()/'.ssh'
    dedicated = folder/'netvm_gateway.pub'
    if (not os.path.lexists(dedicated) and not os.path.lexists(dedicated.with_suffix(''))
            and (ROOT/'infra/terraform.tfstate').exists()):
        return folder/'id_ed25519.pub'
    return dedicated


def validate(path, private=False):
    st = path.lstat()
    require(path.is_file() and path.resolve(strict=True)==path and st.st_uid==os.getuid()
            and st.st_nlink==1 and not st.st_mode & (0o077 if private else 0o022),
            f'Небезопасный файл SSH или права доступа {path}')


def prepare(create=False):
    pub = public_key()
    require(pub.is_absolute() and pub.suffix=='.pub' and re.fullmatch(r'[/\w.\-]+',str(pub)),
            'Нужен абсолютный путь SSH_PUB_KEY к .pub')
    key = pub.with_suffix('')
    ssh = Path.home()/'.ssh'
    if create or 'SSH_PUB_KEY' in os.environ:
        ssh.mkdir(mode=0o700,exist_ok=True)
    require(not ssh.is_symlink() and ssh.stat().st_uid==os.getuid() and not ssh.stat().st_mode & 0o022,
            'Проверьте владельца и права ~/.ssh')
    folder = pub.parent
    require(folder.resolve(strict=True)==folder and folder.stat().st_uid==os.getuid()
            and not folder.stat().st_mode & 0o022, 'Небезопасный каталог ключей')
    parts = [os.path.lexists(p) for p in (key,pub)]
    if not any(parts):
        require(create and 'SSH_PUB_KEY' not in os.environ and key.name=='netvm_gateway',
                'Нет ключа администратора. Укажите существующий SSH_PUB_KEY или выполните --setup')
        print('[SSH] Создаю отдельный ключ NetVM. Задайте парольную фразу в терминале.',flush=True)
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            path = Path(temp)/'key'
            subprocess.run(['ssh-keygen','-q','-t','ed25519','-C','netvm-gateway-admin',
                            '-f',str(path)],check=True)
            os.link(path,key)
            os.link(path.with_suffix('.pub'),pub)
    else:
        require(all(parts),'Неполная пара SSH. Существующие файлы сохранены.')
    validate(pub)
    validate(key,True)
    fields = pub.read_text().strip().splitlines()
    require(len(fields)==1 and fields[0].startswith('ssh-ed25519 '),'Ожидается один ключ Ed25519')
    def fingerprint(path):
        # A filename can make ssh-keygen prefer the neighbouring .pub even for a private key.
        with path.open('rb') as stream:
            fd = stream.fileno()
            return subprocess.check_output(['ssh-keygen','-E','sha256','-lf',f'/proc/self/fd/{fd}'],
                                           pass_fds=(fd,),text=True).split()[1]
    expected = fingerprint(pub)
    require(fingerprint(key)==expected,'Закрытый и публичный ключи не совпадают')
    print('[OK] Пара ключей администратора',expected)
    return pub


@contextmanager
def usable(pub):
    key = pub.with_suffix('')
    decrypted = subprocess.run(['ssh-keygen','-y','-P','','-f',str(key)],capture_output=True,text=True)
    if decrypted.returncode==0:
        require(decrypted.stdout.split()[:2]==pub.read_text().split()[:2],'Несовпадение ключей SSH')
        yield
        return
    old = os.environ.get('SSH_AUTH_SOCK')
    if old and subprocess.run(['ssh-add','-T',str(pub)],capture_output=True,timeout=10).returncode==0:
        yield
        return
    require(sys.stdin.isatty(),'Для разблокировки ключа нужен локальный терминал')
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        sock = Path(tmp)/'agent'
        with subprocess.Popen(['ssh-agent','-D','-a',str(sock)],stdout=subprocess.DEVNULL) as agent:
            try:
                for _ in range(50):
                    if sock.is_socket() or agent.poll() is not None:
                        break
                    time.sleep(.1)
                require(sock.is_socket() and agent.poll() is None,'Не запустился временный ssh-agent')
                os.environ['SSH_AUTH_SOCK'] = str(sock)
                subprocess.run(['ssh-add',str(key)],check=True)
                subprocess.run(['ssh-add','-T',str(pub)],check=True,timeout=10)
                yield
            finally:
                if old is None:
                    os.environ.pop('SSH_AUTH_SOCK',None)
                else:
                    os.environ['SSH_AUTH_SOCK'] = old
                agent.terminate()


if __name__=='__main__':
    print(public_key())
