"""Share only verified public release files between local builds."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fetch(root, url, expected):
    for folder in (root/'build',root/'build/releases'):
        folder.mkdir(mode=0o700,exist_ok=True)
        if folder.resolve(strict=True) != folder or folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o022:
            raise ValueError(f'Небезопасный каталог {folder}')
    path = folder / url.rsplit('/',1)[1]
    if not os.path.lexists(path):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            candidate = Path(tmp)/'download'
            candidate.touch(mode=0o600,exist_ok=False)
            print('[STEP] Загрузка',path.name,flush=True)
            subprocess.run(['curl','-q','--proto','=https','--proto-redir','=https','-fSL',
                            '--connect-timeout','20','--max-time','3600','--retry','2',
                            url,'-o',str(candidate)],check=True)
            if sha256(candidate) != expected:
                raise ValueError(f'Не совпадает SHA-256 {path.name}')
            os.link(candidate, path)
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022
            or sha256(path) != expected):
        raise ValueError(f'Проверьте права и SHA-256 {path}')
    print('[OK] SHA-256',path.name,flush=True)
    return path


if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import firewall_os
    try:
        if sys.argv[1:] != ['--urls']:
            raise ValueError('Ожидается --urls')
        # FreeBSD release settings come from config.env in the caller.
        if firewall_os.current() == 'openbsd':
            from prepare_openbsd import ISO_URL
            from gateway_service import PROXY_URL
            print(ISO_URL,PROXY_URL,sep='\n')
    except (OSError,ValueError) as error:
        sys.exit(f'[FAIL] {error}')
