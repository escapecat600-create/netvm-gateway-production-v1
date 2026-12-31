from pathlib import Path
import tempfile
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[1]


class AlpineImage(unittest.TestCase):
    def run_verify(self, directory, status, checksum='a'*128, returncode=0):
        image = directory/'test.qcow2'
        image.touch()
        (directory/'test.qcow2.sha512').write_text(checksum+'\n')
        body = """
set -euo pipefail
source scripts/alpine_image.sh
ALPINE_IMAGE_FILE=test.qcow2
gpg() {
    if [[ "$*" == *--verify* ]]; then
        echo "[GNUPG:] VALIDSIG $mock_status"
        return "$rc"
    fi
}
sha512sum() { printf '%0128d' 0 | tr 0 a; }
qemu-img() {
    if [[ "$1" == info ]]; then echo '{"format":"qcow2","virtual-size":2048}'; fi
}
mock_status="${2//PIN/$GPG_FINGERPRINT}"
rc="$3"
verify_alpine_image "$1" "$1/keys"
"""
        return subprocess.run(['bash','-c',body,'bash',str(directory),status,str(returncode)],
                              capture_output=True,text=True,cwd=ROOT)

    def test_signature(self):
        for status,rc,ok in [('PIN fields',0,True),('subkey fields PIN',0,True),
                             ('other fields',0,False),('PIN fields',1,False)]:
            with tempfile.TemporaryDirectory() as d:
                result=self.run_verify(Path(d),status,returncode=rc)
                self.assertEqual(result.returncode==0,ok,result.stderr)

    def test_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            result=self.run_verify(Path(d),'PIN fields',checksum='b'*128)
            self.assertNotEqual(result.returncode,0)
