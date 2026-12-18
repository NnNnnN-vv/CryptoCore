import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from tool_versions import OPENSSL


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def run_derive(*args):
    return subprocess.run([sys.executable, "-m", "src.cli_parser", "derive", *args],
                          cwd=ROOT, capture_output=True)


class TestPbkdf2(unittest.TestCase):

    # ключ из cryptocore derive совпадает с ключом из openssl kdf
    @unittest.skipUnless(OPENSSL, "OpenSSL 3.5.2 is required")
    def test_matches_openssl(self):
        ours = run_derive("--password", "test", "--salt", "1234567890abcdef",
                          "--iterations", "1000", "--length", "32")
        theirs = subprocess.run([OPENSSL, "kdf", "-keylen", "32", "-kdfopt", "digest:SHA256",
                                 "-kdfopt", "pass:test", "-kdfopt", "hexsalt:1234567890abcdef",
                                 "-kdfopt", "iter:1000", "PBKDF2"], capture_output=True, check=True)
        expected = theirs.stdout.decode().strip().replace(":", "").lower()
        self.assertEqual(ours.stdout.decode().split(), [expected, "1234567890abcdef"])

    # --output сохраняет в файл только ключ, без salt
    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "app.key")
            r = run_derive("--password", "app_key", "--salt", "00ff", "--iterations", "10", "--output", out)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), hashlib.pbkdf2_hmac("sha256", b"app_key", b"\x00\xff", 10, 32))
