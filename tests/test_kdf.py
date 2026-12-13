import hashlib
import hmac
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.kdf import derive_key, generate_salt, pbkdf2_hmac_sha256
from src.kdf.pbkdf2 import _derive_blocks
from src.mac import HMAC

OPENSSL = shutil.which("openssl")


def run_derive(*args):
    return subprocess.run([sys.executable, "-m", "src.cli_parser", "derive", *args],
                          cwd=ROOT, capture_output=True)


class TestPbkdf2(unittest.TestCase):

    # Входы из RFC 6070 с эталонными результатами для SHA-256,
    # а также вектор PBKDF2-HMAC-SHA256 из RFC 7914.
    def test_rfc_vectors(self):
        cases = [
            (b"password", b"salt", 1, 32,
             "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
            (b"password", b"salt", 2, 32,
             "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
            (b"password", b"salt", 4096, 32,
             "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
            (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40,
             "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"),
            (b"passwd", b"salt", 1, 64,
             "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
             "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"),
        ]
        for password, salt, iterations, dklen, expected in cases:
            with self.subTest(password=password, iterations=iterations):
                self.assertEqual(pbkdf2_hmac_sha256(password, salt, iterations, dklen).hex(), expected)

        # RFC 6070 проверяет общий цикл PBKDF2 с эталонной PRF HMAC-SHA1.
        for iterations, expected in (
            (1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
            (2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
            (4096, "4b007901b765489abead49d926f721d065a429c1"),
        ):
            with self.subTest(rfc6070_iterations=iterations):
                def prf(data):
                    return hmac.new(b"password", data, hashlib.sha1).digest()

                self.assertEqual(_derive_blocks(prf, b"salt", iterations, 20, 20).hex(), expected)

    def test_deterministic(self):
        first = pbkdf2_hmac_sha256("MySecurePassword123!", b"\xa1\xb2", 1000, 32)
        self.assertEqual(pbkdf2_hmac_sha256("MySecurePassword123!", b"\xa1\xb2", 1000, 32), first)
        for size in (8, 64, 65):
            password = bytearray(b"p" * size)
            for supplied in (password, memoryview(password)):
                self.assertEqual(pbkdf2_hmac_sha256(supplied, b"salt", 2, 32),
                                 hashlib.pbkdf2_hmac("sha256", password, b"salt", 2))
            self.assertEqual(password, b"p" * size)
            seeded = HMAC(password)
            self.assertTrue(any(seeded.key))
            with patch("src.kdf.pbkdf2.HMAC", return_value=seeded):
                pbkdf2_hmac_sha256(password, b"salt", 2, 32)
            self.assertEqual(seeded.key, bytes(seeded.block_size))

    # ключи длиной от 1 до 100 байт совпадают с hashlib
    def test_lengths(self):
        for dklen in range(1, 101):
            with self.subTest(dklen=dklen):
                key = pbkdf2_hmac_sha256(b"password", b"salt", 2, dklen)
                self.assertEqual(key, hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 2, dklen))

    def test_invalid_parameters(self):
        for iterations, length in ((0, 32), (1, 0), (1, (1 << 32) * 32)):
            with self.subTest(iterations=iterations, length=length):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(b"password", b"salt", iterations, length)

    # ключ из cryptocore derive совпадает с ключом из openssl kdf
    @unittest.skipUnless(OPENSSL, "openssl not found in PATH")
    def test_matches_openssl(self):
        ours = run_derive("--password", "test", "--salt", "1234567890abcdef",
                          "--iterations", "1000", "--length", "32")
        theirs = subprocess.run([OPENSSL, "kdf", "-keylen", "32", "-kdfopt", "digest:SHA256",
                                 "-kdfopt", "pass:test", "-kdfopt", "hexsalt:1234567890abcdef",
                                 "-kdfopt", "iter:1000", "PBKDF2"], capture_output=True, check=True)
        expected = theirs.stdout.decode().strip().replace(":", "").lower()
        self.assertEqual(ours.stdout.decode().split(), [expected, "1234567890abcdef"])

    # 1000 случайных salt и ни одного повтора
    def test_unique_salts(self):
        self.assertEqual(len({generate_salt() for _ in range(1000)}), 1000)

    # --output сохраняет в файл только ключ, без salt
    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "app.key")
            r = run_derive("--password", "app_key", "--salt", "00ff", "--iterations", "10", "--output", out)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), hashlib.pbkdf2_hmac("sha256", b"app_key", b"\x00\xff", 10, 32))


class TestDeriveKey(unittest.TestCase):

    def test_deterministic(self):
        master = b"0" * 32
        self.assertEqual(derive_key(master, "encryption", 32), derive_key(master, "encryption", 32))
        self.assertEqual(derive_key(master, "encryption"), derive_key(master, b"encryption"))
        with self.assertRaises(ValueError):
            derive_key(master, "encryption", 0)

    # разные context дают разные ключи, длина ключа может быть любой
    def test_context_separation(self):
        master = b"0" * 32
        key1 = derive_key(master, "encryption", 32)
        key2 = derive_key(master, "authentication", 32)
        self.assertNotEqual(key1, key2)
        self.assertEqual(len(derive_key(master, "encryption", 100)), 100)
        self.assertEqual(derive_key(master, "encryption", 100)[:32], key1)


if __name__ == "__main__":
    unittest.main()
