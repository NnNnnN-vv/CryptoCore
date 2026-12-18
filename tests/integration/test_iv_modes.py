import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from tool_versions import OPENSSL


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


KEY_HEX = "000102030405060708090a0b0c0d0e0f"


IV_HEX = "AABBCCDDEEFF00112233445566778899"


IV = bytes.fromhex(IV_HEX)


IV_MODES = ["cbc", "cfb", "ofb", "ctr"]


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "src.cli_parser", *args],
                          cwd=ROOT, capture_output=True)


class CliTestCase(unittest.TestCase):
    """Общие вспомогательные методы для тестов командной строки"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, data):
        with open(self.path(name), "wb") as f:
            f.write(data)
        return self.path(name)

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    # правильный набор аргументов, op - "--encrypt" или "--decrypt"
    def base_args(self, op, src, dst=None, mode="ecb", iv=None):
        args = ["--algorithm", "aes", "--mode", mode, op, "--key", KEY_HEX, "--input", src]
        args += ["--iv", iv] if iv else []
        return args + (["--output", dst] if dst else [])


class TestCliIvModes(CliTestCase):
    """Проверка режимов CBC, CFB, OFB, CTR через командную строку"""

    SAMPLES = {
        "text.txt": "Hello, CryptoCore!\r\nПривет, мир!\n".encode("utf-8"),  # текст
        "binary.bin": bytes(range(256)) * 5 + b"\x00\xff",  # бинарные данные, длина не кратна 16
        "empty.txt": b"",                                    # пустой файл
        "exact_block.bin": b"A" * 32,                        # длина кратна 16
    }

    def test_roundtrip(self):
        for mode in IV_MODES:
            for name, data in self.SAMPLES.items():
                with self.subTest(mode=mode, name=name):
                    src = self.write(name, data)
                    enc, dec = self.path(f"{name}.{mode}.enc"), self.path(f"{name}.{mode}.out")
                    r = run_cli(*self.base_args("--encrypt", src, enc, mode))
                    self.assertEqual(r.returncode, 0, r.stderr)
                    r = run_cli(*self.base_args("--decrypt", enc, dec, mode))
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(self.read(f"{name}.{mode}.out"), data)
                    body = len(data) - len(data) % 16 + 16 if mode == "cbc" else len(data)
                    self.assertEqual(len(self.read(f"{name}.{mode}.enc")), 16 + body)

    # --iv в неподходящем месте или неверного вида даёт ошибку
    def test_iv_argument_errors(self):
        src = self.write("plain.txt", b"data" * 8)
        out = self.path("out.bin")
        cases = {
            # при шифровании --iv не принимается
            "iv with encrypt": self.base_args("--encrypt", src, out, "cbc", iv=IV_HEX),
            # ECB не использует IV
            "iv with ecb": self.base_args("--decrypt", src, out, "ecb", iv=IV_HEX),
            "iv not hex": self.base_args("--decrypt", src, out, "cbc", iv="zz" + IV_HEX[2:]),
            "iv too short": self.base_args("--decrypt", src, out, "cbc", iv="aabbcc"),
            "iv too long": self.base_args("--decrypt", src, out, "cbc", iv=IV_HEX + "00"),
            "iv odd length": self.base_args("--decrypt", src, out, "cbc", iv=IV_HEX[:-1]),
        }
        for mode in IV_MODES:
            cases["iv with encrypt " + mode] = self.base_args("--encrypt", src, out, mode, iv=IV_HEX)
        for name, args in cases.items():
            with self.subTest(name):
                r = run_cli(*args)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(b"--iv", r.stderr)
                self.assertFalse(os.path.exists(out))

    # без --iv файл короче 16 байт не содержит полного IV
    def test_file_too_short_for_iv(self):
        out = self.path("out.bin")
        for mode in IV_MODES:
            for size in (0, 1, 15):
                with self.subTest(mode=mode, size=size):
                    src = self.write("short.bin", b"x" * size)
                    r = run_cli(*self.base_args("--decrypt", src, out, mode))
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn(b"too short", r.stderr)
                    self.assertFalse(os.path.exists(out))

    # запуск openssl enc в нужном режиме
    # aes-128-cfb в OpenSSL - это CFB с сегментом 128 бит
    def openssl(self, mode, *args):
        subprocess.run([OPENSSL, "enc", f"-aes-128-{mode}", "-K", KEY_HEX, *args], check=True)

    # шифрование cryptocore, расшифрование OpenSSL
    @unittest.skipUnless(OPENSSL, "OpenSSL 3.5.2 is required")
    def test_cryptocore_to_openssl(self):
        for mode in IV_MODES:
            for name, data in self.SAMPLES.items():
                with self.subTest(mode=mode, name=name):
                    src = self.write(name, data)
                    enc = self.path("ours.enc")
                    r = run_cli(*self.base_args("--encrypt", src, enc, mode))
                    self.assertEqual(r.returncode, 0, r.stderr)
                    full = self.read("ours.enc")
                    body = self.write("ours.body", full[16:])
                    self.openssl(mode, "-d", "-iv", full[:16].hex(),
                                 "-in", body, "-out", self.path("openssl.out"))
                    self.assertEqual(self.read("openssl.out"), data)

    # шифрование OpenSSL, расшифрование cryptocore
    @unittest.skipUnless(OPENSSL, "OpenSSL 3.5.2 is required")
    def test_openssl_to_cryptocore(self):
        for mode in IV_MODES:
            for name, data in self.SAMPLES.items():
                with self.subTest(mode=mode, name=name):
                    src = self.write(name, data)
                    enc = self.path("openssl.enc")
                    self.openssl(mode, "-iv", IV_HEX, "-in", src, "-out", enc)
                    # OpenSSL пишет шифротекст без IV, поэтому IV передаётся через --iv
                    out = self.path("ours.out")
                    r = run_cli(*self.base_args("--decrypt", enc, out, mode, iv=IV_HEX))
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(self.read("ours.out"), data)
                    # тот же шифротекст с IV в начале файла расшифровывается без --iv
                    joined = self.write("joined.enc", IV + self.read("openssl.enc"))
                    r = run_cli(*self.base_args("--decrypt", joined, out, mode))
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(self.read("ours.out"), data)
