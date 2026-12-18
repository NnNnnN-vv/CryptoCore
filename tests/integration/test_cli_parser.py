import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


KEY_HEX = "000102030405060708090a0b0c0d0e0f"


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


class TestCliKeys(CliTestCase):
    """Проверка генерации ключа и предупреждений о слабом ключе через командную строку"""

    KEY_LINE = re.compile(rb"^\[INFO\] Generated random key: ([0-9a-f]{32})\r?$", re.M)

    # шифрование без --key, возвращает ключ, выведенный в stdout
    def encrypt_without_key(self, mode, src, dst):
        r = run_cli("--algorithm", "aes", "--mode", mode, "--encrypt",
                    "--input", src, "--output", dst)
        self.assertEqual(r.returncode, 0, r.stderr)
        # ключ выводится в stdout ровно один раз
        found = self.KEY_LINE.findall(r.stdout)
        self.assertEqual(len(found), 1, r.stdout)
        return found[0].decode()

    # шифрование без --key, расшифрование с выведенным ключом возвращает исходный файл
    def test_generated_key_roundtrip(self):
        data = "Ключ сгенерирован автоматически\n".encode("utf-8") * 5
        src = self.write("plain.txt", data)
        for mode in ["ecb", *IV_MODES]:
            with self.subTest(mode):
                enc, out = self.path(mode + ".enc"), self.path(mode + ".out")
                key_hex = self.encrypt_without_key(mode, src, enc)
                r = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt", "--key", key_hex,
                            "--input", enc, "--output", out)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.read(mode + ".out"), data)
                # ключа нет в выходном файле ни в виде байтов, ни в виде hex-строки
                encrypted = self.read(mode + ".enc")
                self.assertNotIn(bytes.fromhex(key_hex), encrypted)
                self.assertNotIn(key_hex.encode(), encrypted)
                body = len(data) - len(data) % 16 + 16 if mode in ("ecb", "cbc") else len(data)
                self.assertEqual(len(encrypted), body + (16 if mode in IV_MODES else 0))

    # расшифрование без --key - ошибка во всех режимах
    def test_decrypt_requires_key(self):
        src = self.write("plain.txt", b"x" * 32)
        out = self.path("out.bin")
        for mode in ["ecb", *IV_MODES]:
            with self.subTest(mode):
                r = run_cli("--algorithm", "aes", "--mode", mode, "--decrypt",
                            "--input", src, "--output", out)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(b"--key", r.stderr)
                self.assertFalse(os.path.exists(out))

    # слабый ключ даёт предупреждение в stderr, но шифрование работает
    def test_weak_key_warning(self):
        src = self.write("plain.txt", b"weak keys still work")
        weak = {
            "all zeros": "00" * 16,
            "ascending": "000102030405060708090a0b0c0d0e0f",
            "2-byte pattern": "abcd" * 8,
        }
        for name, key in weak.items():
            with self.subTest(name):
                enc = self.path("weak.enc")
                r = run_cli("--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", key,
                            "--input", src, "--output", enc)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(b"[WARNING]", r.stderr)
                self.assertIn(b"weak", r.stderr)
                self.assertNotIn(b"WARNING", r.stdout)
                r = run_cli("--algorithm", "aes", "--mode", "cbc", "--decrypt", "--key", key,
                            "--input", enc, "--output", self.path("weak.out"))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(b"[WARNING]", r.stderr)
                self.assertEqual(self.read("weak.out"), b"weak keys still work")
