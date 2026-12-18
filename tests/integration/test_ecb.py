import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from tool_versions import OPENSSL


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


KEY_HEX = "000102030405060708090a0b0c0d0e0f"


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


class TestCli(CliTestCase):
    """Проверка программы целиком через командную строку, режим ECB"""

    def test_roundtrip_text_and_binary(self):
        samples = {
            "text.txt": "Hello, CryptoCore!\r\nПривет, мир!\n".encode("utf-8"),  # текст
            "binary.bin": bytes(range(256)) * 41 + b"\x00\xff",  # все возможные значения байта
            "empty.txt": b"",                                     # пустой файл
            "exact_block.bin": b"A" * 32,                         # длина кратна 16
        }
        for name, data in samples.items():
            with self.subTest(name):
                src = self.write(name, data)
                enc, dec = self.path(name + ".enc"), self.path(name + ".out")
                r = run_cli(*self.base_args("--encrypt", src, enc))
                self.assertEqual(r.returncode, 0, r.stderr)
                r = run_cli(*self.base_args("--decrypt", enc, dec))
                self.assertEqual(r.returncode, 0, r.stderr)
                # шифротекст отличается от исходных данных
                self.assertNotEqual(self.read(name + ".enc"), data)
                # расшифрованный файл совпадает с исходным байт в байт
                self.assertEqual(self.read(name + ".out"), data)

    # каждый неверный вызов должен дать ненулевой код, текст в stderr
    # и не создать выходной файл
    def test_invalid_arguments(self):
        src = self.write("plain.txt", b"data")
        out = self.path("out.bin")
        good = self.base_args("--encrypt", src, out)

        # правильные аргументы без одного флага (и его значения, если оно есть)
        def without(flag, has_value=True):
            i = good.index(flag)
            return good[:i] + good[i + (2 if has_value else 1):]

        # правильные аргументы с другим значением ключа
        def with_key(key):
            return ["--algorithm", "aes", "--mode", "ecb", "--encrypt", "--key", key,
                    "--input", src, "--output", out]

        cases = {
            "no arguments": [],
            "missing --algorithm": without("--algorithm"),
            "missing --mode": without("--mode"),
            # при расшифровании ключ обязателен
            "missing --key on decrypt": ["--algorithm", "aes", "--mode", "ecb", "--decrypt",
                                         "--input", src, "--output", out],
            "missing --input": without("--input"),
            "missing operation": without("--encrypt", has_value=False),
            "both operations": good + ["--decrypt"],
            "unknown algorithm": ["--algorithm", "des"] + without("--algorithm"),
            "unknown mode": ["--mode", "xts"] + without("--mode"),
            "key not hex": with_key("zz0102030405060708090a0b0c0d0e0f"),
            "key too short": with_key("000102"),
            "key too long": with_key(KEY_HEX + "00"),
            "key odd length": with_key(KEY_HEX[:-1]),
            "unknown argument": good + ["--bogus"],
        }
        for name, args in cases.items():
            with self.subTest(name):
                r = run_cli(*args)
                self.assertNotEqual(r.returncode, 0)
                self.assertTrue(r.stderr.strip())
                self.assertFalse(os.path.exists(out))

    # ошибки чтения и записи файлов дают понятное сообщение
    def test_file_errors(self):
        # входного файла не существует
        r = run_cli(*self.base_args("--encrypt", self.path("missing.txt"), self.path("o.bin")))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"cannot read input file", r.stderr)

        # вместо входного файла указан каталог
        r = run_cli(*self.base_args("--encrypt", self.dir, self.path("o.bin")))
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(r.stderr.strip())

        # выходной файл в несуществующем каталоге
        src = self.write("plain.txt", b"data")
        r = run_cli(*self.base_args("--encrypt", src, self.path("no_dir/o.bin")))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"cannot write output file", r.stderr)

    # тот же файл и тот же ключ должны дать тот же шифротекст, что и у OpenSSL
    # тест пропускается, если openssl не установлен
    @unittest.skipUnless(OPENSSL, "OpenSSL 3.5.2 is required")
    def test_matches_openssl(self):
        # запуск openssl enc в режиме ECB с ключом из примеров
        def openssl(*args):
            subprocess.run([OPENSSL, "enc", "-aes-128-ecb", "-K", KEY_HEX, *args], check=True)

        # один файл с длиной, не кратной 16, и один с кратной
        for name, data in {"odd.txt": b"Compare with OpenSSL\n" * 7, "multi16.bin": os.urandom(64)}.items():
            with self.subTest(name):
                src = self.write(name, data)
                ours, ref = self.path(name + ".ours"), self.path(name + ".ref")
                run_cli(*self.base_args("--encrypt", src, ours))
                openssl("-in", src, "-out", ref)
                # OpenSSL по умолчанию тоже дополняет по PKCS#7, файлы совпадают полностью
                self.assertEqual(self.read(name + ".ours"), self.read(name + ".ref"))

                # и в обратную сторону: расшифровать у себя то, что зашифровал OpenSSL
                back = self.path(name + ".back")
                r = run_cli(*self.base_args("--decrypt", ref, back))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.read(name + ".back"), data)

        src = self.write("nopad.bin", b"B" * 32)
        run_cli(*self.base_args("--encrypt", src, self.path("nopad.ours")))
        openssl("-nopad", "-in", src, "-out", self.path("nopad.ref"))
        self.assertEqual(self.read("nopad.ours")[:32], self.read("nopad.ref"))
        self.assertEqual(len(self.read("nopad.ours")), 48)
