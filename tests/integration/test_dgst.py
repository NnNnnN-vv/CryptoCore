import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from src import file_io
from src.hash import ALGORITHMS
from tool_versions import OPENSSL, SHA256SUM


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


ABC_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"


def run_cli(*args, stdin=None, cwd=ROOT):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        filter(None, (ROOT, os.environ.get("PYTHONPATH")))
    ))
    return subprocess.run([sys.executable, "-m", "src.cli_parser", *args],
                          cwd=cwd, input=stdin, capture_output=True, env=env)


class TestDgstCli(unittest.TestCase):
    """Команда cryptocore dgst через командную строку"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_output_format(self):
        data = b"document contents\n" * 100
        path = self.write("document.txt", data)
        for name in ALGORITHMS:
            with self.subTest(name):
                r = run_cli("dgst", "--algorithm", name, "--input", path)
                self.assertEqual(r.returncode, 0, r.stderr)
                expected = getattr(hashlib, name.replace("-", "_"))(data).hexdigest()
                self.assertEqual(r.stdout, f"{expected}  {path}\n".encode())
                self.assertEqual(r.stderr, b"")

    # пустой файл даёт хеш пустой строки
    def test_empty_file(self):
        path = self.write("empty.txt", b"")
        r = run_cli("dgst", "--algorithm", "sha256", "--input", path)
        self.assertEqual(r.stdout.split()[0],
                         b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    # --input - читает stdin
    def test_stdin(self):
        cases = {
            b"abc": b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ABC_448: b"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        }
        for data, expected in cases.items():
            with self.subTest(data):
                r = run_cli("dgst", "--algorithm", "sha256", "--input", "-", stdin=data)
                self.assertEqual(r.stdout, expected + b"  -\n")

    # --output пишет в файл ту же строку, что иначе ушла бы в stdout
    def test_output_file(self):
        path = self.write("backup.tar", os.urandom(10000))
        out = os.path.join(self.dir, "backup.sha3")
        printed = run_cli("dgst", "--algorithm", "sha3-256", "--input", path)
        r = run_cli("dgst", "--algorithm", "sha3-256", "--input", path, "--output", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, b"")
        with open(out, "rb") as f:
            self.assertEqual(f.read(), printed.stdout)

    # файл в несколько кусков по 8192 байта с неровным хвостом
    def test_multi_chunk_file(self):
        data = os.urandom(3 * file_io.CHUNK_SIZE + 123)
        path = self.write("big.bin", data)
        r = run_cli("dgst", "--algorithm", "sha256", "--input", path)
        self.assertEqual(r.stdout.split()[0].decode(), hashlib.sha256(data).hexdigest())

    # ошибки: нет файла, нельзя записать результат
    def test_file_errors(self):
        r = run_cli("dgst", "--algorithm", "sha256", "--input", os.path.join(self.dir, "missing"))
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"cannot read input file", r.stderr)
        self.assertEqual(r.stdout, b"")

        path = self.write("a.txt", b"a")
        r = run_cli("dgst", "--algorithm", "sha256", "--input", path,
                    "--output", os.path.join(self.dir, "no_dir", "out"))
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"cannot write output file", r.stderr)

    # аргументы шифрования и неизвестный алгоритм команда dgst не принимает
    def test_invalid_arguments(self):
        path = self.write("a.txt", b"a")
        base = ["dgst", "--algorithm", "sha256", "--input", path]
        cases = {
            "--key": base + ["--key", "00" * 16],
            "--mode": base + ["--mode", "cbc"],
            "--iv": base + ["--iv", "00" * 16],
            "--encrypt": base + ["--encrypt"],
            "--decrypt": base + ["--decrypt"],
            "unknown algorithm": ["dgst", "--algorithm", "md5", "--input", path],
            "missing --algorithm": ["dgst", "--input", path],
            "missing --input": ["dgst", "--algorithm", "sha256"],
        }
        for name, args in cases.items():
            with self.subTest(name):
                r = run_cli(*args)
                self.assertEqual(r.returncode, 2)
                self.assertTrue(r.stderr.strip())
                self.assertEqual(r.stdout, b"")

    # вывод совпадает с sha256sum: в каталоге файла, с относительным путём
    @unittest.skipUnless(SHA256SUM, "GNU Coreutils sha256sum 8.32 is required")
    def test_matches_sha256sum(self):
        for name, data in {"text.txt": b"compare with sha256sum\n" * 50,
                           "empty.bin": b"", "random.bin": os.urandom(100000)}.items():
            with self.subTest(name):
                self.write(name, data)
                ours = run_cli("dgst", "--algorithm", "sha256", "--input", name, cwd=self.dir)
                # -t: текстовый режим, в Windows без него sha256sum ставит * перед именем
                theirs = subprocess.run([SHA256SUM, "-t", name], cwd=self.dir,
                                        capture_output=True, check=True)
                self.assertEqual(ours.stdout, theirs.stdout)

    # Сверка SHA3-256 с OpenSSL.
    @unittest.skipUnless(OPENSSL, "OpenSSL 3.5.2 is required")
    def test_matches_system_sha3(self):
        for name, data in {"text.txt": b"compare sha3\n" * 50, "empty.bin": b"",
                           "random.bin": os.urandom(100000)}.items():
            with self.subTest(name):
                self.write(name, data)
                ours = run_cli("dgst", "--algorithm", "sha3-256", "--input", name, cwd=self.dir)
                cmd = [OPENSSL, "dgst", "-sha3-256", "-r", name]
                theirs = subprocess.run(cmd, cwd=self.dir, capture_output=True, check=True)
                self.assertEqual(ours.stdout.split()[0], theirs.stdout.split()[0])
