import os
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


CMAC_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def run_cli(*args, cwd=ROOT):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        filter(None, (ROOT, os.environ.get("PYTHONPATH")))
    ))
    return subprocess.run([sys.executable, "-m", "src.cli_parser", *args],
                          cwd=cwd, capture_output=True, env=env)


class TestMacCli(unittest.TestCase):
    """Команда cryptocore dgst с --hmac, --cmac и --verify"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path


    # CMAC: SP 800-38B и проверка через --verify
    def test_cmac(self):
        message = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        path = self.write("m.bin", message)
        args = ["dgst", "--cmac", "--key", CMAC_KEY.hex(), "--input", path]
        r = run_cli(*args)
        self.assertEqual(r.stdout, f"070a16b46b4d4144f79bdd9dd04a287c {path}\n".encode())
        mac_file = self.write("m.cmac", r.stdout)
        r = run_cli(*args, "--verify", mac_file)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"[OK] CMAC verification successful", r.stdout)
        self.write("m.bin", message + b"!")
        r = run_cli(*args, "--verify", mac_file)
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"[ERROR] CMAC verification failed", r.stderr)
