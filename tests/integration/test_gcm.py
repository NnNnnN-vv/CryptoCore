from Crypto.Util.asn1 import DerOctetString, DerSequence, DerSetOf
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from Crypto.Cipher import AES
from src.modes.gcm import GCM
from tool_versions import OPENSSL


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


KEY_HEX = "00112233445566778899aabbccddeeff"


KEY = bytes.fromhex(KEY_HEX)


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "src.cli_parser", *args],
                          cwd=ROOT, capture_output=True)


class TestGcmCli(unittest.TestCase):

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

    def gcm(self, op, src, dst, *extra):
        return run_cli("--algorithm", "aes", "--mode", "gcm", op, "--key", KEY_HEX,
                       "--input", src, "--output", dst, *extra)

    def test_roundtrip(self):
        src = self.write("plain.txt", b"example\x00")
        enc = self.path("encrypted.bin")
        out = self.path("decrypted.txt")
        for result in (self.gcm("--encrypt", src, enc, "--aad", "7631"),
                       self.gcm("--decrypt", enc, out, "--aad", "7631")):
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read("decrypted.txt"), self.read("plain.txt"))
        packet = self.read("encrypted.bin")
        self.assertEqual(len(packet), 12 + len(self.read("plain.txt")) + 16)
        nonce = packet[:12].hex()
        for flag, value in (("--nonce", nonce), ("--iv", "00")):
            with self.subTest(flag=flag):
                result = self.gcm("--encrypt", src, enc, flag, value)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"not allowed with --encrypt", result.stderr)
                self.assertEqual(self.read("encrypted.bin"), packet)
        external = self.write("external.bin", packet[12:])
        result = self.gcm("--decrypt", external, out, "--nonce", nonce, "--aad", "7631")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read("decrypted.txt"), self.read("plain.txt"))

    # неверный AAD или изменённый файл
    def test_authentication_failure(self):
        src = self.write("p.txt", b"secret")
        self.gcm("--encrypt", src, self.path("c.bin"), "--aad", "aabbccddeeff")
        data = self.read("c.bin")
        tampered = self.write("t.bin", data[:20] + bytes([data[20] ^ 1]) + data[21:])
        cases = {
            "wrong aad": (self.path("c.bin"), ["--aad", "aabbccddee00"]),
            "no aad": (self.path("c.bin"), []),
            "tampered": (tampered, ["--aad", "aabbccddeeff"]),
        }
        for name, (enc, extra) in cases.items():
            with self.subTest(name):
                out = self.path("should_fail.txt")
                r = self.gcm("--decrypt", enc, out, *extra)
                self.assertEqual(r.returncode, 1)
                self.assertIn(b"[ERROR] Authentication failed", r.stderr)
                self.assertEqual(r.stdout, b"")
                self.assertFalse(os.path.exists(out))
        short = self.write("short.bin", bytes(12 + 15))
        result = self.gcm("--decrypt", short, self.path("short.txt"))
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"too short to contain a 16-byte tag", result.stderr)


@unittest.skipUnless(OPENSSL, "OpenSSL 3.5.2 is required")
class TestOpenSslGcm(unittest.TestCase):
    def test_cms_interoperability(self):
        # openssl enc не поддерживает AEAD. CMS помещает nonce, шифротекст
        # и тег GCM в отдельные DER-поля и оборачивает ключ через AES-KW.
        kek = bytes(range(16))
        message = b"OpenSSL GCM interoperability"
        common = ["-binary", "-secretkey", kek.hex(), "-secretkeyid", "01"]

        def cms(*options, data):
            return subprocess.run([OPENSSL, "cms", *common, *options], input=data,
                                  capture_output=True, check=True).stdout

        encoded = cms("-encrypt", "-aes-128-gcm", "-outform", "DER", data=message)
        envelope = DerSequence().decode(encoded)
        content = DerSequence(explicit=0).decode(envelope[1])
        recipient_set = DerSetOf().decode(content[1])
        recipient = DerSequence(implicit=2).decode(next(iter(recipient_set)))
        wrapped_key = DerOctetString().decode(recipient[3]).payload
        key = AES.new(kek, AES.MODE_KW).unseal(wrapped_key)
        encrypted = DerSequence().decode(content[2])
        algorithm = DerSequence().decode(encrypted[1])
        parameters = DerSequence().decode(algorithm[1])
        nonce = DerOctetString().decode(parameters[0]).payload
        ciphertext = DerOctetString(implicit=0).decode(encrypted[2]).payload
        tag = DerOctetString().decode(content[3]).payload
        self.assertEqual(GCM(key, nonce).open(ciphertext, tag), message)

        nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
        ciphertext, tag = GCM(key, nonce).seal(message)
        parameters[0] = DerOctetString(nonce).encode()
        algorithm[1] = parameters.encode()
        encrypted[1] = algorithm.encode()
        encrypted[2] = DerOctetString(ciphertext, implicit=0).encode()
        content[2] = encrypted.encode()
        content[3] = DerOctetString(tag).encode()
        envelope[1] = DerSequence(list(content), explicit=0).encode()
        self.assertEqual(cms("-decrypt", "-inform", "DER", data=envelope.encode()), message)
