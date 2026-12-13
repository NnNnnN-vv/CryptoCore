"""Проверки публичного API, очистки пароля и совместимости GCM."""

import errno
import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from Crypto.Cipher import AES
from Crypto.Util.asn1 import DerOctetString, DerSequence, DerSetOf

from src import aes, cli_parser, csprng, file_io
from src.mac import constant_time_equal
from src.modes import ecb
from src.modes.gcm import GCM, gf_mult


class TestAes(unittest.TestCase):
    def test_fips_197_block(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.encrypt_block(key, plain), cipher)
        self.assertEqual(aes.decrypt_block(key, cipher), plain)
        for data in (b"", bytes(17)):
            with self.assertRaises(ValueError):
                aes.encrypt_block(key, data)
        with self.assertRaises(ValueError):
            aes.decrypt_block(b"", cipher)
        with self.assertRaises(ValueError):
            ecb.unpad(b"")


class TestUtilities(unittest.TestCase):
    def test_binary_file_helpers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data"
            file_io.write_file(path, b"ab", b"cd", b"e")
            self.assertEqual(file_io.read_file(path), b"abcde")
            self.assertEqual(list(file_io.read_chunks(path, 2)), [b"ab", b"cd", b"e"])
            with self.assertRaises(ValueError):
                list(file_io.read_chunks(path, -1))
            self.assertEqual(file_io.split_iv(b"abcde", 2), (b"ab", b"cde"))
            with self.assertRaises(ValueError):
                file_io.split_iv(b"a", 2)

    def test_random_file_and_invalid_lengths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rng"
            csprng.write_random_file(path, 17, 8)
            self.assertEqual(path.stat().st_size, 17)
            for total, chunk in ((-1, 8), (17, 0)):
                with self.assertRaises(ValueError):
                    csprng.write_random_file(path, total, chunk)
                self.assertEqual(path.stat().st_size, 17)
        with self.assertRaises(TypeError):
            csprng.generate_random_bytes(True)
        with self.assertRaises(ValueError):
            csprng.generate_random_bytes(0)
        with patch.object(csprng.os, "urandom", return_value=b""):
            with self.assertRaises(csprng.RandomGenerationError):
                csprng.generate_random_bytes(1)

    def test_tag_comparison_and_field_multiplication(self):
        self.assertTrue(constant_time_equal(b"tag", b"tag"))
        self.assertFalse(constant_time_equal(b"tag", b"bad"))
        self.assertFalse(constant_time_equal(b"tag", b""))
        self.assertEqual(gf_mult(1 << 127, 123), 123)
        self.assertEqual(gf_mult(0, 123), 0)


class TestCliState(unittest.TestCase):
    def test_password_redacted_and_buffer_wiped(self):
        for options in (["--password", "test-secret"], ["--password=test-secret"]):
            for fail in (False, True):
                with self.subTest(options=options, fail=fail):
                    argv = ["cryptocore", "derive", *options, "--salt", "00"]
                    original = ["python", *argv]
                    captured = []

                    def derive(password, *params):
                        self.assertEqual(password, b"test-secret")
                        self.assertFalse(any("test-secret" in arg for arg in argv + original))
                        captured.append(password)
                        if fail:
                            raise ValueError("test failure")
                        return b"key"

                    with patch.object(sys, "argv", argv), patch.object(
                        sys, "orig_argv", original, create=True
                    ), patch.object(
                        cli_parser.kdf, "pbkdf2_hmac_sha256", side_effect=derive
                    ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        self.assertEqual(cli_parser.main(), int(fail))
                    self.assertEqual(captured[0], bytes(len("test-secret")))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_parser.main(
                ["derive", "--password", "test-secret", "--salt", "00", "--iterations", "1"]
            ), 0)

    def test_password_file_and_permission_error(self):
        with tempfile.TemporaryDirectory() as directory:
            password = Path(directory) / "password"
            output = Path(directory) / "key"
            password.write_bytes(b"test-secret\r\n")
            args = ["derive", "--password-file", str(password), "--salt", "ab",
                    "--iterations", "2", "--output", str(output)]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli_parser.main(args), 0)
            expected = hashlib.pbkdf2_hmac("sha256", b"test-secret", b"\xab", 2)
            self.assertEqual(output.read_bytes(), expected)
            for flag, value in (("--salt", "zz"), ("--salt", "00 11"),
                                ("--iterations", "a"), ("--length", "0")):
                with self.subTest(flag=flag, value=value), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        cli_parser.main(args + [flag, value])
                    self.assertEqual(error.exception.code, 2)
            with redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(cli_parser.main(args + ["--output", directory]), 1)
            self.assertIn("cannot write output file", stderr.getvalue())
            with patch("builtins.open", side_effect=PermissionError(errno.EACCES, "denied")), \
                    redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(cli_parser.main(args), 1)
            self.assertIn("cannot read password file", stderr.getvalue())


OPENSSL = shutil.which("openssl")


@unittest.skipUnless(OPENSSL, "openssl not found in PATH")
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
