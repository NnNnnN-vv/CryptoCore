from src import cli_parser
import errno
import hashlib
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch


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
