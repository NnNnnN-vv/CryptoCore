import hashlib
import unittest
from unittest.mock import patch
from src.kdf import generate_salt, pbkdf2_hmac_sha256
from src.mac import HMAC


class TestPbkdf2(unittest.TestCase):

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

    # 1000 случайных salt и ни одного повтора
    def test_unique_salts(self):
        self.assertEqual(len({generate_salt() for _ in range(1000)}), 1000)
