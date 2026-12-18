from src.modes import iv_modes
import unittest
from src.modes import ecb


class TestEcb(unittest.TestCase):

    def test_nist_vector(self):
        # NIST SP 800-38A, F.1.1, первый блок AES-128-ECB.
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        expected = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97")
        ciphertext = ecb.encrypt(key, plaintext)
        self.assertEqual(ciphertext[:16], expected)
        self.assertEqual(ecb.decrypt(key, ciphertext), plaintext)
        with self.assertRaises(ValueError):
            ecb.decrypt(key, b"")


class TestIvModes(unittest.TestCase):
    """Проверка алгоритмов из iv_modes.py без командной строки"""

    # NIST SP 800-38A, приложение F: первый блок шифротекста для каждого режима
    def test_nist_vectors(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        expected = {
            "cbc": (iv, "7649abac8119b246cee98e9b12e9197d"),
            "cfb": (iv, "3b3fd92eb72dad20333449f8e83cfb4a"),
            "ofb": (iv, "3b3fd92eb72dad20333449f8e83cfb4a"),
            # в примере NIST для CTR начальное значение счётчика другое
            "ctr": (bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
                    "874d6191b620e3261bef6864990db6ce"),
        }
        for mode, (mode_iv, block) in expected.items():
            with self.subTest(mode):
                encrypt, _ = iv_modes.MODES[mode]
                self.assertEqual(encrypt(key, mode_iv, plaintext)[:16], bytes.fromhex(block))
