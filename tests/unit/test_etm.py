from src.aead import EncryptThenMac
import hmac
import os
import unittest
from src.aead import AuthenticationError


KEY_HEX = "00112233445566778899aabbccddeeff"


KEY = bytes.fromhex(KEY_HEX)


def flipped(data: bytes):
    for i in range(len(data) * 8):
        changed = bytearray(data)
        changed[i // 8] ^= 1 << (i % 8)
        yield bytes(changed)


class TestEncryptThenMac(unittest.TestCase):

    def test_roundtrip(self):
        etm = EncryptThenMac(KEY)
        for size in (0, 1, 16, 100):
            for aad in (b"", b"header"):
                data = os.urandom(size)
                packet = etm.encrypt(data, aad)
                body, tag = packet[:-32], packet[-32:]
                self.assertEqual(tag, hmac.digest(etm.k_m, body + aad, "sha256"))
                self.assertEqual(etm.decrypt(packet, aad), data)

    # неверный AAD или другой ключ - AuthenticationError
    def test_wrong_aad(self):
        etm = EncryptThenMac(KEY)
        out = etm.encrypt(b"Secret message", b"correct_aad")
        with self.assertRaises(AuthenticationError):
            etm.decrypt(out, b"wrong_aad")
        with self.assertRaises(AuthenticationError):
            EncryptThenMac(os.urandom(16)).decrypt(out, b"correct_aad")

    # изменён любой бит IV, шифротекста или тега
    def test_tampered(self):
        etm = EncryptThenMac(KEY)
        out = etm.encrypt(b"Another secret", b"aad")
        for bad in flipped(out):
            with self.assertRaises(AuthenticationError):
                etm.decrypt(bad, b"aad")
