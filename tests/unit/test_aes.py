import unittest
from src import aes
from src.modes import ecb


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
