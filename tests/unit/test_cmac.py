import unittest
from Crypto.Cipher import AES
from Crypto.Hash import CMAC as reference_cmac
from src.mac import CMAC


class TestStreamingCMAC(unittest.TestCase):
    def test_chunk_boundaries(self):
        key = bytes(range(16))
        for size in (0, 15, 16, 17, 64, 135, 136, 137):
            with self.subTest(size=size):
                data = bytes(range(size))
                context = CMAC(key)
                context.update(data[:7])
                context.update(data[7:])
                expected = reference_cmac.new(key, data, ciphermod=AES).digest()
                self.assertEqual(context.digest(), expected)
                self.assertEqual(context.hexdigest(), expected.hex())
