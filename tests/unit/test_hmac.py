import hashlib
import unittest
import hmac
from src.mac import HMAC


class TestStreamingHMAC(unittest.TestCase):
    def test_chunk_boundaries(self):
        key = bytes(range(16))
        for size in (0, 15, 16, 17, 64, 135, 136, 137):
            with self.subTest(size=size):
                data = bytes(range(size))
                context = HMAC(key)
                context.update(data[:7])
                context.update(data[7:])
                expected = hmac.new(key, data, hashlib.sha256).digest()
                self.assertEqual(context.digest(), expected)
                self.assertEqual(context.hexdigest(), expected.hex())
