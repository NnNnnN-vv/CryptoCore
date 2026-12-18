import hashlib
import unittest
from src.hash import SHA3_256


class TestStreamingSHA3_256(unittest.TestCase):
    def test_chunk_boundaries(self):
        for size in (0, 15, 16, 17, 64, 135, 136, 137):
            with self.subTest(size=size):
                data = bytes(range(size))
                context = SHA3_256()
                context.update(data[:7])
                context.update(data[7:])
                expected = hashlib.sha3_256(data).digest()
                self.assertEqual(context.digest(), expected)
                self.assertEqual(context.hexdigest(), expected.hex())
