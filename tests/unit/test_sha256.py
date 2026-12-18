import hashlib
from src.hash import SHA256
import unittest
from src.hash import ALGORITHMS


class TestAvalanche(unittest.TestCase):
    """Изменение одного бита входа меняет около половины битов хеша"""

    # число различающихся битов двух хешей в виде hex-строк
    @staticmethod
    def bits_changed(hash1, hash2):
        return bin(int(hash1, 16) ^ int(hash2, 16)).count("1")


    def test_single_bit_avalanche(self):
        for name, cls in ALGORITHMS.items():
            with self.subTest(name):
                diff = self.bits_changed(cls().hash(b"Hello, world!"), cls().hash(b"Hello, world?"))
                self.assertTrue(100 < diff < 156, f"only {diff} bits changed")


class TestStreamingSHA256(unittest.TestCase):
    def test_chunk_boundaries(self):
        for size in (0, 15, 16, 17, 64, 135, 136, 137):
            with self.subTest(size=size):
                data = bytes(range(size))
                context = SHA256()
                context.update(data[:7])
                context.update(data[7:])
                expected = hashlib.sha256(data).digest()
                self.assertEqual(context.digest(), expected)
                self.assertEqual(context.hexdigest(), expected.hex())
