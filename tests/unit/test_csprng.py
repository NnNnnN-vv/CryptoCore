from pathlib import Path
from unittest.mock import patch
import tempfile
import unittest
from unittest import mock
from src import csprng


class TestCsprng(unittest.TestCase):
    """Проверка генератора случайных байт из csprng.py"""

    def test_1000_unique_keys(self):
        keys = set()
        for _ in range(1000):
            key = csprng.generate_random_bytes(16).hex()
            self.assertNotIn(key, keys, f"duplicate key found: {key}")
            keys.add(key)
        self.assertEqual(len(keys), 1000)

    def test_hamming_weight(self):
        weights = [sum(bin(b).count("1") for b in csprng.generate_random_bytes(16))
                   for _ in range(1000)]
        ratio = sum(weights) / (1000 * 128)
        self.assertGreater(ratio, 0.48)
        self.assertLess(ratio, 0.52)
        self.assertGreater(min(weights), 32)
        self.assertLess(max(weights), 96)


    def test_os_failure(self):
        for error in (OSError("device not ready"), NotImplementedError("no source")):
            with self.subTest(error=type(error).__name__):
                with mock.patch("src.csprng.os.urandom", side_effect=error):
                    with self.assertRaises(csprng.RandomGenerationError) as ctx:
                        csprng.generate_random_bytes(16)
                self.assertIn("random bytes", str(ctx.exception))
        with mock.patch("src.csprng.os.urandom", return_value=b"short"):
            with self.assertRaises(csprng.RandomGenerationError):
                csprng.generate_random_bytes(16)
class TestUtilities(unittest.TestCase):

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
