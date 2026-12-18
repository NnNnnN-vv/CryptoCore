from src import file_io
import tempfile
import unittest
from pathlib import Path


class TestUtilities(unittest.TestCase):
    def test_binary_file_helpers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data"
            file_io.write_file(path, b"ab", b"cd", b"e")
            self.assertEqual(file_io.read_file(path), b"abcde")
            self.assertEqual(list(file_io.read_chunks(path, 2)), [b"ab", b"cd", b"e"])
            with self.assertRaises(ValueError):
                list(file_io.read_chunks(path, -1))
            self.assertEqual(file_io.split_iv(b"abcde", 2), (b"ab", b"cde"))
            with self.assertRaises(ValueError):
                file_io.split_iv(b"a", 2)
