from src import cli_parser
import hashlib
import os
import tempfile
import tracemalloc
import unittest
from unittest import mock
from src.hash import ALGORITHMS


class FastSha256:
    block_size = 64

    def __init__(self, data=b""):
        self._h = hashlib.sha256(data)

    def update(self, data):
        self._h.update(data)

    def digest(self):
        return self._h.digest()

    def hexdigest(self):
        return self._h.hexdigest()


def write_big_file(path, size, reference):
    with open(path, "wb") as f:
        written, i = 0, 0
        while written < size:
            piece = (i.to_bytes(8, "big") * (1 << 17))[:min(1 << 20, size - written)]
            f.write(piece)
            reference.update(piece)
            written += len(piece)
            i += 1
    return reference.hexdigest()


class TestBigFile(unittest.TestCase):
    """Файл больше 1 ГБ хешируется по кускам, память не растёт с размером файла"""

    def test_larger_than_1gb(self):
        with tempfile.TemporaryDirectory() as d:
            path, out = os.path.join(d, "big.bin"), os.path.join(d, "big.sha256")
            expected = write_big_file(path, (1 << 30) + 1, hashlib.sha256())
            tracemalloc.start()
            try:
                with mock.patch.dict(ALGORITHMS, {"sha256": FastSha256}):
                    code = cli_parser.main(["dgst", "--algorithm", "sha256",
                                            "--input", path, "--output", out])
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertEqual(code, 0)
            with open(out, "rb") as f:
                self.assertEqual(f.read().split()[0].decode(), expected)
            self.assertLess(peak, 10 << 20)
