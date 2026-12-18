from src.hash import SHA256, SHA3_256
import hashlib
import unittest


ABC_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"


ABC_896 = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
           b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")


class TestSha256(unittest.TestCase):
    """SHA-256: векторы NIST"""

    # примеры из FIPS 180-4 и NIST CAVP: пустая строка, abc, 448 и 896 бит, миллион 'a'
    def test_nist_vectors(self):
        vectors = {
            b"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ABC_448: "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ABC_896: "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            b"a" * 1_000_000: "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        }
        for data, expected in vectors.items():
            with self.subTest(len=len(data)):
                self.assertEqual(SHA256().hash(data), expected)


class TestSha3(unittest.TestCase):
    """SHA3-256: векторы NIST"""

    def test_nist_vectors(self):
        vectors = {
            b"": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            b"abc": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            ABC_448: "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
            ABC_896: "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18",
            b"a" * 1_000_000: "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
        }
        for data, expected in vectors.items():
            with self.subTest(len=len(data)):
                self.assertEqual(SHA3_256().hash(data), expected)
        edge = bytes(135)
        self.assertEqual(SHA3_256.padding(len(edge)), b"\x86")
        self.assertEqual(SHA3_256(edge).digest(), hashlib.sha3_256(edge).digest())
