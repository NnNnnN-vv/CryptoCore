import unittest
from src.modes.gcm import GCM


K = bytes.fromhex("feffe9928665731c6d6a8f9467308308")


P = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                  "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")


A = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")


class TestGcm(unittest.TestCase):

    # тестовые случаи 1-4 и 6 из спецификации GCM, на которой основан SP 800-38D
    def test_nist_vectors(self):
        cases = [
            (bytes(16), bytes(12), b"", b"", "", "58e2fccefa7e3061367f1d57a4e7455a"),
            (bytes(16), bytes(12), bytes(16), b"", "0388dace60b6a392f328c2b971b2fe78",
             "ab6e47d42cec13bdf53a67b21257bddf"),
            (K, bytes.fromhex("cafebabefacedbaddecaf888"), P, b"",
             "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
             "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
             "4d5c2af327cd64a62cf35abd2ba6fab4"),
            (K, bytes.fromhex("cafebabefacedbaddecaf888"), P[:60], A,
             "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
             "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
             "5bc94fbc3221a5db94fae95ae7121a47"),
            (K, bytes.fromhex("9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
                              "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b"), P[:60], A,
             "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
             "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
             "619cc5aefffe0bfa462af43c1699d050"),
        ]
        for number, (key, nonce, plaintext, aad, c, tag) in zip((1, 2, 3, 4, 6), cases):
            with self.subTest(case=number):
                ciphertext, t = GCM(key, nonce).seal(plaintext, aad)
                self.assertEqual((ciphertext.hex(), t.hex()), (c, tag))
                self.assertEqual(GCM(key, nonce).open(ciphertext, t, aad), plaintext)
