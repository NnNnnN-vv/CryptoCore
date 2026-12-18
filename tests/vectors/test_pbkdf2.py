import hashlib
import hmac
import unittest
from src.kdf import pbkdf2_hmac_sha256
from src.kdf.pbkdf2 import _derive_blocks


class TestPbkdf2(unittest.TestCase):

    # Входы из RFC 6070 с эталонными результатами для SHA-256,
    # а также вектор PBKDF2-HMAC-SHA256 из RFC 7914.
    def test_rfc_vectors(self):
        cases = [
            (b"password", b"salt", 1, 32,
             "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
            (b"password", b"salt", 2, 32,
             "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
            (b"password", b"salt", 4096, 32,
             "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
            (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40,
             "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"),
            (b"passwd", b"salt", 1, 64,
             "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
             "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"),
        ]
        for password, salt, iterations, dklen, expected in cases:
            with self.subTest(password=password, iterations=iterations):
                self.assertEqual(pbkdf2_hmac_sha256(password, salt, iterations, dklen).hex(), expected)

        # RFC 6070 проверяет общий цикл PBKDF2 с эталонной PRF HMAC-SHA1.
        for iterations, expected in (
            (1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
            (2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
            (4096, "4b007901b765489abead49d926f721d065a429c1"),
        ):
            with self.subTest(rfc6070_iterations=iterations):
                def prf(data):
                    return hmac.new(b"password", data, hashlib.sha1).digest()

                self.assertEqual(_derive_blocks(prf, b"salt", iterations, 20, 20).hex(), expected)
