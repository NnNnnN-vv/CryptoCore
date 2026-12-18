import unittest
from src.mac import CMAC, HMAC


CMAC_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


class TestHmac(unittest.TestCase):
    """HMAC-SHA256: RFC 4231"""

    def test_rfc4231_vectors(self):
        cases = [
            ("0b" * 20, b"Hi There",
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            ("4a656665", b"what do ya want for nothing?",
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            ("aa" * 20, b"\xdd" * 50,
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            ("0102030405060708090a0b0c0d0e0f10111213141516171819", b"\xcd" * 50,
             "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            ("aa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            ("aa" * 131, b"This is a test using a larger than block-size key and a larger "
                         b"than block-size data. The key needs to be hashed before being "
                         b"used by the HMAC algorithm.",
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ]
        for number, (key, data, expected) in zip((1, 2, 3, 4, 6, 7), cases):
            with self.subTest(case=number):
                self.assertEqual(HMAC(bytes.fromhex(key), "sha256").compute(data), expected)


class TestCmac(unittest.TestCase):
    """AES-CMAC:  NIST SP 800-38B"""

    def test_nist_vectors(self):
        message = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
        expected = {
            0: "bb1d6929e95937287fa37d129b756746",
            16: "070a16b46b4d4144f79bdd9dd04a287c",
            40: "dfa66747de9ae63030ca32611497c827",
            64: "51f0bebf7e3b9d92fc49741779363cfe",
        }
        for n, mac in expected.items():
            with self.subTest(n=n):
                self.assertEqual(CMAC(CMAC_KEY).compute(message[:n]), mac)
