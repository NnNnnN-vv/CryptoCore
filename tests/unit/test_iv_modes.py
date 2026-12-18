import unittest
from src.modes import iv_modes


class TestIvModes(unittest.TestCase):
    def test_invalid_iv(self):
        self.assertEqual(len(iv_modes.generate_iv()), 16)
        for operation in (iv_modes.cbc_encrypt, iv_modes.cbc_decrypt,
                          iv_modes.cfb_encrypt, iv_modes.cfb_decrypt,
                          iv_modes.ofb_crypt, iv_modes.ctr_crypt):
            with self.subTest(operation=operation.__name__), self.assertRaises(ValueError):
                operation(bytes(16), bytes(15), bytes(16))
