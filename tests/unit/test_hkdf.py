from src.kdf import derive_key
import unittest


class TestDeriveKey(unittest.TestCase):

    def test_deterministic(self):
        master = b"0" * 32
        self.assertEqual(derive_key(master, "encryption", 32), derive_key(master, "encryption", 32))
        self.assertEqual(derive_key(master, "encryption"), derive_key(master, b"encryption"))
        with self.assertRaises(ValueError):
            derive_key(master, "encryption", 0)

    # разные context дают разные ключи, длина ключа может быть любой
    def test_context_separation(self):
        master = b"0" * 32
        key1 = derive_key(master, "encryption", 32)
        key2 = derive_key(master, "authentication", 32)
        self.assertNotEqual(key1, key2)
        self.assertEqual(len(derive_key(master, "encryption", 100)), 100)
        self.assertEqual(derive_key(master, "encryption", 100)[:32], key1)
