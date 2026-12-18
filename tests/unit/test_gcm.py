from src.mac import constant_time_equal
from src.modes.gcm import gf_mult
import os
import tracemalloc
import unittest
from unittest.mock import patch
from Crypto.Cipher import AES
from src.aead import AuthenticationError
from src.modes.gcm import GCM


KEY_HEX = "00112233445566778899aabbccddeeff"


KEY = bytes.fromhex(KEY_HEX)


def flipped(data: bytes):
    for i in range(len(data) * 8):
        changed = bytearray(data)
        changed[i // 8] ^= 1 << (i % 8)
        yield bytes(changed)


class TestGcm(unittest.TestCase):

    # шифрование и расшифрование с тем же AAD, в том числе пустым
    def test_roundtrip(self):
        for size in (0, 1, 15, 16, 17, 100):
            for aad in (b"", b"header", os.urandom(50)):
                with self.subTest(size=size, aad=len(aad)):
                    data = os.urandom(size)
                    out = GCM(KEY).encrypt(data, aad)
                    self.assertEqual(len(out), 12 + size + 16)
                    self.assertEqual(GCM(KEY, out[:12]).decrypt(out, aad), data)

    # неверный AAD - AuthenticationError
    def test_wrong_aad(self):
        g = GCM(KEY)
        out = g.encrypt(b"Secret message", b"correct_aad")
        for aad in (b"wrong_aad", b"", b"correct_aaD"):
            with self.subTest(aad=aad):
                with self.assertRaises(AuthenticationError):
                    GCM(KEY, g.nonce).decrypt(out, aad)
        with self.assertRaises(AuthenticationError):
            GCM(KEY).decrypt(b"short", b"correct_aad")

    def test_message_size_limit(self):
        context = GCM(KEY)
        with self.assertRaises(ValueError):
            GCM(KEY, b"")
        with patch("src.modes.gcm.MAX_MESSAGE_SIZE", 1):
            packet = context.encrypt(b"a")
            self.assertEqual(GCM(KEY).decrypt(packet), b"a")
            with patch.object(GCM, "_j0", side_effect=AssertionError("processed oversized input")):
                with self.assertRaisesRegex(ValueError, "must not exceed"):
                    context.seal(b"ab")
                with self.assertRaisesRegex(ValueError, "must not exceed"):
                    context.open(b"ab", bytes(16))
                with self.assertRaisesRegex(ValueError, "must not exceed"):
                    context.decrypt(packet + b"\x00")

    # изменён любой бит шифротекста или тега
    def test_tampered(self):
        out = GCM(KEY).encrypt(b"Another secret", b"aad")
        for bad in flipped(out[12:]):
            with self.assertRaises(AuthenticationError):
                GCM(KEY, out[:12]).decrypt(out[:12] + bad, b"aad")

    # 1000 шифрований - 1000 разных nonce
    def test_unique_nonces(self):
        self.assertEqual(len({GCM(KEY).nonce for _ in range(1000)}), 1000)

    # AAD генерируется порциями. Весь поток превышает бюджет памяти теста.
    def test_large_aad(self):
        budget = 1 << 20
        aad_mib = int(os.environ.get("CRYPTOCORE_AAD_TEST_MIB", "4"))
        self.assertGreater(aad_mib, 1)
        chunk_count = 16 * aad_mib

        def chunks():
            for index in range(chunk_count):
                yield index.to_bytes(8, "big") * (1 << 13)

        nonce = os.urandom(12)
        ref = AES.new(KEY, AES.MODE_GCM, nonce=nonce)
        for chunk in chunks():
            ref.update(chunk)
        _, expected = ref.encrypt_and_digest(b"data")
        tracemalloc.start()
        try:
            _, tag = GCM(KEY, nonce).seal(b"data", chunks())
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(tag, expected)
        self.assertLess(peak, budget)


class TestUtilities(unittest.TestCase):

    def test_tag_comparison_and_field_multiplication(self):
        self.assertTrue(constant_time_equal(b"tag", b"tag"))
        self.assertFalse(constant_time_equal(b"tag", b"bad"))
        self.assertFalse(constant_time_equal(b"tag", b""))
        self.assertEqual(gf_mult(1 << 127, 123), 123)
        self.assertEqual(gf_mult(0, 123), 0)
