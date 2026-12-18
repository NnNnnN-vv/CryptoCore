import unittest
from src.modes import ecb


class TestEcb(unittest.TestCase):

    # pad дописывает нужное число байт, unpad отбрасывает неверное дополнение
    def test_padding(self):
        # пустые данные -> целый блок из 0x10
        self.assertEqual(ecb.pad(b""), b"\x10" * 16)
        # 3 байта -> не хватает 13, дописывается тринадцать байт 0x0d
        self.assertEqual(ecb.pad(b"abc"), b"abc" + b"\x0d" * 13)
        # ровно 16 байт -> добавляется ещё один целый блок
        self.assertEqual(ecb.pad(b"a" * 16), b"a" * 16 + b"\x10" * 16)
        # неверные дополнения: длина 0, длина 17, байты дополнения не одинаковые
        for bad in (b"a" * 15 + b"\x00", b"a" * 15 + b"\x11", b"a" * 14 + b"\x01\x02"):
            with self.assertRaises(ValueError):
                ecb.unpad(bad)
