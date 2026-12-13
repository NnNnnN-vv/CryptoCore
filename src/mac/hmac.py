"""HMAC и сравнение тегов средствами стандартной библиотеки."""

from hmac import compare_digest

from ..hash import ALGORITHMS

IPAD = 0x36
OPAD = 0x5C


# побайтовый XOR ключа с повторённым байтом
def _xor_with(key: bytes, pad_byte: int) -> bytes:
    return bytes(b ^ pad_byte for b in key)


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Сравнить байтовые теги без раннего выхода по содержимому."""
    return compare_digest(a, b)


class HMAC:

    def __init__(self, key: bytes, hash_function: str = "sha256"):
        self.hash_function = ALGORITHMS[hash_function]
        self.block_size = self.hash_function.block_size
        self.key = self._process_key(key)
        self._inner = self.hash_function(_xor_with(self.key, IPAD))

    # ключ: длинный хешируется, короткий дополняется нулями
    def _process_key(self, key: bytes) -> bytes:
        mutable = isinstance(key, bytearray)
        if len(key) > self.block_size:
            key = self.hash_function(key).digest()
        if mutable:
            padded = bytearray(self.block_size)
            padded[:len(key)] = key
            return padded
        return key + b"\x00" * (self.block_size - len(key))


    def update(self, data: bytes) -> None:
        self._inner.update(data)

    def digest(self) -> bytes:
        inner_hash = self._inner.digest()
        outer = self.hash_function(_xor_with(self.key, OPAD))
        outer.update(inner_hash)
        return outer.digest()

    def hexdigest(self) -> str:
        return self.digest().hex()

    def compute(self, message: bytes) -> str:
        self.update(message)
        return self.hexdigest()
