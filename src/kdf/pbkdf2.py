import copy

from ..csprng import generate_random_bytes
from ..mac import HMAC
from ..mac.hmac import OPAD, _xor_with

HASH_SIZE = 32  # HMAC-SHA256
SALT_SIZE = 16


# функция HMAC-SHA256 с паролем в качестве ключа
def _make_prf(password: bytes):
    mac = HMAC(password)
    inner_base = mac._inner
    outer_base = mac.hash_function(_xor_with(mac.key, OPAD))

    # HMAC(P, data) из готовых состояний
    def prf(data: bytes) -> bytes:
        inner = copy.copy(inner_base)
        inner.update(data)
        outer = copy.copy(outer_base)
        outer.update(inner.digest())
        return outer.digest()

    return prf


# ключ длиной dklen из пароля и salt по PBKDF2-HMAC-SHA256
def pbkdf2_hmac_sha256(password, salt: bytes, iterations: int, dklen: int) -> bytes:
    if isinstance(password, str):
        password = password.encode("utf-8")
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if dklen < 1 or dklen > (2 ** 32 - 1) * HASH_SIZE:
        raise ValueError("invalid derived key length")
    prf = _make_prf(bytes(password))
    derived = b""
    for i in range(1, (dklen + HASH_SIZE - 1) // HASH_SIZE + 1):
        u = prf(salt + i.to_bytes(4, "big"))
        block = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = prf(u)
            block ^= int.from_bytes(u, "big")
        derived += block.to_bytes(HASH_SIZE, "big")
    return derived[:dklen]


# случайный salt
def generate_salt(size: int = SALT_SIZE) -> bytes:
    return generate_random_bytes(size)
