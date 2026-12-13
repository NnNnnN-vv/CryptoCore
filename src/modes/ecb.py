
"""Режим AES-128-ECB с дополнением PKCS#7."""

from Crypto.Cipher import AES

from ..aes import BLOCK_SIZE, KEY_SIZE, _check_key


def pad(data: bytes) -> bytes:
    n = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([n]) * n


# проверка и удаление дополнения PKCS#7
def unpad(data: bytes) -> bytes:
    n = data[-1] if data else 0
    if n < 1 or n > BLOCK_SIZE or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid PKCS#7 padding (wrong key or corrupted data)")
    return data[:-n]


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    _check_key(key)
    # объект шифра с заданным ключом, за один вызов получает один блок
    aes = AES.new(key, AES.MODE_ECB)
    # после дополнения длина кратна 16
    padded = pad(plaintext)
    ciphertext = bytearray()
    for i in range(0, len(padded), BLOCK_SIZE):
        ciphertext += aes.encrypt(padded[i:i + BLOCK_SIZE])
    return bytes(ciphertext)


def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    _check_key(key)
    if len(ciphertext) == 0 or len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError(
            f"ciphertext length must be a non-zero multiple of {BLOCK_SIZE} bytes, "
            f"got {len(ciphertext)}"
        )
    aes = AES.new(key, AES.MODE_ECB)
    padded = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        padded += aes.decrypt(ciphertext[i:i + BLOCK_SIZE])
    return unpad(bytes(padded))
