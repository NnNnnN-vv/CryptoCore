"""Примитив AES-128 для обработки одного 16-байтового блока."""

from Crypto.Cipher import AES

BLOCK_SIZE = KEY_SIZE = 16


def _check_key(key: bytes) -> None:
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-128 key must be {KEY_SIZE} bytes, got {len(key)}")


def _transform_block(key: bytes, block: bytes, encrypt: bool) -> bytes:
    _check_key(key)
    if len(block) != BLOCK_SIZE:
        raise ValueError(f"AES block must be {BLOCK_SIZE} bytes, got {len(block)}")
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(block) if encrypt else cipher.decrypt(block)


def encrypt_block(key: bytes, plaintext: bytes) -> bytes:
    """Зашифровать один блок AES-128 без дополнения."""
    return _transform_block(key, plaintext, True)


def decrypt_block(key: bytes, ciphertext: bytes) -> bytes:
    """Расшифровать один блок AES-128 без дополнения."""
    return _transform_block(key, ciphertext, False)
