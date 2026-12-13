"""Получение ключей с разделением контекстов на HMAC-SHA256."""

from ..mac import HMAC


# ключ для назначения context из мастер-ключа
def derive_key(master_key: bytes, context: str, length: int = 32) -> bytes:
    if isinstance(context, str):
        context = context.encode("utf-8")
    if length < 1:
        raise ValueError("length must be at least 1")
    derived = b""
    counter = 1
    while len(derived) < length:
        mac = HMAC(master_key)
        mac.update(context + counter.to_bytes(4, "big"))
        derived += mac.digest()
        counter += 1
    return derived[:length]
