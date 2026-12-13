"""Получение ключей из пароля и разделение ключей по назначению."""

from .hkdf import derive_key
from .pbkdf2 import generate_salt, pbkdf2_hmac_sha256
