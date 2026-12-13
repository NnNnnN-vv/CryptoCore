# API CryptoCore 0.8.0

После `python -m pip install .` импортируйте пакет как `cryptocore`. Требуется Python 3.8 или новее. Размеры указаны в байтах, кроме случаев, где явно указаны биты. Форматы CLI и API спринта 7 сохранены. В 0.8.0 добавлен модуль `cryptocore.aes`.

## `cryptocore.aes` и `cryptocore.modes.ecb`

Для AES-128 ключ и блок имеют длину 16 байт. `encrypt_block` и `decrypt_block` принимают ровно один блок и возбуждают `ValueError` при неверной длине блока или ключа. Примитив пригоден для построения режимов и проверки векторов. Для шифрования сообщений используйте аутентифицированный режим.

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `aes.encrypt_block(key: bytes, plaintext: bytes) -> bytes` | Возвращает зашифрованный блок без дополнения. |
| `aes.decrypt_block(key: bytes, ciphertext: bytes) -> bytes` | Возвращает расшифрованный блок без снятия дополнения. |
| `ecb.pad(data: bytes) -> bytes` | Добавляет от 1 до 16 байт PKCS#7, включая полный блок для выровненных данных. |
| `ecb.unpad(data: bytes) -> bytes` | Убирает PKCS#7. `ValueError` для пустого ввода или неверного хвоста. |
| `ecb.encrypt(key: bytes, plaintext: bytes) -> bytes` | Дополняет сообщение и шифрует блоки независимо. `ValueError` при неверном ключе. |
| `ecb.decrypt(key: bytes, ciphertext: bytes) -> bytes` | Расшифровывает блоки и снимает PKCS#7. `ValueError` при неверном ключе, пустом или невыровненном шифротексте и повреждённом дополнении. |

```python
from cryptocore.aes import encrypt_block, decrypt_block
from cryptocore.modes import ecb

key = bytes(16)  # публичный пример
block = bytes(range(16))
assert decrypt_block(key, encrypt_block(key, block)) == block
assert ecb.decrypt(key, ecb.encrypt(key, b"example")) == b"example"
assert ecb.unpad(ecb.pad(block)) == block
```

## `cryptocore.modes.iv_modes`

Параметры `key` и `iv` содержат по 16 байт. Функции возвращают только обработанные данные, а IV передаётся отдельно. Каждая операция с неверной длиной ключа или IV возбуждает `ValueError`. Эти режимы обеспечивают конфиденциальность без аутентификации. При шифровании под одним ключом генерируйте новые IV, а для CTR следите за отсутствием пересечения диапазонов счётчиков.

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `generate_iv() -> bytes` | Случайные 16 байт. `RandomGenerationError` при сбое ОС. |
| `cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes` | Шифрует с PKCS#7. |
| `cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes` | Расшифровывает и проверяет PKCS#7. `ValueError` при неверном дополнении, пустом или невыровненном шифротексте. |
| `cfb_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes` | Шифрует в CFB-128 без дополнения. |
| `cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes` | Расшифровывает CFB-128, сохраняя длину. |
| `ofb_crypt(key: bytes, iv: bytes, data: bytes) -> bytes` | Шифрует или расшифровывает OFB, сохраняя длину. |
| `ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes` | Шифрует или расшифровывает CTR, сохраняя длину. IV задаёт начальное значение 128-битного счётчика в big-endian. |

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.iv_modes import MODES, generate_iv

key = generate_random_bytes(16)
for encrypt, decrypt in MODES.values():
    iv = generate_iv()
    assert decrypt(key, iv, encrypt(key, iv, b"example")) == b"example"
```

## `cryptocore.modes.gcm`

`GCM(key: bytes, nonce: Optional[bytes] = None)` создаёт контекст с 16-байтовым ключом и непустым nonce. Без nonce генерируются 12 случайных байт. Пустой nonce или неверный ключ вызывает `ValueError`, сбой генератора вызывает `RandomGenerationError`. Для каждого сообщения создавайте новый контекст шифрования и не повторяйте nonce с прежним ключом. `aad` принимает байты, байтовый массив или итерируемую последовательность байтовых фрагментов. Тег имеет длину 16 байт.

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `GCM.seal(plaintext: bytes, aad: Union[bytes, bytearray, Iterable[bytes]] = b"") -> Tuple[bytes, bytes]` | Возвращает пару (шифротекст, тег). |
| `GCM.open(ciphertext: bytes, tag: bytes, aad: Union[bytes, bytearray, Iterable[bytes]] = b"") -> bytes` | Проверяет тег и возвращает открытый текст. `AuthenticationError` при несовпадении тега. |
| `GCM.encrypt(plaintext: bytes, aad: Union[bytes, bytearray, Iterable[bytes]] = b"") -> bytes` | Возвращает nonce, шифротекст и тег одной последовательностью. |
| `GCM.decrypt(data: bytes, aad: Union[bytes, bytearray, Iterable[bytes]] = b"") -> bytes` | Извлекает nonce длины, заданной при создании контекста, и проверяет тег. `AuthenticationError` при ошибке тега или слишком коротком вводе. |
| `gf_mult(x: int, y: int) -> int` | Перемножает два целых от 0 до 2¹²⁸ − 1 в поле GHASH. Размер операндов предполагается корректным. |

Шифрование и расшифрование отклоняют сообщения длиннее `(2**32 - 2) * 16` байт с `ValueError`. Префикс nonce и тег в этот предел не входят.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.gcm import GCM, gf_mult

key = generate_random_bytes(16)
gcm = GCM(key)
ciphertext, tag = gcm.seal(b"one", b"v1")
assert GCM(key, gcm.nonce).open(ciphertext, tag, b"v1") == b"one"
packet = GCM(key).encrypt(b"two", b"v1")
assert GCM(key).decrypt(packet, b"v1") == b"two"
assert gf_mult(1 << 127, 123) == 123
```

## `cryptocore.hash`

Классы `SHA256(data: bytes = b"")` и `SHA3_256(data: bytes = b"")` принимают начальные данные. `block_size` равен 64 и 136 соответственно. Оба класса имеют `digest_size == 32`. Классы также доступны из `hash.sha256` и `hash.sha3_256`. Словарь `ALGORITHMS` сопоставляет имена `sha256` и `sha3-256` с классами. Для аутентификации сообщения используйте MAC.

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `update(data: bytes) -> None` | Добавляет фрагмент к накопленному сообщению. |
| `digest() -> bytes` | Возвращает 32 байта хеша без изменения состояния. |
| `hexdigest() -> str` | Возвращает 64 строчных hex-символа. |
| `hash(data: bytes) -> str` | Добавляет данные в текущий объект и возвращает текущий хеш в hex. Для одного сообщения используйте новый объект. |
| `SHA256.padding(message_len: int) -> bytes` | Дополнение SHA-256 для полной длины сообщения. `OverflowError`, если битовая длина не помещается в беззнаковое 64-битное поле. |
| `SHA3_256.padding(tail_len: int) -> bytes` | Дополнение SHA3-256 для остатка сообщения от 0 до 135 байт. |
| `process_block(block: bytes) -> None` | Меняет внутреннее состояние, обрабатывая один полный блок. Предназначен для низкоуровневого применения, вместе с `update` вручную не вызывается. SHA-256 возвращает `struct.error` при неверной длине. |
| `sha3_256.keccak_f(a: List[int]) -> List[int]` | Возвращает состояние после Keccak-f[1600]. Ожидает 25 целых 64-битных слов. Слишком короткий список приводит к `IndexError`. |

```python
from cryptocore.hash import SHA256, SHA3_256
from cryptocore.hash.sha3_256 import keccak_f

for algorithm in (SHA256, SHA3_256):
    digest = algorithm(b"a")
    digest.update(b"bc")
    assert digest.digest().hex() == digest.hexdigest() == algorithm().hash(b"abc")
    raw = algorithm()
    raw.process_block(b"abc" + algorithm.padding(3))
assert len(keccak_f([0] * 25)) == 25
```

## `cryptocore.mac`

`HMAC(key: bytes, hash_function: str = "sha256")` принимает байтовый ключ и имя алгоритма из `hash.ALGORITHMS`. Неизвестное имя вызывает `KeyError`. `CMAC(key: bytes)` принимает 16-байтовый ключ AES, неверная длина вызывает `ValueError`. Классы также доступны из `mac.hmac` и `mac.cmac`. Используйте случайный секретный ключ и сравнивайте теги через `constant_time_equal`.

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `update(data: bytes) -> None` | Добавляет очередной фрагмент сообщения. |
| `digest() -> bytes` | Возвращает текущий тег без изменения состояния, 32 байта для HMAC или 16 для CMAC. |
| `hexdigest() -> str` | Возвращает тег как строчную hex-строку. |
| `compute(message: bytes) -> str` | Добавляет сообщение в текущее состояние и возвращает тег в hex. Для нового сообщения создайте отдельный объект. |
| `constant_time_equal(a: bytes, b: bytes) -> bool` | Сравнивает теги, не выходя досрочно по содержимому. Длина тегов считается публичной. |
| `cmac.generate_subkeys(aes: EcbMode) -> Tuple[bytes, bytes]` | Получает два 16-байтовых подключа из объекта PyCryptodome AES-ECB. Переданный объект должен поддерживать `encrypt` для одиночного блока. |

```python
from Crypto.Cipher import AES
from cryptocore.csprng import generate_random_bytes
from cryptocore.mac import HMAC, CMAC, constant_time_equal
from cryptocore.mac.cmac import generate_subkeys

key = generate_random_bytes(16)
assert len(generate_subkeys(AES.new(key, AES.MODE_ECB))) == 2
for algorithm in (HMAC, CMAC):
    mac = algorithm(key)
    mac.update(b"abc")
    expected = algorithm(key).compute(b"abc")
    assert mac.hexdigest() == expected
    assert constant_time_equal(mac.digest(), bytes.fromhex(expected))
```

## `cryptocore.kdf`

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `pbkdf2_hmac_sha256(password: Union[str, bytes, bytearray], salt: bytes, iterations: int, dklen: int) -> bytes` | PBKDF2-HMAC-SHA256. `str` кодируется UTF-8. `ValueError` при числе итераций меньше 1 или длине ключа вне диапазона 1…(2³²−1)×32 байт. Длину ключа и цену вычисления задавайте из доверенной конфигурации. |
| `generate_salt(size: int = 16) -> bytes` | Возвращает случайный salt. Ошибки размера и генератора как у `generate_random_bytes`. |
| `derive_key(master_key: bytes, context: Union[str, bytes], length: int = 32) -> bytes` | Возвращает ключ для заданного назначения на основе HMAC-SHA256 со счётчиком из 4 байт. Строковый контекст кодируется UTF-8. `ValueError` при длине меньше 1, `OverflowError` при исчерпании счётчика. Формат совместим с CryptoCore, конструкция отличается от HKDF RFC 5869. |

```python
from cryptocore.kdf import derive_key, generate_salt, pbkdf2_hmac_sha256

salt = generate_salt()
master = pbkdf2_hmac_sha256(b"example only", salt, 100000, 32)
key = derive_key(master, "file encryption", 16)
```

## `cryptocore.aead`

Формула тега Encrypt-then-MAC из задания использует `HMAC(K_m, C || AAD)`, где `C` включает IV. Для данного ключа протокол должен задавать фиксированную длину AAD, чтобы граница двух полей определялась однозначно. Для миграции старого пакета расшифруйте его прежней версией и зашифруйте новой.

`EncryptThenMac(master_key: bytes)` создаёт контекст AES-CTR + HMAC-SHA256. Передавайте случайный секретный мастер-ключ. `AuthenticationError` сигнализирует о неуспешной проверке сообщения. Реализация и вспомогательная функция доступны из `aead.etm`.

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `EncryptThenMac.encrypt(plaintext: bytes, aad: bytes = b"") -> bytes` | Генерирует 16-байтовый IV и возвращает IV, шифротекст и 32-байтовый тег. `RandomGenerationError` при сбое генератора. |
| `EncryptThenMac.decrypt(data: bytes, aad: bytes = b"") -> bytes` | Проверяет тег перед расшифрованием. `AuthenticationError` при неверном теге или слишком коротком вводе. |
| `etm.derive_keys(master_key: bytes) -> Tuple[bytes, bytes]` | Возвращает отдельные 16- и 32-байтовые ключи шифрования и MAC для формата Encrypt-then-MAC. |

```python
from cryptocore.aead import EncryptThenMac
from cryptocore.aead.etm import derive_keys
from cryptocore.csprng import generate_random_bytes

master = generate_random_bytes(32)
assert tuple(map(len, derive_keys(master))) == (16, 32)
aead = EncryptThenMac(master)
assert aead.decrypt(aead.encrypt(b"payload", b"header"), b"header") == b"payload"
```

## `cryptocore.csprng` и `cryptocore.file_io`

| Сигнатура | Назначение, результат, ошибки |
|---|---|
| `generate_random_bytes(num_bytes: int) -> bytes` | Запрашивает ровно заданное число байт у ОС. `TypeError` для нецелого размера или bool, `ValueError` для неположительного размера, `RandomGenerationError` при ошибке или коротком ответе ОС. |
| `write_random_file(path: Union[str, PathLike], total_size: int, chunk_size: int = 1048576) -> None` | Записывает случайные байты порциями. `ValueError` для отрицательного размера или неположительной порции, `OSError` при сбое записи. Распространяет ошибки генератора. |
| `read_file(path: Union[str, PathLike]) -> bytes` | Читает двоичный файл полностью. `OSError` при ошибке доступа или чтения. |
| `write_file(path: Union[str, PathLike], *parts: bytes) -> None` | Перезаписывает двоичный файл переданными частями. `OSError` при ошибке открытия или записи. |
| `split_iv(data: bytes, iv_size: int) -> Tuple[bytes, bytes]` | Возвращает префикс длиной `iv_size` и остаток. `ValueError` при коротком вводе. |
| `read_chunks(path: Union[str, PathLike], chunk_size: int = 8192) -> Iterator[bytes]` | Выдаёт очередные непустые части файла. Строка `"-"` означает stdin. `ValueError` для неположительного размера порции, `OSError` при ошибке открытия или чтения. |

`RandomGenerationError` означает сбой получения случайных данных. Храните файлы с секретами в каталоге с ограниченным доступом.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from cryptocore.csprng import write_random_file
from cryptocore.file_io import read_chunks, read_file, split_iv, write_file

with TemporaryDirectory() as directory:
    path = Path(directory) / "data"
    write_random_file(path, 16)
    iv = read_file(path)
    write_file(path, iv, b"data")
    assert split_iv(b"".join(read_chunks(path, 8)), 16) == (iv, b"data")
```

## `cryptocore.cli_parser`

`main(argv: Optional[Sequence[str]] = None) -> int` запускает консольную команду. Переданный список начинается с первого параметра или имени подкоманды. Без списка используется процессный `sys.argv`. Код 0 обозначает успех, 1 — ошибку операции. При ошибке использования `argparse` возбуждает `SystemExit(2)`. Помощники парсинга относятся к реализации CLI. Аргументы и форматы описаны в [руководстве пользователя](USERGUIDE.md).

```python
from cryptocore.cli_parser import main

status = main(["dgst", "--algorithm", "sha256", "--input", "README.md"])
```

## Зависимости модулей

```mermaid
flowchart TD
    CLI[cli_parser] --> IO[file_io]
    CLI --> RNG[csprng]
    CLI --> Modes[modes]
    CLI --> Hash[hash]
    CLI --> MAC[mac]
    CLI --> KDF[kdf]
    Modes --> AES[aes / PyCryptodome]
    Modes --> RNG
    Modes -->|GCM проверяет тег| MAC
    MAC --> Hash
    MAC -->|CMAC| AES
    KDF --> MAC
    KDF --> RNG
    AEAD[aead] --> Modes
    Modes -->|AuthenticationError| AEAD
    AEAD --> MAC
```
