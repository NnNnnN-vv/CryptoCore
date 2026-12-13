# CryptoCore

Консольный инструмент для шифрования и расшифрования файлов алгоритмом AES-128 в режимах ECB, CBC, CFB, OFB, CTR и GCM, хеши SHA-256 и SHA3-256, коды аутентификации HMAC и AES-CMAC, получение ключей из паролей (PBKDF2).

[Руководство пользователя](docs/USERGUIDE.md) · [API](docs/API.md) · [Разработка и тестирование](docs/DEVELOPMENT.md) · [История изменений](CHANGELOG.md)

## Зависимости

- Python 3.8 или новее
- PyCryptodome 3.23.0 — примитив AES, устанавливается автоматически
- OpenSSL — необязательно, нужен только для сверки с эталонной реализацией

## Сборка и установка

```bash
git clone https://github.com/NnNnnN-vv/3semstr
cd 3semstr
pip install .
```


## Использование

```
cryptocore --algorithm aes --mode MODE (--encrypt | --decrypt) [--key KEY] [--iv IV] [--aad DATA] --input INPUT_FILE [--output OUTPUT_FILE]
```

| Аргумент | Значение |
| :-- | :-- |
| `--algorithm` | шифр, поддерживается `aes` |
| `--mode` | режим работы: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm` |
| `--encrypt` / `--decrypt` | операция, указывается ровно один из флагов |
| `--key` | ключ AES-128: 32 шестнадцатеричных символа (16 байт); при шифровании необязателен |
| `--iv`, `--nonce` | Только при расшифровании. Для CBC, CFB, OFB и CTR — IV из 16 байт в hex. Для GCM — nonce в hex. |
| `--aad` | associated data в hex, только для `gcm`; по умолчанию пустые |
| `--input` | путь к входному файлу |
| `--output` | путь к выходному файлу; если не указан, используется `INPUT_FILE.enc` при шифровании и `INPUT_FILE.dec` при расшифровании |

При любой ошибке сообщение выводится в `stderr`, а код возврата отличен от нуля.

### Режимы

| Режим | Нужен IV | Дополнение PKCS#7 | Размер зашифрованного файла |
| :-- | :-- | :-- | :-- |
| `ecb` | нет | да | данные, дополненные до кратности 16 байт |
| `cbc` | да | да | 16 байт IV + данные, дополненные до кратности 16 байт |
| `cfb` | да | нет | 16 байт IV + столько же байт, сколько в исходном файле |
| `ofb` | да | нет | 16 байт IV + столько же байт, сколько в исходном файле |
| `ctr` | да | нет | 16 байт IV + столько же байт, сколько в исходном файле |

- `cbc` — каждый блок перед шифрованием складывается по XOR с предыдущим блоком шифротекста
- `cfb` — потоковый режим, гамма получается шифрованием предыдущего блока шифротекста, размер сегмента 128 бит
- `ofb` — потоковый режим, гамма получается повторным шифрованием IV и не зависит от данных
- `ctr` — потоковый режим, гамма получается шифрованием счётчика; счётчик начинается с IV и увеличивается на 1 для каждого блока

### Вектор инициализации (IV)

- При шифровании IV генерируется случайно и записывается в начало выходного файла. Флаг `--iv` при шифровании не принимается.
- При расшифровании без `--iv` первые 16 байт входного файла считаются IV, остальное — шифротекстом. Если файл короче 16 байт, выводится ошибка.
- При расшифровании с `--iv` весь входной файл считается шифротекстом.
- В режиме `ecb` IV не используется

### Примеры

ECB:

```bash
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

CBC, CFB, OFB, CTR — шифрование (IV генерируется и записывается в начало файла):

```bash
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

Расшифрование файла, созданного `cryptocore` (IV читается из начала файла):

```bash
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

Расшифрование шифротекста без IV в файле (IV передаётся явно):

```bash
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input openssl_cipher.bin --output decrypted.txt
```

Для других режимов меняется только значение `--mode`.

### Ключ не указан

При шифровании без `--key` генерируется случайный 16-байтовый ключ и один раз печатается в `stdout`. В файл он не пишется, сохраните его сами. При расшифровании `--key` обязателен. На слабый ключ (все байты одинаковые, байты подряд, повторы) выводится предупреждение в `stderr`.

```bash
cryptocore --algorithm aes --mode ctr --encrypt --input plain.txt --output cipher.bin
# [INFO] Generated random key: 3f9c1e0a7b52d84e6a0c91f27d3b5e08
cryptocore --algorithm aes --mode ctr --decrypt --key 3f9c1e0a7b52d84e6a0c91f27d3b5e08 --input cipher.bin --output plain.dec.txt
```

Ключи и IV берутся из `generate_random_bytes` (`src/csprng.py`), которая вызывает `os.urandom`. При сбое генератора выдаётся `RandomGenerationError`.

## Хеширование: `dgst`

```
cryptocore dgst --algorithm {sha256,sha3-256} --input FILE [--output FILE]
```

Вывод как у `sha256sum`: `хеш путь`. `--input -` читает stdin, `--output` пишет ту же строку в файл.

```bash
echo -n "abc" | cryptocore dgst --algorithm sha256 --input -
cryptocore dgst --algorithm sha3-256 --input backup.tar --output backup.sha3
```

- **SHA-256** (`src/hash/sha256.py`, FIPS 180-4)
- **SHA3-256** (`src/hash/sha3_256.py`, FIPS 202)

Изменение одного бита входа обычно меняет примерно половину бит хеша. Для проверки подлинности с секретным ключом используйте HMAC.

## HMAC и AES-CMAC

```
cryptocore dgst --algorithm ALG --hmac --key KEY --input FILE [--output FILE | --verify MAC_FILE]
cryptocore dgst --cmac --key KEY --input FILE [--output FILE | --verify MAC_FILE]
```

`--key` — hex: для HMAC любой длины, для CMAC 16 байт. Вывод: `MAC путь`. `--verify` сравнивает с первым значением в файле: `[OK]` и код 0 или `[ERROR]` и код 1.

```bash
echo -n "Hi There" > test.txt
cryptocore dgst --algorithm sha256 --hmac --key 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b --input test.txt
# b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7 test.txt

cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input test.txt --output test.hmac
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input test.txt --verify test.hmac
# [OK] HMAC verification successful
```

**HMAC** (`src/mac/hmac.py`, RFC 2104)

```
HMAC(K, m) = H((K ⊕ opad) ∥ H((K ⊕ ipad) ∥ m))
```

Ключ длиннее блока хешируется, короче — дополняется нулями.

**AES-CMAC** (`src/mac/cmac.py`, NIST SP 800-38B) — CBC-MAC на AES, последний блок перед шифрованием XOR с подключом `K1` или `K2`.

## Аутентифицированное шифрование: GCM

```
cryptocore --algorithm aes --mode gcm (--encrypt | --decrypt) --key KEY [--aad DATA] [--nonce NONCE] --input FILE [--output FILE]
```

- `--aad` — associated data в hex, необязателен (по умолчанию пустой).
- Шифрование генерирует случайный nonce длиной 12 байт и записывает файл `nonce (12) ∥ шифротекст ∥ тег (16)`. Параметры `--nonce` и `--iv` доступны только при расшифровании.
- Расшифрование: nonce из первых 12 байт файла или из `--nonce` (`--iv`).

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.txt --output ciphertext.bin --aad aabbccddeeff

cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input ciphertext.bin --output decrypted.txt --aad aabbccddeeff
# [SUCCESS] Decryption completed successfully

cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input ciphertext.bin --output decrypted.txt --aad 00
# [ERROR] Authentication failed: AAD mismatch or ciphertext tampered   (код 1)
```

**AEAD** — шифрование и аутентификация одной операцией: конфиденциальность открытого текста, целостность и подлинность шифротекста и AAD. AAD не шифруется, но защищён тегом.

> При неверном ключе, AAD или изменённом бите шифротекста или тега открытый текст не выводится, выходной файл не создаётся. Nonce с тем же ключом повторять нельзя.

- **GCM** (`src/modes/gcm.py`) — AES-CTR + тег `GHASH(AAD, C) ⊕ AES(J0)`, умножение в GF(2¹²⁸) по модулю `x^128 + x^7 + x^2 + x + 1` через таблицы. Тег проверяется до расшифрования.
- **Encrypt-then-MAC** (`src/aead/etm.py`) — `C = IV ∥ CTR(K_e, IV, P)`, `T = HMAC(K_m, C ∥ AAD)`, вывод `C ∥ T`. Ключи `K_e` и `K_m` выводятся из мастер-ключа.

## Получение ключей: `derive`

```
cryptocore derive (--password PASSWORD | --password-file FILE) [--algorithm pbkdf2] [--salt SALT] [--iterations COUNT] [--length LENGTH] [--output FILE]
```

| Аргумент | Значение |
| :-- | :-- |
| `--password` / `--password-file` | пароль или файл с паролем |
| `--salt` | salt в hex, по умолчанию случайный (16 байт) |
| `--iterations` | число итераций, по умолчанию 100000 |
| `--length` | длина ключа в байтах, по умолчанию 32 |
| `--algorithm` | `pbkdf2`  |
| `--output` | записать байты ключа в файл и вывести salt в hex |

Без `--output` команда выводит `KEY_HEX SALT_HEX`.

```bash
cryptocore derive --password 'MySecurePassword123!' --salt a1b2c3d4e5f601234567890123456789
# ключ  a1b2c3d4e5f601234567890123456789

cryptocore derive --password 'AnotherPassword' --iterations 500000 --length 16
```

PBKDF2 выводит ключ заданной длины из пароля и соли. Разные соли дают разные ключи для одного пароля. Число итераций HMAC определяет стоимость перебора.

**Иерархия ключей** (`src/kdf/hkdf.py`) — из одного мастер-ключа несколько разных ключей для разных целей:

```python
from cryptocore.kdf import derive_key

enc_key = derive_key(master, "encryption", 16)
mac_key = derive_key(master, "authentication", 32)
```

> **Безопасность:** итераций не меньше 100000; salt случайный, не короче 16 байт и свой для каждого пароля. Salt не секретный, его хранят вместе с результатом.

Время для ключа 32 байта: 10 000 итераций — 2,8 с, 100 000 — 26,8 с, 1 000 000 — 390,03 с.

## Проверка

Команды ниже рассчитаны на bash (Linux, macOS, Git Bash в Windows).

### Полный цикл: шифрование и расшифрование

```bash
echo "Hello, CryptoCore!" > plaintext.txt
for mode in ecb cbc cfb ofb ctr; do
  cryptocore --algorithm aes --mode $mode --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
  cryptocore --algorithm aes --mode $mode --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
  diff plaintext.txt decrypted.txt && echo "$mode: OK"
done
```

### Сверка с OpenSSL: ECB

```bash
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
openssl enc -aes-128-ecb -K 000102030405060708090a0b0c0d0e0f -in plaintext.txt -out ciphertext_openssl.bin
diff ciphertext.bin ciphertext_openssl.bin
```

### Совместимость с OpenSSL: CBC, CFB, OFB, CTR

В этих режимах IV случайный, поэтому шифротексты двух запусков не совпадают. Каждый инструмент расшифровывает то, что зашифровал другой.

**cryptocore → OpenSSL.** Файл шифруется `cryptocore`, затем делится на IV (первые 16 байт) и шифротекст, и шифротекст расшифровывается OpenSSL:

```bash
for mode in cbc cfb ofb ctr; do
  cryptocore --algorithm aes --mode $mode --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output cipher.bin
  dd if=cipher.bin of=iv.bin bs=16 count=1 status=none
  dd if=cipher.bin of=ciphertext_only.bin bs=16 skip=1 status=none
  openssl enc -aes-128-$mode -d -K 000102030405060708090a0b0c0d0e0f -iv $(xxd -p iv.bin | tr -d '\n') -in ciphertext_only.bin -out decrypted_openssl.txt
  diff plaintext.txt decrypted_openssl.txt && echo "$mode: cryptocore -> openssl OK"
done
```

**OpenSSL → cryptocore.** Файл шифруется OpenSSL с известным IV, затем расшифровывается `cryptocore` с тем же IV в `--iv`:

```bash
for mode in cbc cfb ofb ctr; do
  openssl enc -aes-128-$mode -K 000102030405060708090a0b0c0d0e0f -iv AABBCCDDEEFF00112233445566778899 -in plaintext.txt -out openssl_cipher.bin
  cryptocore --algorithm aes --mode $mode --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input openssl_cipher.bin --output decrypted.txt
  diff plaintext.txt decrypted.txt && echo "$mode: openssl -> cryptocore OK"
done
```

В обоих случаях для каждого из четырёх режимов выводится строка с `OK`, а `diff` не показывает различий
### NIST STS

Скачать [NIST STS](https://csrc.nist.gov/projects/random-bit-generation/documentation-and-software), собрать `make`, затем:

```bash
python -m src.csprng путь/sts-2.1.2/sts-2.1.2/data/cryptocore.bin 12500000
cd путь/sts-2.1.2/sts-2.1.2
printf '0\ndata/cryptocore.bin\n1\n0\n100\n1\n' | ./assess 1000000
```

Результат — в `experiments/AlgorithmTesting/finalAnalysisReport.txt`. Тест пройден, если `p-value >= 0.01`. Процедура и результаты — в TESTING.md.

### Автоматические тесты

```bash
python tests/run_tests.py
python tests/run_tests.py --coverage
```

Источники тестовых векторов и требования к внешним утилитам перечислены в [руководстве разработчика](docs/DEVELOPMENT.md).

## Структура проекта

```
├── src/
│   ├── aes.py            # AES-128 для одиночных блоков
│   ├── cli_parser.py     # разбор аргументов и запуск операции
│   ├── csprng.py         # генератор случайных байт
│   ├── file_io.py        # чтение и запись файлов как байтов, отделение IV
│   ├── aead/             # etm.py: Encrypt-then-MAC
│   ├── hash/             # sha256.py, sha3_256.py
│   ├── kdf/              # pbkdf2.py, hkdf.py
│   ├── mac/              # hmac.py, cmac.py
│   └── modes/
│       ├── ecb.py        # режим ECB и дополнение PKCS#7
│       ├── gcm.py        # режим GCM
│       └── iv_modes.py   # режимы CBC, CFB, OFB, CTR и генерация IV
├── tests/
│   ├── run_tests.py
│   ├── benchmark.py
│   ├── test_aead.py
│   ├── test_api.py
│   ├── test_cryptocore.py
│   ├── test_hash.py
│   ├── test_kdf.py
│   └── test_mac.py
├── docs/                 # API, руководство пользователя и разработка
├── pyproject.toml        # сборка и зависимости
└── README.md
```
