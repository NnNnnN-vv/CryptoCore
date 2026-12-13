# Руководство по CryptoCore 0.8.0

## Установка

Выполняйте команды из корня репозитория. Нужен Python 3.8 или новее.

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\cryptocore.exe --help
```

**Linux и macOS**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/cryptocore --help
```

В примерах ниже активируйте окружение или подставьте полный путь к `cryptocore`.

## Шифрование файлов

В примерах используется публичный демонстрационный ключ AES-128. Для своих файлов сгенерируйте отдельный случайный ключ. При шифровании без `--key` программа берёт 16 байт из генератора ОС и печатает ключ в stdout один раз. Для расшифрования этот ключ обязателен. Храните ключ вне репозитория и ограничьте доступ к файлу с ним. Учитывайте, что аргументы CLI могут попасть в историю оболочки и быть видны в списке процессов.

```sh
cryptocore --algorithm aes --mode ecb --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output ecb.enc
cryptocore --algorithm aes --mode ecb --decrypt --key 00112233445566778899aabbccddeeff --input ecb.enc --output ecb.txt
cryptocore --algorithm aes --mode cbc --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cbc.enc
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --input cbc.enc --output cbc.txt
cryptocore --algorithm aes --mode cfb --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cfb.enc
cryptocore --algorithm aes --mode cfb --decrypt --key 00112233445566778899aabbccddeeff --input cfb.enc --output cfb.txt
cryptocore --algorithm aes --mode ofb --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output ofb.enc
cryptocore --algorithm aes --mode ofb --decrypt --key 00112233445566778899aabbccddeeff --input ofb.enc --output ofb.txt
cryptocore --algorithm aes --mode ctr --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output ctr.enc
cryptocore --algorithm aes --mode ctr --decrypt --key 00112233445566778899aabbccddeeff --input ctr.enc --output ctr.txt
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output gcm.enc --aad 7631
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input gcm.enc --output gcm.txt --aad 7631
```

| Режим | Формат файла и ограничения |
|---|---|
| ECB | Шифротекст с PKCS#7. Используйте для тестовых векторов. |
| CBC | 16 байт IV и шифротекст с PKCS#7. |
| CFB, OFB, CTR | 16 байт IV и шифротекст без дополнения. CFB использует сегмент 128 бит. |
| GCM | 12 байт случайного nonce, шифротекст и 16 байт тега. Передавайте AAD в hex с обеих сторон. |

Выбирайте GCM, когда нужна проверка подлинности. Для каждого шифрования одним ключом требуется уникальный nonce. При ошибке аутентификации GCM не пишет открытый текст. CBC, CFB, OFB и CTR сами по себе не обнаруживают подмену. Если `--output` отсутствует, к имени входа добавляется `.enc` или `.dec`. Выходной файл может быть перезаписан.

Для внешнего шифротекста без префикса используйте `--iv HEX` при расшифровании CBC, CFB, OFB или CTR. Для GCM параметр `--nonce HEX` доступен при расшифровании и означает, что во входном файле лежат только шифротекст и тег.

## Хеши и коды аутентификации

```sh
cryptocore dgst --algorithm sha256 --input plain.txt --output plain.sha256
cryptocore dgst --algorithm sha256 --input plain.txt
cryptocore dgst --algorithm sha3-256 --input plain.txt
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input plain.txt --output plain.hmac
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input plain.txt --verify plain.hmac
cryptocore dgst --cmac --key 00112233445566778899aabbccddeeff --input plain.txt --output plain.cmac
```

Для проверки обычного хеша вычислите его повторно и сравните первое поле с ожидаемым значением из доверенного источника. `--verify` доступен для HMAC и CMAC. Он читает первое поле файла в hex и возвращает 0 при совпадении, 1 при ошибке. `--input -` читает stdin. Хеш подтверждает совпадение данных, если ожидаемое значение получено по доверенному каналу.

## Ключ из пароля

```sh
cryptocore derive --password-file password.txt --iterations 100000 --length 16 --output key.dat
```

Файл с паролем читается как байты, конечные CR и LF удаляются. Ограничьте доступ к файлу. Используйте новый случайный salt на каждый вывод ключа и сохраните его вместе с числом итераций и длиной ключа. При `--output` файл содержит сырые байты ключа, а salt выводится на экран. Без `--output` программа печатает ключ и salt в hex. При повторном выводе передайте сохранённый `--salt HEX` и прежние параметры. Для паролей, переданных через `--password`, очистка ссылок внутри Python не удаляет историю оболочки и исходную командную строку процесса.

## Быстрый справочник

| Задача | Параметры |
|---|---|
| Шифрование | `--algorithm aes --mode MODE --encrypt --input PATH [--key HEX] [--output PATH]` |
| Расшифрование | `--algorithm aes --mode MODE --decrypt --key HEX --input PATH [--output PATH]` |
| Хеш | `dgst --algorithm {sha256,sha3-256} --input PATH` |
| MAC | `dgst --hmac --algorithm ALG --key HEX --input PATH` или `dgst --cmac --key HEX --input PATH` |
| Проверка MAC | Добавить `--verify PATH` к команде MAC |
| PBKDF2 | `derive (--password PASSWORD | --password-file PATH) [--salt HEX] [--iterations N] [--length BYTES] [--output PATH]` |

Справка доступна через `cryptocore --help`, `cryptocore dgst --help` и `cryptocore derive --help`.

## Устранение неполадок

| Сообщение | Что проверить |
|---|---|
| `required` или `not allowed` | Параметры выбранной подкоманды. Ключ обязателен при расшифровании и для MAC. |
| Ошибка ключа, IV или AAD | Чётное число hex-символов, ключ AES-128 и обычный IV ровно по 16 байт. |
| `Authentication failed` | Ключ, nonce, AAD и целостность файла GCM. Для штатного файла CryptoCore оставьте nonce в префиксе и опустите `--nonce`. |
| `invalid PKCS#7 padding` | Ключ, формат и целостность файла ECB или CBC. |
| `cannot read` / `cannot write` | Путь, доступ, существование выходного каталога. |

## Совместимость с другими инструментами

OpenSSL `enc` поддерживает ECB, CBC, CFB, OFB и CTR. При передаче готового ключа и IV учитывайте префикс IV CryptoCore и настройку PKCS#7. GCM совместим на уровне nonce, шифротекста и тега, а контейнер CMS отличается по формату. GPG применяет контейнер OpenPGP, поэтому файлы CryptoCore им напрямую не открываются.
