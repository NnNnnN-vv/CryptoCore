"""Бенчмарк шифрования, хеширования и PBKDF2."""

import argparse
from pathlib import Path
from statistics import median
import sys
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.hash import SHA256, SHA3_256
from src.kdf import pbkdf2_hmac_sha256
from src.modes import ecb
from src.modes.gcm import GCM
from src.modes.iv_modes import MODES


def measure(operation, repeats):
    elapsed = []
    for _ in range(repeats):
        start = perf_counter()
        operation()
        elapsed.append(perf_counter() - start)
    return median(elapsed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size", type=int, default=128 * 1024, help="размер данных в байтах")
    parser.add_argument("--repeats", type=int, default=3, help="число замеров")
    args = parser.parse_args()
    if args.size < 1 or args.repeats < 1:
        parser.error("--size and --repeats must be positive")

    data = bytes(args.size)
    # Фиксированные параметры используются только для синтетического замера.
    key, iv = bytes(16), bytes(16)
    modes = {"ECB": (ecb.encrypt, ecb.decrypt),
             "GCM": (lambda k, d: GCM(k).encrypt(d), lambda k, d: GCM(k).decrypt(d))}
    for name, (encrypt, decrypt) in MODES.items():
        modes[name.upper()] = (lambda k, d, f=encrypt: f(k, iv, d),
                               lambda k, d, f=decrypt: f(k, iv, d))

    def throughput(label, operation):
        seconds = measure(operation, args.repeats)
        print(f"{label:16} {args.size / (1 << 20) / seconds:.2f} MiB/s")

    for mode, (encrypt, decrypt) in modes.items():
        ciphertext = encrypt(key, data)
        throughput(f"AES-{mode} encrypt", lambda: encrypt(key, data))
        throughput(f"AES-{mode} decrypt", lambda: decrypt(key, ciphertext))

    for algorithm in (SHA256, SHA3_256):
        throughput(algorithm.__name__, lambda: algorithm(data).digest())

    for iterations in (100, 1000, 10000):
        seconds = measure(lambda: pbkdf2_hmac_sha256(b"benchmark", bytes(16), iterations, 32),
                          args.repeats)
        print(f"PBKDF2 {iterations:5} iterations  {seconds:.3f} s")


if __name__ == "__main__":
    main()
