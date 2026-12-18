"""Шифрование и расшифрование GCM с AAD."""

from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.gcm import GCM


def main():
    key = generate_random_bytes(16)
    aad = b"example-v1"
    message = b"CryptoCore"
    packet = GCM(key).encrypt(message, aad)
    assert GCM(key).decrypt(packet, aad) == message


if __name__ == "__main__":
    main()
