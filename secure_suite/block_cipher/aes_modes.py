# AES-256-CTR mode wrapper

import secrets

from .aes_core import AESBlockCipher, BLOCK_SIZE

NONCE_SIZE = 16                       # 128-bit initial counter block
COUNTER_MODULUS = 1 << (BLOCK_SIZE * 8)  # 2^128 counter wrap-around


def _xor_bytes(a, b):
    # XOR two byte sequences up to the shorter length
    return bytes(x ^ y for x, y in zip(a, b))


def _counter_block(nonce, block_index):
    # Compute 16-byte big-endian counter block for block_index
    counter_int = (int.from_bytes(nonce, "big") + block_index) % COUNTER_MODULUS
    return counter_int.to_bytes(NONCE_SIZE, "big")


def _ctr_crypt(key, nonce, data):
    # Apply AES-256-CTR keystream XOR to data
    if not isinstance(nonce, (bytes, bytearray)):
        raise TypeError(f"Nonce must be bytes or bytearray, got {type(nonce).__name__}.")
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be {NONCE_SIZE} bytes, got {len(nonce)}.")
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Input data must be bytes or bytearray, got {type(data).__name__}.")

    cipher = AESBlockCipher(key)
    output_chunks = []

    for block_index, offset in enumerate(range(0, len(data), BLOCK_SIZE)):
        chunk = data[offset : offset + BLOCK_SIZE]
        counter = _counter_block(nonce, block_index)
        keystream = cipher.encrypt_block(counter)
        output_chunks.append(_xor_bytes(chunk, keystream))

    return b"".join(output_chunks)


def aes_encrypt(key, plaintext):
    # Encrypt plaintext with AES-256-CTR using a fresh 16-byte nonce
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext = _ctr_crypt(key, nonce, plaintext)
    return nonce, ciphertext


def aes_decrypt(key, nonce, ciphertext):
    # Decrypt ciphertext with AES-256-CTR
    return _ctr_crypt(key, nonce, ciphertext)
