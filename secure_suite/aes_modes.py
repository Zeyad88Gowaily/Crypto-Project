"""Layer 2: Stateless AES-256-CTR mode wrapper (NIST SP 800-38A).

Provides the public ``aes_encrypt`` and ``aes_decrypt`` functions for
arbitrary-length payloads using a fresh 16-byte CSPRNG nonce per message.
"""

import secrets

from .aes_core import AESBlockCipher, BLOCK_SIZE

NONCE_SIZE = 16                       # 128-bit initial counter block (NIST SP 800-38A Sec. 6.5)
COUNTER_MODULUS = 1 << (BLOCK_SIZE * 8)  # 2^128 wrap-around modulus for 128-bit counter


def _xor_bytes(a, b):
    """XOR two byte sequences up to the length of the shorter sequence."""
    return bytes(x ^ y for x, y in zip(a, b))


def _counter_block(nonce, block_index):
    """Compute the 16-byte big-endian counter block for ``block_index``."""
    counter_int = (int.from_bytes(nonce, "big") + block_index) % COUNTER_MODULUS
    return counter_int.to_bytes(NONCE_SIZE, "big")


def _ctr_crypt(key, nonce, data):
    """Apply AES-256-CTR keystream XOR to ``data`` (shared by encrypt and decrypt)."""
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
    """Encrypt arbitrary-length plaintext using AES-256-CTR.

    Generates a fresh 16-byte random initial counter (``nonce``) via
    ``secrets.token_bytes(16)`` on every call.

    Args:
        key: 32-byte (256-bit) AES encryption key.
        plaintext: Arbitrary-length plaintext bytes.

    Returns:
        Tuple ``(nonce, ciphertext)`` where ``nonce`` is 16 bytes and
        ``len(ciphertext) == len(plaintext)``.
    """
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext = _ctr_crypt(key, nonce, plaintext)
    return nonce, ciphertext


def aes_decrypt(key, nonce, ciphertext):
    """Decrypt arbitrary-length ciphertext using AES-256-CTR.

    Args:
        key: 32-byte (256-bit) AES encryption key.
        nonce: 16-byte initial counter value produced by ``aes_encrypt``.
        ciphertext: Arbitrary-length ciphertext bytes.

    Returns:
        Recovered plaintext bytes with ``len(plaintext) == len(ciphertext)``.

    Raises:
        TypeError: If ``key``, ``nonce``, or ``ciphertext`` is not ``bytes`` or ``bytearray``.
        ValueError: If ``len(key) != 32`` or ``len(nonce) != 16``.
    """
    return _ctr_crypt(key, nonce, ciphertext)
