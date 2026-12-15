"""Block cipher module (US1, FR1, FR2, FR15).

Pure-Python AES-256 (FIPS 197) in CTR mode (NIST SP 800-38A) paired with
Encrypt-then-MAC authentication and a thread-safe EncryptionWorker queue consumer.
"""

import hmac
import secrets
import threading

from . import hashing
from .aes_core import AESBlockCipher, BLOCK_SIZE, KEY_SIZE
from .aes_modes import NONCE_SIZE, aes_decrypt, aes_encrypt

TAG_SIZE = 32  # HMAC-SHA-256 tag length in bytes
SUPPORTED_AES_MODES = ("AES-CTR", "AES-EAX")


def _derive_subkeys(key):
    """Derive distinct 32-byte encryption and MAC subkeys from a 32-byte key."""
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError(f"AES-256 key must be bytes or bytearray, got {type(key).__name__}.")
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256 key must be {KEY_SIZE} bytes, got {len(key)}.")
    raw_key = bytes(key)
    return hashing.hmac_tag(raw_key, b"enc"), hashing.hmac_tag(raw_key, b"mac")


def encrypt(key, data, aad=b"", cipher="AES-EAX"):
    """Encrypt ``data`` using pure-Python AES-256-CTR + Encrypt-then-MAC.

    Returns a single authenticated blob: ``nonce (16B) || ciphertext || tag (32B)``.
    Generates a fresh 16-byte CSPRNG nonce on every call.
    """
    if cipher not in SUPPORTED_AES_MODES:
        raise ValueError(f"Unsupported cipher: {cipher}")
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError(f"AAD must be bytes or bytearray, got {type(aad).__name__}.")

    k_enc, k_mac = _derive_subkeys(key)
    nonce, ciphertext = aes_encrypt(k_enc, data)
    tag = hashing.hmac_tag(k_mac, bytes(aad) + nonce + ciphertext)
    return nonce + ciphertext + tag


def decrypt(key, blob, aad=b"", cipher="AES-EAX"):
    """Verify Encrypt-then-MAC tag over ``(aad || nonce || ciphertext)`` and decrypt.

    Raises ValueError if authentication fails or blob/key length is invalid.
    """
    if cipher not in SUPPORTED_AES_MODES:
        raise ValueError(f"Unsupported cipher: {cipher}")
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError(f"Ciphertext blob must be bytes or bytearray, got {type(blob).__name__}.")
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError(f"AAD must be bytes or bytearray, got {type(aad).__name__}.")
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Ciphertext blob too short.")

    k_enc, k_mac = _derive_subkeys(key)
    raw = bytes(blob)
    nonce = raw[:NONCE_SIZE]
    ciphertext = raw[NONCE_SIZE:-TAG_SIZE]
    tag = raw[-TAG_SIZE:]

    # Verify MAC tag BEFORE decrypting (Encrypt-then-MAC)
    expected_tag = hashing.hmac_tag(k_mac, bytes(aad) + nonce + ciphertext)
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Authentication failed: invalid tag, key, or AAD")

    return aes_decrypt(k_enc, nonce, ciphertext)


class EncryptionWorker(threading.Thread):
    """Pipeline stage: reads plaintext from ``in_q``, writes encrypted blobs to ``out_q``.

    Calls stateless encryption per message (fresh 16-byte nonce every time),
    forwards upstream exceptions, stops on a ``None`` sentinel, and forwards
    ``None`` downstream.
    """

    def __init__(self, in_q, out_q, key=None, cipher="AES-EAX", encrypt_fn=None):
        super().__init__(daemon=True)
        self.plaintext_queue = in_q
        self.ciphertext_queue = out_q
        self.cipher = cipher
        self._encrypt_fn = encrypt_fn

        if key is None:
            self.key = secrets.token_bytes(KEY_SIZE)
        else:
            if not isinstance(key, (bytes, bytearray)):
                raise TypeError(f"AES-256 key must be bytes or bytearray, got {type(key).__name__}.")
            if len(key) != KEY_SIZE:
                raise ValueError(f"AES-256 key must be {KEY_SIZE} bytes, got {len(key)}.")
            self.key = bytes(key)

    def run(self):
        while True:
            item = self.plaintext_queue.get()
            try:
                if item is None:
                    self.ciphertext_queue.put(None)
                    break
                if isinstance(item, Exception):
                    self.ciphertext_queue.put(item)
                    continue
                if isinstance(item, tuple) and len(item) == 2:
                    data, aad = item
                    if self._encrypt_fn is not None:
                        blob = self._encrypt_fn(self.key, data, aad=aad, cipher=self.cipher)
                    else:
                        blob = encrypt(self.key, data, aad=aad, cipher=self.cipher)
                elif self._encrypt_fn is not None:
                    blob = self._encrypt_fn(self.key, item, cipher=self.cipher)
                else:
                    blob = encrypt(self.key, item, cipher=self.cipher)
                self.ciphertext_queue.put(blob)
            except Exception as err:
                self.ciphertext_queue.put(err)
            finally:
                self.plaintext_queue.task_done()


__all__ = [
    "AESBlockCipher",
    "BLOCK_SIZE",
    "KEY_SIZE",
    "NONCE_SIZE",
    "TAG_SIZE",
    "EncryptionWorker",
    "aes_encrypt",
    "aes_decrypt",
    "encrypt",
    "decrypt",
]
