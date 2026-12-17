# AES-256-CTR + Encrypt-then-MAC block cipher and worker thread

import hmac
import secrets
import threading

from .. import hashing
from .aes_core import AESBlockCipher, BLOCK_SIZE, KEY_SIZE
from .aes_modes import NONCE_SIZE, aes_decrypt, aes_encrypt

TAG_SIZE = 32  # HMAC-SHA-256 tag length in bytes
SUPPORTED_AES_MODES = ("AES-CTR", "AES-EAX")


def _derive_subkeys(key):
    # Derive 32-byte encryption and MAC subkeys
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError(f"AES-256 key must be bytes or bytearray, got {type(key).__name__}.")
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256 key must be {KEY_SIZE} bytes, got {len(key)}.")
    raw_key = bytes(key)
    return hashing.hmac_tag(raw_key, b"enc"), hashing.hmac_tag(raw_key, b"mac")


def encrypt(key, data, aad=b"", cipher="AES-EAX"):
    # Encrypt data and return nonce || ciphertext || tag
    if cipher not in SUPPORTED_AES_MODES:
        raise ValueError(f"Unsupported cipher: {cipher}")
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError(f"AAD must be bytes or bytearray, got {type(aad).__name__}.")

    k_enc, k_mac = _derive_subkeys(key)
    nonce, ciphertext = aes_encrypt(k_enc, data)
    tag = hashing.hmac_tag(k_mac, bytes(aad) + nonce + ciphertext)
    return nonce + ciphertext + tag


def decrypt(key, blob, aad=b"", cipher="AES-EAX"):
    # Verify MAC tag over (aad || nonce || ciphertext) and decrypt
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

    # Verify MAC tag before decrypting
    expected_tag = hashing.hmac_tag(k_mac, bytes(aad) + nonce + ciphertext)
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Authentication failed: invalid tag, key, or AAD")

    return aes_decrypt(k_enc, nonce, ciphertext)


class EncryptionWorker(threading.Thread):
    # Worker thread that reads plaintext from in_q and writes encrypted blobs to out_q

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
