"""Worker-thread pipelines joined by queues (FR13, FR15, NFR3).

Send: hash -> encrypt -> sign.  Receive: verify -> decrypt -> check hash.
Every stage stops on a None sentinel and passes it on.
"""

from __future__ import annotations

import json
import queue
import threading

# INTEGRATION: Swap `stubs` for real crypto modules (block_cipher, public_key, hashing)
from . import stubs
from .config import SuiteConfig


class SendPipeline:
    """3-stage threaded send pipeline: hash -> encrypt -> sign."""

    def __init__(self, config: SuiteConfig, keys: dict, crypto=stubs):
        self.config = config
        self.keys = keys
        self.crypto = crypto

        self._q_in: queue.Queue = queue.Queue()
        self._q_hashed: queue.Queue = queue.Queue()
        self._q_encrypted: queue.Queue = queue.Queue()
        self._q_out: queue.Queue = queue.Queue()

        self._workers = [
            threading.Thread(target=self._hash_worker, daemon=True),
            threading.Thread(target=self._encrypt_worker, daemon=True),
            threading.Thread(target=self._sign_worker, daemon=True),
        ]
        for w in self._workers:
            w.start()

    def submit(self, user: str, message: bytes) -> None:
        """Accept a message only for authenticated users (FR13)."""
        allowed = self.keys.get("authenticated_users")
        if allowed is not None and user not in allowed:
            raise PermissionError(f"Unauthenticated user rejected: {user}")
        if not user:
            raise PermissionError("User must be authenticated to submit messages.")
        self._q_in.put((user, message))

    def get(self) -> bytes:
        """Block on the output queue and return the signed, encrypted frame."""
        item = self._q_out.get()
        if isinstance(item, Exception):
            raise item
        return item

    def shutdown(self) -> None:
        """Send None sentinel and join all worker threads."""
        self._q_in.put(None)
        for w in self._workers:
            w.join(timeout=2.0)

    def _hash_worker(self) -> None:
        while True:
            item = self._q_in.get()
            if item is None:
                self._q_hashed.put(None)
                return
            try:
                user, message = item
                # INTEGRATION: stubs.digest -> hashing.digest
                msg_hash = self.crypto.digest(message, algo=self.config.hash_algo)
                packed = json.dumps({
                    "user": user,
                    "msg": message.hex(),
                    "digest": msg_hash.hex(),
                }).encode("utf-8")
                self._q_hashed.put(packed)
            except Exception as err:
                self._q_hashed.put(err)

    def _encrypt_worker(self) -> None:
        while True:
            item = self._q_hashed.get()
            if item is None:
                self._q_encrypted.put(None)
                return
            if isinstance(item, Exception):
                self._q_encrypted.put(item)
                continue
            try:
                # INTEGRATION: stubs.encrypt -> block_cipher.encrypt
                blob = self.crypto.encrypt(
                    self.keys["enc_key"],
                    item,
                    cipher=self.config.cipher,
                )
                self._q_encrypted.put(blob)
            except Exception as err:
                self._q_encrypted.put(err)

    def _sign_worker(self) -> None:
        while True:
            item = self._q_encrypted.get()
            if item is None:
                self._q_out.put(None)
                return
            if isinstance(item, Exception):
                self._q_out.put(item)
                continue
            try:
                # INTEGRATION: stubs.sign -> public_key.sign
                sig = self.crypto.sign(self.keys["sign_private_key"], item)
                frame = json.dumps({
                    "blob": item.hex(),
                    "sig": sig.hex(),
                }).encode("utf-8")
                self._q_out.put(frame)
            except Exception as err:
                self._q_out.put(err)


class ReceivePipeline:
    """3-stage threaded receive pipeline: verify -> decrypt -> check hash."""

    def __init__(self, config: SuiteConfig, keys: dict, crypto=stubs):
        self.config = config
        self.keys = keys
        self.crypto = crypto

        self._q_in: queue.Queue = queue.Queue()
        self._q_verified: queue.Queue = queue.Queue()
        self._q_decrypted: queue.Queue = queue.Queue()
        self._q_out: queue.Queue = queue.Queue()

        self._workers = [
            threading.Thread(target=self._verify_worker, daemon=True),
            threading.Thread(target=self._decrypt_worker, daemon=True),
            threading.Thread(target=self._check_hash_worker, daemon=True),
        ]
        for w in self._workers:
            w.start()

    def submit(self, frame: bytes) -> None:
        """Queue a received frame for verification, decryption, and hash check."""
        self._q_in.put(frame)

    def get(self) -> bytes:
        """Return plaintext, or raise ValueError if the message is flagged as tampered."""
        item = self._q_out.get()
        if isinstance(item, Exception):
            raise item
        return item

    def shutdown(self) -> None:
        """Send None sentinel and join all worker threads."""
        self._q_in.put(None)
        for w in self._workers:
            w.join(timeout=2.0)

    def _verify_worker(self) -> None:
        while True:
            item = self._q_in.get()
            if item is None:
                self._q_verified.put(None)
                return
            try:
                parsed = json.loads(item.decode("utf-8"))
                blob = bytes.fromhex(parsed["blob"])
                sig = bytes.fromhex(parsed["sig"])
                # INTEGRATION: stubs.verify -> public_key.verify
                if not self.crypto.verify(self.keys["verify_public_key"], blob, sig):
                    self._q_verified.put(ValueError("Tampered frame: invalid signature"))
                else:
                    self._q_verified.put(blob)
            except Exception as err:
                self._q_verified.put(ValueError(f"Malformed frame: {err}"))

    def _decrypt_worker(self) -> None:
        while True:
            item = self._q_verified.get()
            if item is None:
                self._q_decrypted.put(None)
                return
            if isinstance(item, Exception):
                self._q_decrypted.put(item)
                continue
            try:
                # INTEGRATION: stubs.decrypt -> block_cipher.decrypt
                plaintext_envelope = self.crypto.decrypt(
                    self.keys["enc_key"],
                    item,
                    cipher=self.config.cipher,
                )
                self._q_decrypted.put(plaintext_envelope)
            except Exception as err:
                self._q_decrypted.put(ValueError(f"Tampered frame: decryption failed ({err})"))

    def _check_hash_worker(self) -> None:
        while True:
            item = self._q_decrypted.get()
            if item is None:
                self._q_out.put(None)
                return
            if isinstance(item, Exception):
                self._q_out.put(item)
                continue
            try:
                envelope = json.loads(item.decode("utf-8"))
                message = bytes.fromhex(envelope["msg"])
                expected = bytes.fromhex(envelope["digest"])
                # INTEGRATION: stubs.verify_digest -> hashing.verify_digest
                if not self.crypto.verify_digest(message, expected, algo=self.config.hash_algo):
                    self._q_out.put(ValueError("Tampered frame: digest mismatch"))
                else:
                    self._q_out.put(message)
            except Exception as err:
                self._q_out.put(ValueError(f"Invalid envelope: {err}"))
