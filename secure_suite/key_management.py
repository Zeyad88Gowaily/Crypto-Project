from __future__ import annotations

import hmac
import json
import math
import os
import secrets
import threading
import time
from dataclasses import dataclass

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF, scrypt

from . import stubs

_PBKDF2_KDF = "PBKDF2-HMAC-SHA256"
_PBKDF2_ITERATIONS = 600_000
_MAX_PBKDF2_ITERATIONS = 2_000_000


@dataclass
class _SessionKey:
    value: bytearray
    expires_at: float
    timer: threading.Timer


class KeyStore:
    def __init__(
        self,
        path: str = ":memory:",
        session_ttl_seconds: float = 3600,
        hashing=stubs,
        cipher=stubs,
    ):
        self.path = os.fspath(path)
        self._private_keys: dict[str, dict[str, str | int]] = {}
        self._sessions: dict[str, _SessionKey] = {}
        self._lock = threading.RLock()
        self.session_ttl_seconds = self._validate_ttl(session_ttl_seconds)
        self.hashing = hashing
        self.cipher = cipher

        if self.path != ":memory:":
            parent = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(parent, exist_ok=True)
            if os.path.exists(self.path):
                self._load_vault()
            else:
                self._write_vault()

    def _load_vault(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                vault = json.load(handle)
            if (
                not isinstance(vault, dict)
                or vault.get("version") != 1
                or not isinstance(vault.get("keys"), dict)
            ):
                raise ValueError
            for name, record in vault["keys"].items():
                if not isinstance(name, str) or not isinstance(record, dict):
                    raise ValueError
                required = ("salt", "nonce", "tag", "ciphertext")
                if any(field not in record for field in required):
                    raise ValueError
                for field in required:
                    if not isinstance(record[field], str):
                        raise ValueError
                    bytes.fromhex(record[field])
                if "kdf" not in record:
                    if "iterations" in record:
                        raise ValueError
                elif record["kdf"] == _PBKDF2_KDF:
                    iterations = record.get("iterations")
                    if (
                        isinstance(iterations, bool)
                        or not isinstance(iterations, int)
                        or not _PBKDF2_ITERATIONS <= iterations <= _MAX_PBKDF2_ITERATIONS
                    ):
                        raise ValueError
                else:
                    raise ValueError
            self._private_keys = vault["keys"]
        except (json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
            raise ValueError("Invalid key vault") from exc

    def _write_vault(self) -> None:
        if self.path == ":memory:":
            return

        vault = {"version": 1, "keys": self._private_keys}
        temp_path = f"{self.path}.tmp-{os.getpid()}-{threading.get_ident()}"
        try:
            with open(temp_path, "w", encoding="utf-8") as handle:
                json.dump(vault, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self.path)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)

    def _derive_password_key(
        self,
        password: str,
        salt: bytes,
        kdf: str = _PBKDF2_KDF,
        iterations: int = _PBKDF2_ITERATIONS,
    ) -> bytes:
        if not isinstance(password, str):
            raise TypeError("password must be a string")
        password_bytes = password.encode("utf-8")
        if kdf == _PBKDF2_KDF:
            return self.hashing.pbkdf2_key(password_bytes, salt, 32, iterations)
        if kdf == "scrypt":
            return scrypt(password_bytes, salt, 32, N=2**14, r=8, p=1)
        raise ValueError(f"Unsupported password KDF: {kdf}")

    def save_private_key(self, name: str, key_bytes: bytes, password: str) -> None:
        if not isinstance(name, str) or not name:
            raise ValueError("Key name must be a non-empty string")
        if not isinstance(key_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("key_bytes must be bytes-like")
        if not isinstance(password, str):
            raise TypeError("password must be a string")

        plaintext = bytes(key_bytes)
        salt = secrets.token_bytes(16)
        encryption_key = self._derive_password_key(password, salt)
        record = {
            "kdf": _PBKDF2_KDF,
            "iterations": _PBKDF2_ITERATIONS,
            "salt": salt.hex(),
        }
        blob = self.cipher.encrypt(
            encryption_key,
            plaintext,
            aad=self._private_key_aad(name, record),
            cipher="AES-EAX",
        )
        if not isinstance(blob, bytes) or len(blob) < 32:
            raise ValueError("AES-EAX provider returned a malformed ciphertext")
        record.update({
            "nonce": blob[:16].hex(),
            "tag": blob[-16:].hex(),
            "ciphertext": blob[16:-16].hex(),
        })

        with self._lock:
            self._private_keys[name] = record
            self._write_vault()

    def load_private_key(self, name: str, password: str) -> bytes:
        if not isinstance(password, str):
            raise TypeError("password must be a string")
        with self._lock:
            record = self._private_keys.get(name)
        if record is None:
            raise KeyError(f"Unknown private key: {name}")
        try:
            salt_hex = record["salt"]
            nonce_hex = record["nonce"]
            tag_hex = record["tag"]
            ciphertext_hex = record["ciphertext"]
            kdf = record.get("kdf", "scrypt")
            iterations = record.get("iterations", _PBKDF2_ITERATIONS)
            if any(not isinstance(value, str) for value in (salt_hex, nonce_hex, tag_hex, ciphertext_hex, kdf)):
                raise ValueError("Invalid key vault")
            if isinstance(iterations, bool) or not isinstance(iterations, int):
                raise ValueError("Invalid key vault")
            salt = bytes.fromhex(salt_hex)
            nonce = bytes.fromhex(nonce_hex)
            tag = bytes.fromhex(tag_hex)
            ciphertext = bytes.fromhex(ciphertext_hex)
            encryption_key = self._derive_password_key(
                password,
                salt,
                kdf,
                iterations,
            )
            blob = nonce + ciphertext + tag
            aad = self._private_key_aad(name, record) if "kdf" in record else b""
            return self.cipher.decrypt(
                encryption_key,
                blob,
                aad=aad,
                cipher="AES-EAX",
            )
        except (KeyError, ValueError) as exc:
            if isinstance(exc, KeyError):
                raise ValueError("Invalid key vault") from exc
            raise ValueError("Invalid password or corrupted private key") from exc

    @staticmethod
    def _private_key_aad(name: str, record: dict[str, str | int]) -> bytes:
        metadata = {
            "name": name,
            "kdf": record["kdf"],
            "iterations": record["iterations"],
            "salt": record["salt"],
        }
        return json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def add_session_key(self, session_id: str, key: bytes, ttl_seconds: float | None = None) -> None:
        self._validate_session_key(session_id, key)
        self._store_session_key(session_id, bytes(key), self._resolve_ttl(ttl_seconds))

    def rotate_session_key(self, session_id: str, key: bytes, ttl_seconds: float | None = None) -> None:
        self._validate_session_key(session_id, key)
        ttl = self._resolve_ttl(ttl_seconds)
        with self._lock:
            self._get_active_session_locked(session_id)
            self._store_session_key_locked(session_id, bytes(key), ttl)

    def _validate_session_key(self, session_id: str, key: bytes) -> None:
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError("key must be bytes-like")
        if not key:
            raise ValueError("Session key must not be empty")

    def _store_session_key(self, session_id: str, key: bytes, ttl_seconds: float) -> None:
        with self._lock:
            self._store_session_key_locked(session_id, key, ttl_seconds)

    def _store_session_key_locked(self, session_id: str, key: bytes, ttl_seconds: float) -> None:
        self._discard_session_key_locked(session_id)
        value = bytearray(key)
        expires_at = time.monotonic() + ttl_seconds
        timer = threading.Timer(
            ttl_seconds,
            self._expire_session_key,
            args=(session_id, value),
        )
        timer.daemon = True
        self._sessions[session_id] = _SessionKey(value, expires_at, timer)
        timer.start()

    def _expire_session_key(self, session_id: str, expected_value: bytearray) -> None:
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None or entry.value is not expected_value:
                return
            remaining = entry.expires_at - time.monotonic()
            if remaining > 0:
                timer = threading.Timer(
                    remaining,
                    self._expire_session_key,
                    args=(session_id, expected_value),
                )
                timer.daemon = True
                entry.timer = timer
                timer.start()
                return
            self._discard_session_key_locked(session_id)

    def _get_active_session_locked(self, session_id: str) -> _SessionKey:
        entry = self._sessions.get(session_id)
        if entry is None:
            raise KeyError(f"Unknown or expired session: {session_id}")
        if time.monotonic() >= entry.expires_at:
            self._discard_session_key_locked(session_id)
            raise KeyError(f"Unknown or expired session: {session_id}")
        return entry

    def _discard_session_key_locked(self, session_id: str) -> None:
        entry = self._sessions.pop(session_id, None)
        if entry is not None:
            entry.timer.cancel()
            self._wipe(entry.value)

    @staticmethod
    def _wipe(value: bytearray) -> None:
        for index in range(len(value)):
            value[index] = 0

    @staticmethod
    def _validate_ttl(ttl_seconds: float) -> float:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise TypeError("session TTL must be a number")
        try:
            ttl = float(ttl_seconds)
        except OverflowError as exc:
            raise ValueError("session TTL must be finite and positive") from exc
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("session TTL must be finite and positive")
        return ttl

    def _resolve_ttl(self, ttl_seconds: float | None) -> float:
        return self.session_ttl_seconds if ttl_seconds is None else self._validate_ttl(ttl_seconds)

    def get_session_key(self, session_id: str) -> bytes:
        with self._lock:
            entry = self._get_active_session_locked(session_id)
            return bytes(entry.value)

    def end_session(self, session_id: str) -> None:
        with self._lock:
            self._discard_session_key_locked(session_id)


def new_session_key(length: int = 32) -> bytes:
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("length must be an integer")
    if length <= 0:
        raise ValueError("length must be positive")
    return secrets.token_bytes(length)


def generate_hmac(key: bytes, data: bytes, hashing=stubs) -> bytes:
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError("key must be bytes-like")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return hashing.hmac_tag(bytes(key), bytes(data))


def verify_hmac(key: bytes, data: bytes, expected: bytes, hashing=stubs) -> bool:
    if not isinstance(expected, (bytes, bytearray, memoryview)):
        raise TypeError("expected must be bytes-like")
    actual = generate_hmac(key, data, hashing)
    return hmac.compare_digest(actual, bytes(expected))


def derive_keys(secret: bytes, client_nonce: bytes, server_nonce: bytes) -> tuple[bytes, bytes]:
    parts = (secret, client_nonce, server_nonce)
    if any(not isinstance(part, (bytes, bytearray, memoryview)) for part in parts):
        raise TypeError("secret and nonces must be bytes-like")

    secret_bytes, client_nonce_bytes, server_nonce_bytes = (bytes(part) for part in parts)
    if not secret_bytes:
        raise ValueError("secret must not be empty")
    material = HKDF(
        secret_bytes,
        64,
        salt=client_nonce_bytes + server_nonce_bytes,
        hashmod=SHA256,
        context=b"Secure Communication Suite session keys",
    )
    return material[:32], material[32:]
