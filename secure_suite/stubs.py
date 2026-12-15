"""Temporary crypto/auth stubs for networking development and testing.

Matches the exact function signatures of:
  - block_cipher.py (AES/DES)
  - public_key.py   (RSA/ECC)
  - hashing.py      (SHA-256/MD5/HMAC)
  - auth.py         (register/login/certs)
  - key_management.py (KeyStore, new_session_key, derive_keys)

NOT cryptographically secure — used only so networking, handshake FSM,
chat, and file transfer can be built and tested before the real modules
are integrated.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time

from Crypto.Cipher import AES


# 1. Hashing stubs (matches hashing.py)

def digest(data: bytes, algo: str = "SHA-256") -> bytes:
    """Return SHA-256 (default) or MD5 digest of data."""
    if algo == "SHA-256":
        return hashlib.sha256(data).digest()
    if algo == "MD5":
        return hashlib.md5(data).digest()
    raise ValueError(f"Unsupported hash algorithm: {algo}")


def hmac_tag(key: bytes, data: bytes) -> bytes:
    """Return HMAC-SHA-256 of data under key."""
    return hmac.new(key, data, hashlib.sha256).digest()


def pbkdf2_key(password: bytes, salt: bytes, key_length: int = 32, iterations: int = 600_000) -> bytes:
    """Derive a key with PBKDF2-HMAC-SHA-256."""
    if not isinstance(password, (bytes, bytearray, memoryview)):
        raise TypeError("password must be bytes-like")
    if not isinstance(salt, (bytes, bytearray, memoryview)):
        raise TypeError("salt must be bytes-like")
    if isinstance(key_length, bool) or not isinstance(key_length, int) or key_length <= 0:
        raise ValueError("key_length must be a positive integer")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations <= 0:
        raise ValueError("iterations must be a positive integer")
    return hashlib.pbkdf2_hmac(
        "sha256",
        bytes(password),
        bytes(salt),
        iterations,
        dklen=key_length,
    )


def verify_digest(data: bytes, expected: bytes, algo: str = "SHA-256") -> bool:
    """Constant-time digest comparison."""
    return hmac.compare_digest(digest(data, algo), expected)


# 2. Block cipher stubs (matches block_cipher.py)

def encrypt(key: bytes, data: bytes, aad: bytes = b"", cipher: str = "AES-EAX") -> bytes:
    """Return nonce || ciphertext || tag for AES-EAX; other modes remain stubs."""
    if cipher == "AES-EAX":
        nonce = os.urandom(16)
        aes = AES.new(key, AES.MODE_EAX, nonce=nonce)
        aes.update(aad)
        ciphertext, tag = aes.encrypt_and_digest(data)
        return nonce + ciphertext + tag
    tag = hmac_tag(key, aad + data)
    return tag + data


def decrypt(key: bytes, blob: bytes, aad: bytes = b"", cipher: str = "AES-EAX") -> bytes:
    """Decrypt AES-EAX blobs; other modes use the temporary HMAC simulation."""
    if cipher == "AES-EAX":
        if len(blob) < 32:
            raise ValueError("Ciphertext blob too short")
        nonce, tag, ciphertext = blob[:16], blob[-16:], blob[16:-16]
        aes = AES.new(key, AES.MODE_EAX, nonce=nonce)
        aes.update(aad)
        return aes.decrypt_and_verify(ciphertext, tag)
    if len(blob) < 32:
        raise ValueError("Ciphertext blob too short")
    tag, data = blob[:32], blob[32:]
    expected = hmac_tag(key, aad + data)
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Authentication failed: invalid tag, key, or AAD")
    return data


# 3. Public-key stubs (matches public_key.py)

_WRAP_PREFIX = b"STUB_WRAPPED:"


def generate_keypair(kind: str = "RSA") -> tuple[bytes, bytes]:
    """Return a fake (private_key, public_key) byte pair."""
    if kind not in ("RSA", "ECC"):
        raise ValueError(f"Unsupported public key kind: {kind}")
    private_key = os.urandom(32)
    public_key = digest(private_key)
    return private_key, public_key


def wrap_key(public_key: bytes, session_key: bytes) -> bytes:
    """Stub key wrap (reversible by unwrap_key)."""
    return _WRAP_PREFIX + session_key


def unwrap_key(private_key: bytes, wrapped: bytes) -> bytes:
    """Stub key unwrap; raises ValueError if malformed."""
    if not wrapped.startswith(_WRAP_PREFIX):
        raise ValueError("Invalid wrapped key")
    return wrapped[len(_WRAP_PREFIX):]


def sign(private_key: bytes, message: bytes) -> bytes:
    """Stub signature using HMAC under the derived public_key."""
    public_key = digest(private_key)
    return hmac_tag(public_key, message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify stub signature; returns False on failure and never raises."""
    if not isinstance(public_key, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
        return False
    expected = hmac_tag(bytes(public_key), message)
    return hmac.compare_digest(expected, bytes(signature))


# 4. Key management stubs (matches key_management.py)

class KeyStore:
    """In-memory stub KeyStore that wipes session keys on end_session()."""

    def __init__(self, path: str = ":memory:"):
        self.path = path
        self._private_keys: dict[str, bytes] = {}
        self._sessions: dict[str, bytearray] = {}

    def save_private_key(self, name: str, key_bytes: bytes, password: str) -> None:
        key = digest(password.encode("utf-8"))
        self._private_keys[name] = encrypt(key, key_bytes)

    def load_private_key(self, name: str, password: str) -> bytes:
        key = digest(password.encode("utf-8"))
        return decrypt(key, self._private_keys[name])

    def add_session_key(self, session_id: str, key: bytes) -> None:
        self._sessions[session_id] = bytearray(key)

    def get_session_key(self, session_id: str) -> bytes:
        if session_id not in self._sessions:
            raise KeyError(f"Unknown session: {session_id}")
        return bytes(self._sessions[session_id])

    def end_session(self, session_id: str) -> None:
        """Overwrite session key bytes with zeros and remove from memory."""
        buf = self._sessions.pop(session_id, None)
        if buf is not None:
            for i in range(len(buf)):
                buf[i] = 0


def new_session_key(length: int = 32) -> bytes:
    """Generate a random session key from the OS CSPRNG."""
    return os.urandom(length)


def derive_keys(secret: bytes, client_nonce: bytes, server_nonce: bytes) -> tuple[bytes, bytes]:
    """Derive distinct (encryption_key, mac_key) from secret and both nonces."""
    material = secret + client_nonce + server_nonce
    enc_key = digest(material + b"enc")
    mac_key = digest(material + b"mac")
    return enc_key, mac_key


# 5. Auth stubs (matches auth.py)

MAX_FAILED_LOGINS = 5
_USERS: dict[str, str] = {}
_FAILED_ATTEMPTS: dict[str, int] = {}


def reset_auth_store() -> None:
    """Helper for unit tests to clear in-memory users and lockout counters."""
    _USERS.clear()
    _FAILED_ATTEMPTS.clear()


def register(username: str, password: str) -> None:
    """Register a user in the in-memory stub store."""
    _USERS[username] = password
    _FAILED_ATTEMPTS[username] = 0


def failed_attempts(username: str) -> int:
    """Return the current number of consecutive failed login attempts for username."""
    return _FAILED_ATTEMPTS.get(username, 0)


def is_locked_out(username: str) -> bool:
    """Return True if username has reached MAX_FAILED_LOGINS."""
    return _FAILED_ATTEMPTS.get(username, 0) >= MAX_FAILED_LOGINS


def login(username: str, password: str) -> bool:
    """Constant-time password check with 5-attempt lockout."""
    if _FAILED_ATTEMPTS.get(username, 0) >= MAX_FAILED_LOGINS:
        return False
    stored = _USERS.get(username)
    if stored is not None and hmac.compare_digest(stored, password):
        _FAILED_ATTEMPTS[username] = 0
        return True
    _FAILED_ATTEMPTS[username] = _FAILED_ATTEMPTS.get(username, 0) + 1
    return False


def make_cert(name: str, private_key: bytes, public_key: bytes, valid_days: int) -> bytes:
    """Build a stub self-signed JSON certificate."""
    body = {
        "name": name,
        "public_key": public_key.hex(),
        "expires_at": int(time.time()) + valid_days * 86400,
    }
    body_bytes = json.dumps(body, sort_keys=True).encode("utf-8")
    sig = sign(private_key, body_bytes)
    cert = {"body": body, "sig": sig.hex()}
    return json.dumps(cert).encode("utf-8")


def verify_cert(cert: bytes, challenge: bytes, signature: bytes) -> bool:
    """Verify stub certificate self-signature, expiry, and signed challenge."""
    try:
        parsed = json.loads(cert.decode("utf-8"))
        body = parsed["body"]
        pub = bytes.fromhex(body["public_key"])
        cert_sig = bytes.fromhex(parsed["sig"])
        if time.time() > body["expires_at"]:
            return False
        body_bytes = json.dumps(body, sort_keys=True).encode("utf-8")
        if not verify(pub, body_bytes, cert_sig):
            return False
        return verify(pub, challenge, signature)
    except Exception:
        return False
