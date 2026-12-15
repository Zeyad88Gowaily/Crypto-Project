"""Authentication module (US5, FR11, FR12, FR13).

Salted scrypt password hashes, or self-signed certificate login.
Lock out after 5 failed attempts. Errors never say which credential was wrong.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Callable

# # INTEGRATION: Uses public_key.sign / public_key.verify once public_key.py is merged;
# falls back to stubs.sign / stubs.verify while testing independently before merge.
try:
    from secure_suite import public_key as _pk

    def _sign(private_key: bytes, message: bytes) -> bytes:
        try:
            return _pk.sign(private_key, message)
        except NotImplementedError:
            from secure_suite.stubs import sign as _stub_sign
            return _stub_sign(private_key, message)

    def _verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            return _pk.verify(public_key, message, signature)
        except NotImplementedError:
            from secure_suite.stubs import verify as _stub_verify
            return _stub_verify(public_key, message, signature)

except ImportError:
    from secure_suite.stubs import sign as _sign, verify as _verify


MAX_FAILED_LOGINS = 5

# scrypt parameters (OWASP / RFC 7914 recommended interactive parameters)
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SALT_LEN = 16
_DUMMY_SALT = b"\x00" * _SALT_LEN

# In-memory user store: username -> (salt, derived_key)
_USERS: dict[str, tuple[bytes, bytes]] = {}
_FAILED_ATTEMPTS: dict[str, int] = {}


def _hash_password(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte key from password and salt using scrypt."""
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )


def reset_auth_store() -> None:
    """Clear in-memory users and lockout counters (used by tests and session resets)."""
    _USERS.clear()
    _FAILED_ATTEMPTS.clear()


def register(username: str, password: str) -> None:
    """Create a user with a salted, slow scrypt password hash; never store plaintext."""
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Invalid registration credentials")
    if not isinstance(password, str) or not password:
        raise ValueError("Invalid registration credentials")
    if username in _USERS:
        raise ValueError("User already exists")

    salt = os.urandom(_SALT_LEN)
    dk = _hash_password(password, salt)
    _USERS[username] = (salt, dk)
    _FAILED_ATTEMPTS[username] = 0


def failed_attempts(username: str) -> int:
    """Return the current number of consecutive failed login attempts for username."""
    return _FAILED_ATTEMPTS.get(username, 0)


def is_locked_out(username: str) -> bool:
    """Return True if username has reached MAX_FAILED_LOGINS (5 failed attempts)."""
    return _FAILED_ATTEMPTS.get(username, 0) >= MAX_FAILED_LOGINS


def login(username: str, password: str) -> bool:
    """Password login with 5-attempt lockout and constant-time comparison."""
    if not isinstance(username, str) or not isinstance(password, str):
        return False

    if is_locked_out(username):
        return False

    record = _USERS.get(username)
    if record is None:
        # Constant-time mitigation: run scrypt even for unknown users so response
        # timing does not reveal whether the username or password was wrong.
        _hash_password(password, _DUMMY_SALT)
        _FAILED_ATTEMPTS[username] = _FAILED_ATTEMPTS.get(username, 0) + 1
        return False

    salt, expected_dk = record
    candidate_dk = _hash_password(password, salt)

    if hmac.compare_digest(candidate_dk, expected_dk):
        _FAILED_ATTEMPTS[username] = 0
        return True

    _FAILED_ATTEMPTS[username] = _FAILED_ATTEMPTS.get(username, 0) + 1
    return False


def make_cert(name: str, private_key: bytes, public_key: bytes, valid_days: int) -> bytes:
    """Build a self-signed certificate containing public key, name, and expiry."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Certificate subject name must be non-empty")
    if valid_days <= 0:
        raise ValueError("Certificate validity must be positive")

    body = {
        "name": name,
        "public_key": public_key.hex(),
        "expires_at": int(time.time()) + int(valid_days) * 86400,
    }
    body_bytes = json.dumps(body, sort_keys=True).encode("utf-8")
    sig = _sign(private_key, body_bytes)
    cert = {
        "body": body,
        "sig": sig.hex(),
    }
    return json.dumps(cert).encode("utf-8")


def verify_cert(
    cert: bytes,
    challenge: bytes,
    signature: bytes,
    verify_fn: Callable[[bytes, bytes, bytes], bool] | None = None,
) -> bool:
    """Check certificate self-signature, expiry, and the signed challenge."""
    verifier = verify_fn or _verify
    try:
        if not isinstance(cert, (bytes, bytearray)):
            return False
        if not isinstance(challenge, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
            return False

        parsed = json.loads(bytes(cert).decode("utf-8"))
        body = parsed["body"]
        name = body["name"]
        if not isinstance(name, str) or not name.strip():
            return False

        pub = bytes.fromhex(body["public_key"])
        cert_sig = bytes.fromhex(parsed["sig"])
        expires_at = body["expires_at"]

        if not isinstance(expires_at, (int, float)) or time.time() > expires_at:
            return False

        body_bytes = json.dumps(body, sort_keys=True).encode("utf-8")
        if not verifier(pub, body_bytes, cert_sig):
            return False

        return bool(verifier(pub, bytes(challenge), bytes(signature)))
    except Exception:
        return False
