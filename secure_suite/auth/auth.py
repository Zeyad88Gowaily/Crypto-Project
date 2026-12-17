# Salted PBKDF2 password login and RSA-PSS certificate verification

from __future__ import annotations

import hmac
import json
import secrets
import time
from typing import Callable

from .. import hashing, public_key

MAX_FAILED_LOGINS = 5

# PBKDF2-HMAC-SHA256 parameters
_PBKDF2_ITERATIONS = 1_000
_PBKDF2_DKLEN = 32
_SALT_LEN = 16
_DUMMY_SALT = b"\x00" * _SALT_LEN

# In-memory user store: username -> (salt, derived_key)
_USERS: dict[str, tuple[bytes, bytes]] = {}
_FAILED_ATTEMPTS: dict[str, int] = {}


def _hash_password(password: str, salt: bytes) -> bytes:
    # Derive 32-byte key from password and salt
    return hashing.pbkdf2_key(
        password.encode("utf-8"),
        salt,
        key_length=_PBKDF2_DKLEN,
        iterations=_PBKDF2_ITERATIONS,
    )


def reset_auth_store() -> None:
    # Clear in-memory users and lockout counters
    _USERS.clear()
    _FAILED_ATTEMPTS.clear()


def register(username: str, password: str) -> None:
    # Register user with a salted PBKDF2 password hash
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Invalid registration credentials")
    if not isinstance(password, str) or not password:
        raise ValueError("Invalid registration credentials")
    if username in _USERS:
        raise ValueError("User already exists")

    salt = secrets.token_bytes(_SALT_LEN)
    dk = _hash_password(password, salt)
    _USERS[username] = (salt, dk)
    _FAILED_ATTEMPTS[username] = 0


def failed_attempts(username: str) -> int:
    # Return consecutive failed login attempts for username
    return _FAILED_ATTEMPTS.get(username, 0)


def is_locked_out(username: str) -> bool:
    # Return True if username reached max failed logins
    return _FAILED_ATTEMPTS.get(username, 0) >= MAX_FAILED_LOGINS


def login(username: str, password: str) -> bool:
    # Check password with 5-attempt lockout and constant-time compare
    if not isinstance(username, str) or not isinstance(password, str):
        return False

    if is_locked_out(username):
        return False

    record = _USERS.get(username)
    if record is None:
        # Run PBKDF2 even for unknown users to avoid timing leaks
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


def make_cert(name: str, private_key: bytes, public_key_bytes: bytes, valid_days: int) -> bytes:
    # Build a self-signed certificate with public key, name, and expiry
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Certificate subject name must be non-empty")
    if valid_days <= 0:
        raise ValueError("Certificate validity must be positive")

    body = {
        "name": name,
        "public_key": public_key_bytes.hex(),
        "expires_at": int(time.time()) + int(valid_days) * 86400,
    }
    body_bytes = json.dumps(body, sort_keys=True).encode("utf-8")
    sig = public_key.sign(private_key, body_bytes)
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
    # Verify certificate signature, expiry, and signed challenge
    verifier = verify_fn or public_key.verify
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
