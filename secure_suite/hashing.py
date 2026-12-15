"""Hashing and integrity module (US3, FR6, FR7, FR16)."""

import hashlib
import hmac
import warnings

from ._util import to_bytes
from .hmac_sha256 import HMACSHA256, hmac_sha256
from .pbkdf2 import pbkdf2_hmac_sha256
from .sha256 import SHA256, sha256


def digest(data: bytes, algo: str = "SHA-256") -> bytes:
    """Return the digest of data. MD5 only on request, with a warning."""
    if algo == "SHA-256":
        return sha256(data)
    if algo == "MD5":
        warnings.warn(
            "MD5 is cryptographically broken and should not be used for security.",
            UserWarning,
            stacklevel=2,
        )
        return hashlib.md5(to_bytes(data)).digest()
    raise ValueError(f"Unsupported hash algorithm: {algo}")


def hmac_tag(key: bytes, data: bytes) -> bytes:
    """Return HMAC-SHA-256 of data under key."""
    return hmac_sha256(key, data)


def verify_digest(data: bytes, expected: bytes, algo: str = "SHA-256") -> bool:
    """Constant-time digest comparison."""
    if not isinstance(expected, (bytes, bytearray, memoryview)):
        raise TypeError(f"expected must be bytes-like, not {type(expected).__name__}")
    return hmac.compare_digest(digest(data, algo), bytes(expected))


def pbkdf2_key(
    password: bytes,
    salt: bytes,
    key_length: int = 32,
    iterations: int = 600_000,
) -> bytes:
    """Derive a key with PBKDF2-HMAC-SHA-256 (bridge signature for key_management)."""
    return pbkdf2_hmac_sha256(password, salt, iterations, dklen=key_length)


__all__ = [
    "SHA256",
    "HMACSHA256",
    "sha256",
    "hmac_sha256",
    "pbkdf2_hmac_sha256",
    "digest",
    "hmac_tag",
    "verify_digest",
    "pbkdf2_key",
]
