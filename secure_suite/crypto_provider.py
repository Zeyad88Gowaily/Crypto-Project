"""Unified real cryptography provider aggregating all pure-Python team modules.

Replaces ``stubs.py`` across ``secure_chat.py``, ``pipeline.py``, ``main.py``,
and ``web_ui.py`` once all individual modules are integrated.
"""

from .auth import (
    MAX_FAILED_LOGINS,
    failed_attempts,
    is_locked_out,
    login,
    make_cert,
    register,
    reset_auth_store,
    verify_cert,
)
from .block_cipher import EncryptionWorker, decrypt, encrypt
from .hashing import digest, hmac_tag, pbkdf2_key, verify_digest
from .key_management import KeyStore, derive_keys, new_session_key
from .public_key import generate_keypair, sign, unwrap_key, verify, wrap_key

__all__ = [
    "MAX_FAILED_LOGINS",
    "KeyStore",
    "EncryptionWorker",
    "digest",
    "hmac_tag",
    "verify_digest",
    "pbkdf2_key",
    "encrypt",
    "decrypt",
    "generate_keypair",
    "wrap_key",
    "unwrap_key",
    "sign",
    "verify",
    "new_session_key",
    "derive_keys",
    "reset_auth_store",
    "register",
    "failed_attempts",
    "is_locked_out",
    "login",
    "make_cert",
    "verify_cert",
]
