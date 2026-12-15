"""RSA public-key operations implemented from scratch in pure Python (US2, FR3, FR4, FR5).

Implements RSA-2048 key generation (Miller-Rabin), RFC 8017 RSAES-OAEP key wrapping,
and RFC 8017 RSASSA-PSS signatures using serialized ``bytes`` keys.
"""

from __future__ import annotations

import hmac
import json
import secrets
from math import gcd


_RSA_BITS = 2048
_PUBLIC_EXPONENT = 65537
_MILLER_RABIN_ROUNDS = 40
_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
)
_HASH_LEN = 32
_PSS_SALT_LEN = 32


def _new_sha256(data: bytes = b""):
    from .sha256 import SHA256

    return SHA256(data)


def _sha256(data: bytes) -> bytes:
    return _new_sha256(data).digest()


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _mgf1(seed: bytes, mask_len: int) -> bytes:
    """Mask Generation Function 1 (RFC 8017 Section B.2.1) backed by SHA-256."""
    if mask_len < 0:
        raise ValueError("mask_len must be non-negative")
    out = bytearray()
    counter = 0
    while len(out) < mask_len:
        out.extend(_sha256(seed + counter.to_bytes(4, "big")))
        counter += 1
    return bytes(out[:mask_len])


def _serialize_public_key(n: int, e: int) -> bytes:
    payload = {"kty": "RSA", "n": hex(n), "e": hex(e)}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _serialize_private_key(n: int, e: int, d: int, p: int, q: int) -> bytes:
    payload = {
        "kty": "RSA",
        "n": hex(n),
        "e": hex(e),
        "d": hex(d),
        "p": hex(p),
        "q": hex(q),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse_int_field(record: dict, field: str) -> int:
    raw = record.get(field)
    if not isinstance(raw, str):
        raise ValueError(f"Invalid RSA key field: {field}")
    value = int(raw, 16)
    if value <= 0:
        raise ValueError(f"Invalid RSA key field: {field}")
    return value


def _parse_public_key(key_bytes: bytes) -> tuple[int, int]:
    if not isinstance(key_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("public_key must be bytes-like")
    try:
        record = json.loads(bytes(key_bytes).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid RSA public key") from exc
    if not isinstance(record, dict) or record.get("kty") != "RSA":
        raise ValueError("Invalid RSA public key")
    n = _parse_int_field(record, "n")
    e = _parse_int_field(record, "e")
    if e < 3 or e >= n:
        raise ValueError("Invalid RSA public exponent")
    return n, e


def _parse_private_key(key_bytes: bytes) -> tuple[int, int, int, int | None, int | None]:
    if not isinstance(key_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("private_key must be bytes-like")
    try:
        record = json.loads(bytes(key_bytes).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid RSA private key") from exc
    if not isinstance(record, dict) or record.get("kty") != "RSA":
        raise ValueError("Invalid RSA private key")
    n = _parse_int_field(record, "n")
    e = _parse_int_field(record, "e")
    d = _parse_int_field(record, "d")
    p = _parse_int_field(record, "p") if "p" in record else None
    q = _parse_int_field(record, "q") if "q" in record else None
    if p is not None and q is not None and p * q != n:
        raise ValueError("Invalid RSA private key factors")
    return n, e, d, p, q


def _rsa_private_op(c: int, n: int, d: int, p: int | None, q: int | None) -> int:
    """Compute c^d mod n (using Garner's CRT when p and q are available)."""
    if p is not None and q is not None:
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = pow(q, -1, p)
        m1 = pow(c, dp, p)
        m2 = pow(c, dq, q)
        h = (qinv * (m1 - m2)) % p
        return m2 + h * q
    return pow(c, d, n)


def _is_probable_prime(candidate: int, rounds: int = _MILLER_RABIN_ROUNDS) -> bool:
    """Test primality with small-prime division followed by Miller-Rabin."""
    if candidate < 2:
        return False

    for prime in _SMALL_PRIMES:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False

    odd_part = candidate - 1
    powers_of_two = 0
    while odd_part % 2 == 0:
        odd_part //= 2
        powers_of_two += 1

    for _ in range(rounds):
        base = secrets.randbelow(candidate - 3) + 2
        value = pow(base, odd_part, candidate)
        if value in (1, candidate - 1):
            continue

        for _ in range(powers_of_two - 1):
            value = pow(value, 2, candidate)
            if value == candidate - 1:
                break
        else:
            return False

    return True


def _generate_prime(bits: int) -> int:
    """Generate an odd probable prime with exactly ``bits`` bits."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if (
            gcd(candidate - 1, _PUBLIC_EXPONENT) == 1
            and _is_probable_prime(candidate)
        ):
            return candidate


def generate_keypair(kind: str = "RSA") -> tuple[bytes, bytes]:
    """Return an RSA-2048 ``(private_key, public_key)`` pair serialized as ``bytes``."""
    if kind != "RSA":
        raise ValueError("Only RSA key generation is supported")

    prime_bits = _RSA_BITS // 2
    while True:
        p = _generate_prime(prime_bits)
        q = _generate_prime(prime_bits)
        if p == q:
            continue

        n = p * q
        if n.bit_length() != _RSA_BITS:
            continue

        totient = (p - 1) * (q - 1)
        if (
            _PUBLIC_EXPONENT >= totient
            or gcd(_PUBLIC_EXPONENT, totient) != 1
        ):
            continue

        private_exponent = pow(_PUBLIC_EXPONENT, -1, totient)
        return (
            _serialize_private_key(n, _PUBLIC_EXPONENT, private_exponent, p, q),
            _serialize_public_key(n, _PUBLIC_EXPONENT),
        )


def wrap_key(public_key: bytes, session_key: bytes) -> bytes:
    """Wrap a session key with pure-Python RSAES-OAEP (SHA-256 + MGF1)."""
    if not isinstance(session_key, (bytes, bytearray, memoryview)):
        raise TypeError("session_key must be bytes-like")
    msg = bytes(session_key)
    n, e = _parse_public_key(public_key)
    k = (n.bit_length() + 7) // 8
    max_msg_len = k - 2 * _HASH_LEN - 2
    if len(msg) > max_msg_len:
        raise ValueError("Message too long for RSA-OAEP")

    l_hash = _sha256(b"")
    ps = b"\x00" * (max_msg_len - len(msg))
    db = l_hash + ps + b"\x01" + msg
    seed = secrets.token_bytes(_HASH_LEN)
    db_mask = _mgf1(seed, k - _HASH_LEN - 1)
    masked_db = _xor_bytes(db, db_mask)
    seed_mask = _mgf1(masked_db, _HASH_LEN)
    masked_seed = _xor_bytes(seed, seed_mask)
    em = b"\x00" + masked_seed + masked_db

    m = int.from_bytes(em, "big")
    c = pow(m, e, n)
    return c.to_bytes(k, "big")


def unwrap_key(private_key: bytes, wrapped: bytes) -> bytes:
    """Recover a session key wrapped with :func:`wrap_key` (RFC 8017 RSAES-OAEP)."""
    if not isinstance(wrapped, (bytes, bytearray, memoryview)):
        raise TypeError("wrapped must be bytes-like")
    wrapped_bytes = bytes(wrapped)
    n, _e, d, p, q = _parse_private_key(private_key)
    k = (n.bit_length() + 7) // 8
    if k < 2 * _HASH_LEN + 2 or len(wrapped_bytes) != k:
        raise ValueError("Decryption error")

    c = int.from_bytes(wrapped_bytes, "big")
    if c >= n:
        raise ValueError("Decryption error")

    m = _rsa_private_op(c, n, d, p, q)
    em = m.to_bytes(k, "big")
    y = em[0]
    masked_seed = em[1 : 1 + _HASH_LEN]
    masked_db = em[1 + _HASH_LEN :]

    seed_mask = _mgf1(masked_db, _HASH_LEN)
    seed = _xor_bytes(masked_seed, seed_mask)
    db_mask = _mgf1(seed, k - _HASH_LEN - 1)
    db = _xor_bytes(masked_db, db_mask)

    l_hash_prime = db[:_HASH_LEN]
    l_hash = _sha256(b"")

    sep_index = -1
    bad_padding = False
    for idx in range(_HASH_LEN, len(db)):
        b = db[idx]
        if sep_index == -1:
            if b == 0x01:
                sep_index = idx
            elif b != 0x00:
                bad_padding = True

    if (
        y != 0
        or not hmac.compare_digest(l_hash_prime, l_hash)
        or bad_padding
        or sep_index == -1
    ):
        raise ValueError("Decryption error")

    return db[sep_index + 1 :]


def sign(private_key: bytes, message: bytes) -> bytes:
    """Sign a message with pure-Python RSASSA-PSS (SHA-256 + MGF1)."""
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise TypeError("message must be bytes-like")
    msg = bytes(message)
    n, _e, d, p, q = _parse_private_key(private_key)
    mod_bits = n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    k = (mod_bits + 7) // 8

    if em_len < _HASH_LEN + _PSS_SALT_LEN + 2:
        raise ValueError("Encoding error")

    m_hash = _sha256(msg)
    salt = secrets.token_bytes(_PSS_SALT_LEN)
    h = _sha256(b"\x00" * 8 + m_hash + salt)
    ps = b"\x00" * (em_len - _PSS_SALT_LEN - _HASH_LEN - 2)
    db = ps + b"\x01" + salt
    db_mask = _mgf1(h, em_len - _HASH_LEN - 1)
    masked_db = bytearray(_xor_bytes(db, db_mask))
    masked_db[0] &= 0xFF >> (8 * em_len - em_bits)
    em = bytes(masked_db) + h + b"\xbc"

    m_int = int.from_bytes(em, "big")
    s = _rsa_private_op(m_int, n, d, p, q)
    return s.to_bytes(k, "big")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return whether a pure-Python RSASSA-PSS signature is valid; fail closed on errors."""
    if not isinstance(message, (bytes, bytearray, memoryview)) or not isinstance(
        signature, (bytes, bytearray, memoryview)
    ):
        return False

    try:
        n, e = _parse_public_key(public_key)
    except (TypeError, ValueError):
        return False

    sig_bytes = bytes(signature)
    mod_bits = n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    k = (mod_bits + 7) // 8

    if len(sig_bytes) != k or em_len < _HASH_LEN + _PSS_SALT_LEN + 2:
        return False

    s = int.from_bytes(sig_bytes, "big")
    if s >= n:
        return False

    m_int = pow(s, e, n)
    if m_int.bit_length() > em_bits:
        return False

    em = m_int.to_bytes(em_len, "big")
    if em[-1] != 0xBC:
        return False

    db_len = em_len - _HASH_LEN - 1
    masked_db = em[:db_len]
    h = em[db_len:-1]

    top_mask = 0xFF >> (8 * em_len - em_bits)
    if masked_db[0] & (~top_mask & 0xFF):
        return False

    db_mask = _mgf1(h, db_len)
    db = bytearray(_xor_bytes(masked_db, db_mask))
    db[0] &= top_mask

    ps_len = em_len - _HASH_LEN - _PSS_SALT_LEN - 2
    if any(b != 0x00 for b in db[:ps_len]) or db[ps_len] != 0x01:
        return False

    salt = bytes(db[-_PSS_SALT_LEN:])
    m_hash = _sha256(bytes(message))
    h_prime = _sha256(b"\x00" * 8 + m_hash + salt)
    return hmac.compare_digest(h, h_prime)
