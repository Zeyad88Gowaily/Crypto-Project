"""PBKDF2-HMAC-SHA256 (RFC 8018 / PKCS #5 v2.1) built on our own HMAC-SHA256.

For each 32-byte output block i = 1, 2, ...
    U1 = HMAC(P, S || INT32_BE(i))
    Uj = HMAC(P, U(j-1))                  for j = 2..c
    Ti = U1 xor U2 xor ... xor Uc
DK = (T1 || T2 || ...) truncated to dklen bytes.

`password` and `salt` may be bytes-like or str (str is encoded as UTF-8).
Store the salt and iteration count next to every derived value.
"""
import struct

from crypto._util import to_bytes
from crypto.hmac_sha256 import HMACSHA256

_HLEN = 32                                  # HMAC-SHA256 output size
_MAX_DKLEN = (2 ** 32 - 1) * _HLEN          # RFC 8018 limit


def _check_int(value, name, minimum):
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")


def pbkdf2_hmac_sha256(password, salt, iterations, dklen=_HLEN):
    """Derive `dklen` bytes from `password` and `salt` using `iterations` rounds."""
    password = to_bytes(password, "password")
    salt = to_bytes(salt, "salt")
    _check_int(iterations, "iterations", 1)
    _check_int(dklen, "dklen", 1)
    if dklen > _MAX_DKLEN:
        raise ValueError("dklen too large")

    base = HMACSHA256(password)            # key work done once, reused via copy()
    blocks = -(-dklen // _HLEN)            # ceil(dklen / 32)
    out = bytearray()
    for i in range(1, blocks + 1):
        h = base.copy()
        h.update(salt + struct.pack(">I", i))
        u = h.digest()                     # U1
        t = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            h = base.copy()
            h.update(u)
            u = h.digest()                 # Uj
            t ^= int.from_bytes(u, "big")  # accumulate Ti
        out += t.to_bytes(_HLEN, "big")
    return bytes(out[:dklen])
