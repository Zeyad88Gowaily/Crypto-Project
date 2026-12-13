"""HMAC-SHA256 (RFC 2104 / FIPS 198-1) built on our own SHA-256.

    HMAC(K, M) = SHA256( (K0 xor opad) || SHA256( (K0 xor ipad) || M ) )

Public API
    hmac_sha256(key, msg)  -> 32-byte tag (one-shot)
    HMACSHA256(key, msg=b"")  with .update() .digest() .hexdigest() .copy()

`key` and `msg` may be bytes-like or str (str is encoded as UTF-8).
Verify tags with hmac.compare_digest(), never with ==.
"""
from crypto._util import to_bytes
from crypto.sha256 import SHA256

_BLOCK = 64          # SHA-256 block size in bytes
_IPAD = 0x36
_OPAD = 0x5C


def _normalize_key(key):
    """Return K0: the key made exactly 64 bytes long."""
    key = to_bytes(key, "key")
    if len(key) > _BLOCK:
        key = SHA256(key).digest()          # long key: hash it first (32 bytes)
    return key.ljust(_BLOCK, b"\x00")        # short key: pad with zero bytes


class HMACSHA256:
    digest_size = 32
    block_size = _BLOCK
    name = "hmac-sha256"

    def __init__(self, key, msg=b""):
        k0 = _normalize_key(key)
        # Key-dependent work is done ONCE here; copy() reuses it (fast PBKDF2).
        self._inner = SHA256(bytes(b ^ _IPAD for b in k0))
        self._outer = SHA256(bytes(b ^ _OPAD for b in k0))
        self.update(msg)

    def update(self, msg):
        self._inner.update(msg)

    def digest(self):
        """Return the 32-byte tag. Does not change this object."""
        outer = self._outer.copy()
        outer.update(self._inner.digest())
        return outer.digest()

    def hexdigest(self):
        return self.digest().hex()

    def copy(self):
        other = HMACSHA256.__new__(HMACSHA256)
        other._inner = self._inner.copy()
        other._outer = self._outer.copy()
        return other


def hmac_sha256(key, msg):
    """One-shot helper: return the 32-byte HMAC-SHA256 tag."""
    return HMACSHA256(key, msg).digest()
