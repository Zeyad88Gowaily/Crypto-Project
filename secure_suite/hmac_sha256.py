# HMAC-SHA256 implementation using SHA256
from ._util import to_bytes
from .sha256 import SHA256

_BLOCK = 64          # SHA-256 block size in bytes
_IPAD = 0x36
_OPAD = 0x5C


def _normalize_key(key):
    # Normalize key to 64-byte block size
    key = to_bytes(key, "key")
    if len(key) > _BLOCK:
        # Hash long keys first, then zero-pad to block size
        key = SHA256(key).digest()
    return key.ljust(_BLOCK, b"\x00")


class HMACSHA256:
    digest_size = 32
    block_size = _BLOCK
    name = "hmac-sha256"

    def __init__(self, key, msg=b""):
        k0 = _normalize_key(key)
        # Precompute inner/outer padded states so copy() can reuse them
        self._inner = SHA256(bytes(b ^ _IPAD for b in k0))
        self._outer = SHA256(bytes(b ^ _OPAD for b in k0))
        self.update(msg)

    def update(self, msg):
        self._inner.update(msg)

    def digest(self):
        # Return 32-byte tag without modifying state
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
    # Return 32-byte HMAC-SHA256 tag
    return HMACSHA256(key, msg).digest()
