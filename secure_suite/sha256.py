"""SHA-256 implemented from scratch (FIPS 180-4), pure Python.

Public API
    SHA256(data=b"")  with  .update(data)  .digest()  .hexdigest()  .copy()
    sha256(data)      -> 32-byte digest (one-shot helper)

`data` may be bytes-like or str (str is encoded as UTF-8).
"""
import struct

from crypto._util import to_bytes

_MASK = 0xFFFFFFFF

# Initial hash values: first 32 bits of the fractional parts of the
# square roots of the first 8 primes.
_H0 = (
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
)

# Round constants: first 32 bits of the fractional parts of the
# cube roots of the first 64 primes.
_K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)


def _rotr(x, n):
    """Rotate a 32-bit word right by n bits."""
    return ((x >> n) | (x << (32 - n))) & _MASK


def _compress(state, block):
    """Absorb one 64-byte block into an 8-word state; return the new state."""
    # 1. Message schedule: 16 words -> 64 words
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        x = w[t - 15]
        y = w[t - 2]
        s0 = _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)
        s1 = _rotr(y, 17) ^ _rotr(y, 19) ^ (y >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & _MASK)

    # 2. 64 rounds on a copy of the state
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        big_s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = g ^ (e & (f ^ g))                 # same as (e & f) ^ (~e & g)
        t1 = (h + big_s1 + ch + _K[t] + w[t]) & _MASK
        big_s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (big_s0 + maj) & _MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _MASK, c, b, a, (t1 + t2) & _MASK

    # 3. Feed-forward: add the result into the old state
    return tuple((s + v) & _MASK for s, v in zip(state, (a, b, c, d, e, f, g, h)))


class SHA256:
    digest_size = 32
    block_size = 64
    name = "sha256"

    def __init__(self, data=b""):
        self._state = _H0
        self._buffer = b""      # leftover bytes (< 64) not yet compressed
        self._length = 0        # total bytes absorbed so far
        self.update(data)

    def update(self, data):
        data = to_bytes(data)
        self._length += len(data)
        buf = self._buffer + data
        full = len(buf) - (len(buf) % 64)
        state = self._state
        for i in range(0, full, 64):
            state = _compress(state, buf[i:i + 64])
        self._state = state
        self._buffer = buf[full:]

    def digest(self):
        """Return the 32-byte digest. Does not change this object."""
        zeros = (55 - self._length) % 64
        tail = (self._buffer + b"\x80" + b"\x00" * zeros
                + struct.pack(">Q", (self._length * 8) & 0xFFFFFFFFFFFFFFFF))
        state = self._state
        for i in range(0, len(tail), 64):
            state = _compress(state, tail[i:i + 64])
        return struct.pack(">8I", *state)

    def hexdigest(self):
        return self.digest().hex()

    def copy(self):
        """Return an independent clone (same state, buffer and length)."""
        other = SHA256.__new__(SHA256)
        other._state = self._state
        other._buffer = self._buffer
        other._length = self._length
        return other


def sha256(data=b""):
    """One-shot helper: return the 32-byte SHA-256 digest of `data`."""
    return SHA256(data).digest()
