"""RSA public-key operations (US2, FR3, FR4, FR5)."""

import secrets
from math import gcd

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pss
from Crypto.PublicKey import RSA


_RSA_BITS = 2048
_PUBLIC_EXPONENT = 65537
_MILLER_RABIN_ROUNDS = 40
_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
)


class _ProjectSHA256Hash:
    digest_size = 32

    def __init__(self, data: bytes = b""):
        self._hash = _new_sha256(data)

    def update(self, data: bytes) -> None:
        self._hash.update(data)

    def digest(self) -> bytes:
        return self._hash.digest()

    def new(self, data: bytes | None = None) -> "_ProjectSHA256Hash":
        return _ProjectSHA256Hash(b"" if data is None else data)


class _ProjectSHA256:
    digest_size = 32

    @staticmethod
    def new(data: bytes | None = None) -> _ProjectSHA256Hash:
        return _ProjectSHA256Hash(b"" if data is None else data)


def _new_sha256(data: bytes = b""):
    from .sha256 import SHA256

    return SHA256(data)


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


def generate_keypair(kind: str = "RSA") -> tuple[RSA.RsaKey, RSA.RsaKey]:
    """Return an RSA-2048 (private_key, public_key) pair."""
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
        private_key = RSA.construct(
            (n, _PUBLIC_EXPONENT, private_exponent, p, q)
        )
        return private_key, private_key.public_key()


def wrap_key(public_key: RSA.RsaKey, session_key: bytes) -> bytes:
    """Wrap a session key with RSA-OAEP using the project's SHA-256."""
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=_ProjectSHA256)
    return cipher.encrypt(session_key)


def unwrap_key(private_key: RSA.RsaKey, wrapped: bytes) -> bytes:
    """Recover a session key wrapped with :func:`wrap_key`."""
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=_ProjectSHA256)
    return cipher.decrypt(wrapped)


def sign(private_key: RSA.RsaKey, message: bytes) -> bytes:
    """Sign a message with RSA-PSS and the project's SHA-256."""
    digest = _ProjectSHA256.new(message)
    return pss.new(private_key).sign(digest)


def verify(public_key: RSA.RsaKey, message: bytes, signature: bytes) -> bool:
    """Return whether an RSA-PSS signature is valid; malformed signatures fail closed."""
    if not isinstance(public_key, RSA.RsaKey):
        return False
    if not isinstance(message, bytes) or not isinstance(signature, bytes):
        return False

    try:
        pss.new(public_key).verify(_ProjectSHA256.new(message), signature)
    except (TypeError, ValueError, IndexError):
        return False
    return True
