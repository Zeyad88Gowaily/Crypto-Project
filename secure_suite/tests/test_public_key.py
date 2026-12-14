"""Unit tests for RSA key generation, key wrapping, and signatures."""

import hashlib
import unittest
from math import gcd
from unittest.mock import patch

from Crypto.PublicKey import RSA

from secure_suite.public_key import (
    _is_probable_prime,
    generate_keypair,
    sign,
    unwrap_key,
    verify,
    wrap_key,
)


class _TestHash:
    digest_size = 32

    def __init__(self, data: bytes = b""):
        self._hash = hashlib.sha256(data)

    def update(self, data: bytes) -> None:
        self._hash.update(data)

    def digest(self) -> bytes:
        return self._hash.digest()


def _new_test_hash(data: bytes = b"") -> _TestHash:
    return _TestHash(data)


class TestPublicKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = generate_keypair()

    def test_miller_rabin_primality(self):
        for prime in (2, 3, 53, 97, 104729):
            with self.subTest(candidate=prime):
                self.assertTrue(_is_probable_prime(prime))

        for composite in (0, 1, 4, 97 * 101, 3215031751):
            with self.subTest(candidate=composite):
                self.assertFalse(_is_probable_prime(composite))

    def test_generate_rsa_2048_keypair(self):
        self.assertIsInstance(self.private_key, RSA.RsaKey)
        self.assertIsInstance(self.public_key, RSA.RsaKey)
        self.assertTrue(self.private_key.has_private())
        self.assertFalse(self.public_key.has_private())
        self.assertEqual(self.private_key.size_in_bits(), 2048)
        self.assertEqual(self.public_key.e, 65537)
        totient = (self.private_key.p - 1) * (self.private_key.q - 1)
        self.assertLess(self.public_key.e, totient)
        self.assertEqual(gcd(self.public_key.e, totient), 1)

    def test_wrap_and_unwrap_session_key(self):
        session_key = bytes(range(32))

        with patch(
            "secure_suite.public_key._new_sha256", side_effect=_new_test_hash
        ):
            wrapped = wrap_key(self.public_key, session_key)
            unwrapped = unwrap_key(self.private_key, wrapped)

        self.assertNotEqual(wrapped, session_key)
        self.assertEqual(unwrapped, session_key)

    def test_sign_and_verify_message(self):
        message = b"RSA-PSS signs this message."
        with patch(
            "secure_suite.public_key._new_sha256", side_effect=_new_test_hash
        ):
            signature = sign(self.private_key, message)
            valid_signature = verify(self.public_key, message, signature)
            changed_message = verify(
                self.public_key, message + b" altered", signature
            )
            invalid_signature = verify(
                self.public_key, message, b"not a signature"
            )

        self.assertTrue(valid_signature)
        self.assertFalse(changed_message)
        self.assertFalse(invalid_signature)

    def test_reject_unsupported_key_type(self):
        with self.assertRaises(ValueError):
            generate_keypair("ECC")


if __name__ == "__main__":
    unittest.main()
