"""Unit tests for pure-Python RSA key generation, RSA-OAEP key wrapping, and RSA-PSS signatures."""

import hashlib
import unittest
from math import gcd
from unittest.mock import patch

from secure_suite.public_key import (
    _is_probable_prime,
    _parse_private_key,
    _parse_public_key,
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

    def test_generate_rsa_2048_keypair_as_bytes(self):
        self.assertIsInstance(self.private_key, bytes)
        self.assertIsInstance(self.public_key, bytes)
        self.assertIsInstance(self.public_key.hex(), str)

        pub_n, pub_e = _parse_public_key(self.public_key)
        priv_n, priv_e, priv_d, p, q = _parse_private_key(self.private_key)

        self.assertEqual(pub_n, priv_n)
        self.assertEqual(pub_n.bit_length(), 2048)
        self.assertEqual(pub_e, 65537)
        self.assertEqual(priv_e, 65537)
        self.assertEqual(p * q, priv_n)

        totient = (p - 1) * (q - 1)
        self.assertLess(pub_e, totient)
        self.assertEqual(gcd(pub_e, totient), 1)
        self.assertEqual((pub_e * priv_d) % totient, 1)

    def test_wrap_and_unwrap_session_key_oaep(self):
        session_key = bytes(range(32))

        with patch(
            "secure_suite.public_key._new_sha256", side_effect=_new_test_hash
        ):
            wrapped_a = wrap_key(self.public_key, session_key)
            wrapped_b = wrap_key(self.public_key, session_key)
            unwrapped_a = unwrap_key(self.private_key, wrapped_a)
            unwrapped_b = unwrap_key(self.private_key, wrapped_b)

            self.assertNotEqual(wrapped_a, session_key)
            self.assertNotEqual(wrapped_a, wrapped_b)
            self.assertEqual(unwrapped_a, session_key)
            self.assertEqual(unwrapped_b, session_key)

            tampered = bytearray(wrapped_a)
            tampered[10] ^= 0xFF
            with self.assertRaises(ValueError):
                unwrap_key(self.private_key, bytes(tampered))

    def test_sign_and_verify_message_pss(self):
        message = b"RSA-PSS signs this message."
        with patch(
            "secure_suite.public_key._new_sha256", side_effect=_new_test_hash
        ):
            sig_a = sign(self.private_key, message)
            sig_b = sign(self.private_key, message)

            self.assertNotEqual(sig_a, sig_b)
            self.assertTrue(verify(self.public_key, message, sig_a))
            self.assertTrue(verify(self.public_key, message, sig_b))
            self.assertFalse(verify(self.public_key, message + b" altered", sig_a))

            tampered_sig = bytearray(sig_a)
            tampered_sig[20] ^= 0x01
            self.assertFalse(verify(self.public_key, message, bytes(tampered_sig)))
            self.assertFalse(verify(self.public_key, message, b"not a signature"))
            self.assertFalse(verify(b"bad-key", message, sig_a))

    def test_reject_unsupported_key_type(self):
        with self.assertRaises(ValueError):
            generate_keypair("ECC")


if __name__ == "__main__":
    unittest.main()
