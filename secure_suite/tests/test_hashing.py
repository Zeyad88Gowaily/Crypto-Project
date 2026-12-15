"""Unit tests for the hashing adapter interface (digest, hmac_tag, verify_digest, pbkdf2_key)."""

import hashlib
import hmac
import unittest
import warnings

from secure_suite.hashing import digest, hmac_tag, pbkdf2_key, verify_digest


class TestHashing(unittest.TestCase):
    def test_digest_sha256_matches_hashlib(self):
        msg = b"CSE461 hashing interface check"
        self.assertEqual(digest(msg), hashlib.sha256(msg).digest())
        self.assertEqual(digest(msg, algo="SHA-256"), hashlib.sha256(msg).digest())

    def test_digest_md5_emits_warning(self):
        msg = b"legacy check"
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            got = digest(msg, algo="MD5")
        self.assertEqual(got, hashlib.md5(msg).digest())
        self.assertTrue(any("MD5" in str(w.message) for w in caught))

    def test_digest_rejects_unknown_algo(self):
        with self.assertRaises(ValueError):
            digest(b"abc", algo="SHA-1")

    def test_hmac_tag_and_verify_digest(self):
        key = b"secret-mac-key"
        data = b"authenticated message"
        expected_tag = hmac.new(key, data, hashlib.sha256).digest()
        self.assertEqual(hmac_tag(key, data), expected_tag)

        d = digest(data)
        self.assertTrue(verify_digest(data, d))
        self.assertFalse(verify_digest(b"tampered", d))

    def test_pbkdf2_key_bridge(self):
        got = pbkdf2_key(b"password", b"salt", key_length=32, iterations=10)
        want = hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 10, dklen=32)
        self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
