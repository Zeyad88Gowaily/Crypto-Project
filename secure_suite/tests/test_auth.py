"""Unit tests for secure_suite.auth (US5, FR11, FR12, FR13)."""

import json
import os
import time
import unittest
from unittest.mock import patch

from secure_suite import auth
from secure_suite.stubs import generate_keypair, sign


class TestAuthModule(unittest.TestCase):
    def setUp(self) -> None:
        auth.reset_auth_store()

    def tearDown(self) -> None:
        auth.reset_auth_store()

    # -- Password Registration & Login (FR11, FR12) --------------------------

    def test_register_and_login_success(self) -> None:
        auth.register("alice", "CorrectHorseBatteryStaple!")
        self.assertTrue(auth.login("alice", "CorrectHorseBatteryStaple!"))
        self.assertEqual(auth.failed_attempts("alice"), 0)
        self.assertFalse(auth.is_locked_out("alice"))

    def test_plaintext_password_is_never_stored(self) -> None:
        secret = "SuperSecretPassword_2026"
        auth.register("alice", secret)
        salt, dk = auth._USERS["alice"]
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(dk), 32)
        self.assertNotIn(secret.encode("utf-8"), salt + dk)

    def test_salted_scrypt_produces_different_hashes_for_same_password(self) -> None:
        auth.register("alice", "SamePassword123")
        auth.register("bob", "SamePassword123")
        salt_a, dk_a = auth._USERS["alice"]
        salt_b, dk_b = auth._USERS["bob"]
        self.assertNotEqual(salt_a, salt_b)
        self.assertNotEqual(dk_a, dk_b)

    def test_duplicate_username_raises(self) -> None:
        auth.register("alice", "Pass1234")
        with self.assertRaises(ValueError):
            auth.register("alice", "OtherPass1234")

    def test_wrong_password_and_unknown_user_return_false_uniformly(self) -> None:
        auth.register("alice", "RightPass123")
        res_wrong_pw = auth.login("alice", "WrongPass123")
        res_unknown_user = auth.login("nobody", "WrongPass123")
        self.assertIs(res_wrong_pw, False)
        self.assertIs(res_unknown_user, False)

    def test_lockout_after_five_failed_attempts(self) -> None:
        auth.register("alice", "RightPass123")

        for attempt in range(1, 5):
            self.assertFalse(auth.login("alice", "BadPass"))
            self.assertEqual(auth.failed_attempts("alice"), attempt)
            self.assertFalse(auth.is_locked_out("alice"))

        # 5th failed attempt triggers lockout
        self.assertFalse(auth.login("alice", "BadPass"))
        self.assertEqual(auth.failed_attempts("alice"), 5)
        self.assertTrue(auth.is_locked_out("alice"))

        # Even the correct password must fail while locked out
        self.assertFalse(auth.login("alice", "RightPass123"))

    def test_successful_login_resets_failed_attempts(self) -> None:
        auth.register("alice", "RightPass123")
        auth.login("alice", "Bad1")
        auth.login("alice", "Bad2")
        self.assertEqual(auth.failed_attempts("alice"), 2)

        self.assertTrue(auth.login("alice", "RightPass123"))
        self.assertEqual(auth.failed_attempts("alice"), 0)

    # -- Self-Signed Certificate & Challenge-Response (FR13) -----------------

    def test_make_and_verify_cert_success(self) -> None:
        priv, pub = generate_keypair("RSA")
        cert = auth.make_cert("alice", priv, pub, valid_days=7)
        challenge = os.urandom(32)
        sig = sign(priv, challenge)

        self.assertTrue(auth.verify_cert(cert, challenge, sig))

    def test_verify_cert_rejects_tampered_public_key(self) -> None:
        priv, pub = generate_keypair("RSA")
        _, attacker_pub = generate_keypair("RSA")
        cert = auth.make_cert("alice", priv, pub, valid_days=7)

        parsed = json.loads(cert.decode("utf-8"))
        parsed["body"]["public_key"] = attacker_pub.hex()
        tampered_cert = json.dumps(parsed).encode("utf-8")

        challenge = os.urandom(32)
        sig = sign(priv, challenge)
        self.assertFalse(auth.verify_cert(tampered_cert, challenge, sig))

    def test_verify_cert_rejects_tampered_name(self) -> None:
        priv, pub = generate_keypair("RSA")
        cert = auth.make_cert("alice", priv, pub, valid_days=7)

        parsed = json.loads(cert.decode("utf-8"))
        parsed["body"]["name"] = "admin"
        tampered_cert = json.dumps(parsed).encode("utf-8")

        challenge = os.urandom(32)
        sig = sign(priv, challenge)
        self.assertFalse(auth.verify_cert(tampered_cert, challenge, sig))

    def test_verify_cert_rejects_expired_certificate(self) -> None:
        priv, pub = generate_keypair("RSA")
        cert = auth.make_cert("alice", priv, pub, valid_days=1)
        challenge = os.urandom(32)
        sig = sign(priv, challenge)

        future_time = time.time() + 2 * 86400
        with patch("time.time", return_value=future_time):
            self.assertFalse(auth.verify_cert(cert, challenge, sig))

    def test_verify_cert_rejects_wrong_challenge_signature(self) -> None:
        priv, pub = generate_keypair("RSA")
        other_priv, _ = generate_keypair("RSA")
        cert = auth.make_cert("alice", priv, pub, valid_days=7)

        challenge = os.urandom(32)
        wrong_sig = sign(other_priv, challenge)
        self.assertFalse(auth.verify_cert(cert, challenge, wrong_sig))

    def test_verify_cert_rejects_malformed_bytes(self) -> None:
        self.assertFalse(auth.verify_cert(b"not-valid-json", b"chal", b"sig"))


if __name__ == "__main__":
    unittest.main()
