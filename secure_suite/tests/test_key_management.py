"""Unit tests for key_management (to be written in its phase)."""

import os
import json
import tempfile
import time
import unittest

from secure_suite.key_management import (
    KeyStore,
    derive_keys,
    generate_hmac,
    new_session_key,
    verify_hmac,
)


class TestKeyManagement(unittest.TestCase):
    def test_session_key_generation_and_lookup(self):
        store = KeyStore()
        key = new_session_key(32)
        store.add_session_key("session-1", key)

        self.assertEqual(store.get_session_key("session-1"), key)
        store.end_session("session-1")
        with self.assertRaises(KeyError):
            store.get_session_key("session-1")

    def test_session_key_expires_and_is_removed(self):
        store = KeyStore(session_ttl_seconds=0.05)
        store.add_session_key("short-session", b"session-key")

        time.sleep(0.12)

        with self.assertRaisesRegex(KeyError, "expired"):
            store.get_session_key("short-session")

    def test_rotating_session_key_replaces_key_and_resets_expiry(self):
        store = KeyStore(session_ttl_seconds=0.2)
        store.add_session_key("rotating-session", b"old-key")
        time.sleep(0.12)

        store.rotate_session_key("rotating-session", b"new-key")
        self.assertEqual(store.get_session_key("rotating-session"), b"new-key")

        time.sleep(0.12)
        self.assertEqual(store.get_session_key("rotating-session"), b"new-key")

        time.sleep(0.12)
        with self.assertRaises(KeyError):
            store.get_session_key("rotating-session")

    def test_rotation_requires_an_existing_session(self):
        store = KeyStore()
        with self.assertRaises(KeyError):
            store.rotate_session_key("unknown", b"new-key")

    def test_private_key_persists_across_store_instances(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "vault.json")
            store = KeyStore(path)
            store.save_private_key("rsa", b"private-key-data", "correct horse")
            with open(path, "r", encoding="utf-8") as handle:
                vault = json.load(handle)
            self.assertEqual(vault["keys"]["rsa"]["kdf"], "PBKDF2-HMAC-SHA256")
            with open(path, "rb") as handle:
                self.assertNotIn(b"private-key-data", handle.read())

            reopened = KeyStore(path)
            self.assertEqual(
                reopened.load_private_key("rsa", "correct horse"),
                b"private-key-data",
            )
            with self.assertRaises(ValueError):
                reopened.load_private_key("rsa", "wrong password")

    def test_modified_private_key_ciphertext_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "vault.json")
            store = KeyStore(path)
            store.save_private_key("rsa", b"private-key-data", "password")

            with open(path, "r", encoding="utf-8") as handle:
                vault = json.load(handle)
            ciphertext = bytearray.fromhex(vault["keys"]["rsa"]["ciphertext"])
            ciphertext[0] ^= 1
            vault["keys"]["rsa"]["ciphertext"] = ciphertext.hex()
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(vault, handle)

            reopened = KeyStore(path)
            with self.assertRaises(ValueError):
                reopened.load_private_key("rsa", "password")

    def test_private_key_round_trip_in_memory(self):
        store = KeyStore()
        store.save_private_key("key", b"\x01\x02\x03", "password")
        self.assertEqual(store.load_private_key("key", "password"), b"\x01\x02\x03")

    def test_hmac_generation_and_verification(self):
        key = b"mac-key"
        data = b"message"
        tag = generate_hmac(key, data)

        self.assertTrue(verify_hmac(key, data, tag))
        self.assertFalse(verify_hmac(key, b"modified", tag))

    def test_derive_keys_is_deterministic_and_distinct(self):
        first = derive_keys(b"secret", b"client", b"server")
        second = derive_keys(b"secret", b"client", b"server")

        self.assertEqual(first, second)
        self.assertNotEqual(first[0], first[1])
        self.assertEqual(len(first[0]), 32)
        self.assertEqual(len(first[1]), 32)
        self.assertNotEqual(first, derive_keys(b"secret", b"other-client", b"server"))
