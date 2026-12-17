"""Unit tests for SendPipeline and ReceivePipeline (using real pure-Python crypto)."""

import json
import unittest

from secure_suite import crypto_provider as crypto
from secure_suite.config import SuiteConfig
from secure_suite.network.pipeline import ReceivePipeline, SendPipeline


class TestPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = crypto.generate_keypair("RSA")

    def setUp(self):
        self.cfg = SuiteConfig()
        enc_key = crypto.new_session_key(32)
        self.send_keys = {
            "enc_key": enc_key,
            "sign_private_key": self.priv,
            "authenticated_users": {"zeyad", "youssef"},
        }
        self.recv_keys = {
            "enc_key": enc_key,
            "verify_public_key": self.pub,
        }
        self.sender = SendPipeline(self.cfg, self.send_keys, crypto=crypto)
        self.receiver = ReceivePipeline(self.cfg, self.recv_keys, crypto=crypto)

    def tearDown(self):
        self.sender.shutdown()
        self.receiver.shutdown()

    def test_roundtrip_send_and_receive(self):
        self.sender.submit("zeyad", b"Hello from pipeline!")
        frame = self.sender.get()
        self.receiver.submit(frame)
        self.assertEqual(self.receiver.get(), b"Hello from pipeline!")

    def test_rejects_unauthenticated_user(self):
        with self.assertRaises(PermissionError):
            self.sender.submit("intruder", b"Unauthorized message")

    def test_tampered_signature_raises_value_error(self):
        self.sender.submit("zeyad", b"Integrity matters")
        frame = self.sender.get()
        parsed = json.loads(frame.decode("utf-8"))
        # Corrupt 1 byte of the signature
        bad_sig = bytearray(bytes.fromhex(parsed["sig"]))
        bad_sig[0] ^= 0xFF
        parsed["sig"] = bad_sig.hex()

        self.receiver.submit(json.dumps(parsed).encode("utf-8"))
        with self.assertRaises(ValueError):
            self.receiver.get()


if __name__ == "__main__":
    unittest.main()
