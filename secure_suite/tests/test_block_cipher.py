"""Unit and integration tests for the pure-Python AES-256 + CTR block cipher module."""

import queue
import secrets
import types
import unittest

from secure_suite import block_cipher, hashing, public_key
from secure_suite.block_cipher.aes_core import AESBlockCipher
from secure_suite.block_cipher.aes_modes import _ctr_crypt, aes_decrypt, aes_encrypt
from secure_suite.block_cipher import EncryptionWorker, decrypt, encrypt
from secure_suite.config import SuiteConfig
from secure_suite.network.pipeline import ReceivePipeline, SendPipeline


class TestAES256Core(unittest.TestCase):
    def test_key_expansion_fips197_appendix_a3(self):
        key = bytes.fromhex(
            "603deb1015ca71be2b73aef0857d7781"
            "1f352c073b6108d72d9810a30914dff4"
        )
        expected_words = [
            0x603DEB10, 0x15CA71BE, 0x2B73AEF0, 0x857D7781,
            0x1F352C07, 0x3B6108D7, 0x2D9810A3, 0x0914DFF4,
            0x9BA35411, 0x8E6925AF, 0xA51A8B5F, 0x2067FCDE,
            0xA8B09C1A, 0x93D194CD, 0xBE49846E, 0xB75D5B9A,
            0xD59AECB8, 0x5BF3C917, 0xFEE94248, 0xDE8EBE96,
            0xB5A9328A, 0x2678A647, 0x98312229, 0x2F6C79B3,
            0x812C81AD, 0xDADF48BA, 0x24360AF2, 0xFAB8B464,
            0x98C5BFC9, 0xBEBD198E, 0x268C3BA7, 0x09E04214,
            0x68007BAC, 0xB2DF3316, 0x96E939E4, 0x6C518D80,
            0xC814E204, 0x76A9FB8A, 0x5025C02D, 0x59C58239,
            0xDE136967, 0x6CCC5A71, 0xFA256395, 0x9674EE15,
            0x5886CA5D, 0x2E2F31D7, 0x7E0AF1FA, 0x27CF73C3,
            0x749C47AB, 0x18501DDA, 0xE2757E4F, 0x7401905A,
            0xCAFAAAE3, 0xE4D59B34, 0x9ADF6ACE, 0xBD10190D,
            0xFE4890D1, 0xE6188D0B, 0x046DF344, 0x706C631E,
        ]

        cipher = AESBlockCipher(key)
        self.assertEqual(len(cipher._round_keys), 15)

        actual_words = []
        for rk in cipher._round_keys:
            self.assertEqual(len(rk), 16)
            for c in range(4):
                actual_words.append(
                    (rk[4 * c] << 24)
                    | (rk[4 * c + 1] << 16)
                    | (rk[4 * c + 2] << 8)
                    | rk[4 * c + 3]
                )

        self.assertEqual(actual_words, expected_words)

    def test_encrypt_block_fips197_appendix_c3(self):
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f"
        )
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

        self.assertEqual(AESBlockCipher(key).encrypt_block(plaintext), expected)

    def test_invalid_key_and_block_validation(self):
        for bad_len in (0, 1, 15, 16, 24, 31, 33):
            with self.assertRaises(ValueError):
                AESBlockCipher(b"\x00" * bad_len)
        with self.assertRaises(TypeError):
            AESBlockCipher("00" * 32)

        cipher = AESBlockCipher(b"\x00" * 32)
        for bad_len in (0, 1, 15, 17, 32):
            with self.assertRaises(ValueError):
                cipher.encrypt_block(b"\x00" * bad_len)
        with self.assertRaises(TypeError):
            cipher.encrypt_block("00" * 16)


class TestAES256CTR(unittest.TestCase):
    def test_nist_sp800_38a_f5_5(self):
        key = bytes.fromhex(
            "603deb1015ca71be2b73aef0857d7781"
            "1f352c073b6108d72d9810a30914dff4"
        )
        init_counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        plaintext = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710"
        )
        expected_ct = bytes.fromhex(
            "601ec313775789a5b7a7f504bbf3d228"
            "f443e3ca4d62b59aca84e990cacaf5c5"
            "2b0930daa23de94ce87017ba2d84988d"
            "dfc9c58db67aada613c2dd08457941a6"
        )

        self.assertEqual(_ctr_crypt(key, init_counter, plaintext), expected_ct)
        self.assertEqual(aes_decrypt(key, init_counter, expected_ct), plaintext)

    def test_arbitrary_lengths_roundtrip_and_unique_nonces(self):
        key = secrets.token_bytes(32)
        for length in (0, 1, 15, 16, 17, 31, 32, 1024):
            pt = secrets.token_bytes(length)
            nonce, ct = aes_encrypt(key, pt)
            self.assertEqual(len(nonce), 16)
            self.assertEqual(len(ct), length)
            self.assertEqual(aes_decrypt(key, nonce, ct), pt)

        results = [aes_encrypt(key, b"same plaintext") for _ in range(30)]
        self.assertEqual(len({n for n, _ in results}), 30)
        self.assertEqual(len({c for _, c in results}), 30)

    def test_counter_wraparound(self):
        key = secrets.token_bytes(32)
        nonce = bytes.fromhex("fffffffffffffffffffffffffffffffe")
        pt = secrets.token_bytes(64)
        ct = _ctr_crypt(key, nonce, pt)
        self.assertEqual(aes_decrypt(key, nonce, ct), pt)


class TestBlockCipherWrapperAndWorker(unittest.TestCase):
    def test_authenticated_encrypt_decrypt_and_tamper_detection(self):
        key = secrets.token_bytes(32)
        aad = b"header:seq=7"
        pt = b"Confidential CSE461 payload"

        blob = encrypt(key, pt, aad=aad)
        self.assertEqual(decrypt(key, blob, aad=aad), pt)

        # Wrong AAD fails authentication
        with self.assertRaises(ValueError):
            decrypt(key, blob, aad=b"header:seq=8")

        # Wrong key fails authentication
        with self.assertRaises(ValueError):
            decrypt(secrets.token_bytes(32), blob, aad=aad)

        # Flipping a ciphertext byte fails authentication before decryption
        tampered = bytearray(blob)
        tampered[20] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt(key, bytes(tampered), aad=aad)

    def test_encryption_worker_standalone_and_distinct_nonces(self):
        key = secrets.token_bytes(32)
        in_q = queue.Queue()
        out_q = queue.Queue()

        worker = EncryptionWorker(in_q, out_q, key=key)
        worker.start()

        messages = [b"msg1", b"msg1", b"longer message spanning multiple blocks!"]
        for m in messages:
            in_q.put(m)
        in_q.put(None)

        in_q.join()
        worker.join(timeout=2.0)
        self.assertFalse(worker.is_alive())

        blobs = [out_q.get(timeout=1.0) for _ in messages]
        self.assertIsNone(out_q.get(timeout=1.0))

        # Identical first two messages must produce distinct nonces/blobs
        self.assertNotEqual(blobs[0], blobs[1])
        for expected_msg, blob in zip(messages, blobs):
            self.assertEqual(decrypt(key, blob), expected_msg)

    def test_encryption_worker_with_aad_tuple(self):
        key = secrets.token_bytes(32)
        in_q = queue.Queue()
        out_q = queue.Queue()

        worker = EncryptionWorker(in_q, out_q, key=key)
        worker.start()

        aad = b"meta:seq=1"
        msg = b"Authenticated payload"
        in_q.put((msg, aad))
        in_q.put(None)

        in_q.join()
        worker.join(timeout=2.0)
        self.assertFalse(worker.is_alive())

        blob = out_q.get(timeout=1.0)
        self.assertIsNone(out_q.get(timeout=1.0))
        self.assertEqual(decrypt(key, blob, aad=aad), msg)
        with self.assertRaises(ValueError):
            decrypt(key, blob, aad=b"meta:seq=2")

    def test_pipeline_integration_with_real_block_cipher(self):
        hybrid_crypto = types.SimpleNamespace(
            digest=hashing.digest,
            verify_digest=hashing.verify_digest,
            sign=public_key.sign,
            verify=public_key.verify,
            encrypt=block_cipher.encrypt,
            decrypt=block_cipher.decrypt,
        )
        cfg = SuiteConfig()
        priv, pub = public_key.generate_keypair("RSA")
        enc_key = secrets.token_bytes(32)

        sender = SendPipeline(
            cfg,
            {"enc_key": enc_key, "sign_private_key": priv, "authenticated_users": {"alice"}},
            crypto=hybrid_crypto,
        )
        receiver = ReceivePipeline(
            cfg,
            {"enc_key": enc_key, "verify_public_key": pub},
            crypto=hybrid_crypto,
        )
        try:
            sender.submit("alice", b"End-to-end AES-256-CTR pipeline test!")
            frame = sender.get()
            receiver.submit(frame)
            self.assertEqual(receiver.get(), b"End-to-end AES-256-CTR pipeline test!")
        finally:
            sender.shutdown()
            receiver.shutdown()


if __name__ == "__main__":
    unittest.main()
