import hashlib
import hmac as std_hmac
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from secure_suite.hashing.hmac_sha256 import HMACSHA256, hmac_sha256  # noqa: E402

# RFC 4231 test cases for HMAC-SHA-256: (key, data, expected hex)
RFC4231 = {
    1: (b"\x0b" * 20, b"Hi There",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    2: (b"Jefe", b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    3: (b"\xaa" * 20, b"\xdd" * 50,
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    4: (bytes(range(1, 26)), b"\xcd" * 50,
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    5: (b"\x0c" * 20, b"Test With Truncation",
        "a3b6167473100ee06e0c796c2955552b"),          # truncated to 128 bits
    6: (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    7: (b"\xaa" * 131,
        b"This is a test using a larger than block-size key and a larger than "
        b"block-size data. The key needs to be hashed before being used by the "
        b"HMAC algorithm.",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
}


class RFC4231Vectors(unittest.TestCase):
    def test_all_cases(self):
        for n, (key, data, want) in RFC4231.items():
            with self.subTest(case=n):
                got = hmac_sha256(key, data).hex()
                self.assertEqual(got[:len(want)], want)   # case 5: first 16 bytes only


class KeyHandling(unittest.TestCase):
    def test_key_lengths_vs_stdlib(self):
        msg = b"The quick brown fox"
        for n in (0, 1, 31, 32, 63, 64, 65, 100, 128, 200):
            key = bytes((i * 11 + 5) % 256 for i in range(n))
            self.assertEqual(hmac_sha256(key, msg),
                             std_hmac.new(key, msg, hashlib.sha256).digest(), f"key {n}")

    def test_empty_key_and_message(self):
        self.assertEqual(hmac_sha256(b"", b""),
                         std_hmac.new(b"", b"", hashlib.sha256).digest())

    def test_long_key_equals_its_hash_as_key(self):
        long_key = b"k" * 100
        self.assertEqual(hmac_sha256(long_key, b"m"),
                         hmac_sha256(hashlib.sha256(long_key).digest(), b"m"))


class Behaviour(unittest.TestCase):
    def test_tag_length(self):
        self.assertEqual(len(hmac_sha256(b"k", b"m")), 32)

    def test_changed_message_changes_tag(self):
        self.assertNotEqual(hmac_sha256(b"k", b"transfer 100"),
                            hmac_sha256(b"k", b"transfer 101"))

    def test_different_key_changes_tag(self):
        self.assertNotEqual(hmac_sha256(b"key1", b"m"), hmac_sha256(b"key2", b"m"))

    def test_str_inputs_are_utf8(self):
        self.assertEqual(hmac_sha256("kéy", "mêssage"),
                         hmac_sha256("kéy".encode(), "mêssage".encode()))

    def test_bytes_like_inputs(self):
        self.assertEqual(hmac_sha256(bytearray(b"k"), memoryview(b"m")),
                         hmac_sha256(b"k", b"m"))

    def test_wrong_types(self):
        for bad in (123, None, 1.5, [1]):
            with self.assertRaises(TypeError):
                hmac_sha256(bad, b"m")
            with self.assertRaises(TypeError):
                hmac_sha256(b"k", bad)


class StreamingClass(unittest.TestCase):
    def test_update_split_equals_one_shot(self):
        key, data = b"secret", bytes(range(200))
        want = hmac_sha256(key, data)
        for k in range(0, len(data) + 1, 7):
            h = HMACSHA256(key)
            h.update(data[:k])
            h.update(data[k:])
            self.assertEqual(h.digest(), want, f"split {k}")

    def test_digest_repeatable_and_non_destructive(self):
        h = HMACSHA256(b"k", b"abc")
        d1 = h.digest()
        self.assertEqual(h.digest(), d1)
        h.update(b"def")
        self.assertEqual(h.digest(), hmac_sha256(b"k", b"abcdef"))
        self.assertEqual(d1, hmac_sha256(b"k", b"abc"))

    def test_copy_is_independent(self):
        base = HMACSHA256(b"k")
        a = base.copy(); a.update(b"one")
        b = base.copy(); b.update(b"two")
        self.assertEqual(a.digest(), hmac_sha256(b"k", b"one"))
        self.assertEqual(b.digest(), hmac_sha256(b"k", b"two"))
        self.assertEqual(base.digest(), hmac_sha256(b"k", b""))

    def test_hexdigest(self):
        self.assertEqual(HMACSHA256(b"k", b"m").hexdigest(), hmac_sha256(b"k", b"m").hex())


class Fuzz(unittest.TestCase):
    def test_random_vs_stdlib(self):
        rng = random.Random(2026)
        for _ in range(200):
            key = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 150)))
            msg = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 400)))
            self.assertEqual(hmac_sha256(key, msg),
                             std_hmac.new(key, msg, hashlib.sha256).digest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
