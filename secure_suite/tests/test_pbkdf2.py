import hashlib
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from secure_suite.hashing.pbkdf2 import pbkdf2_hmac_sha256  # noqa: E402


def oracle(p, s, c, n):
    return hashlib.pbkdf2_hmac("sha256", p, s, c, n)


class KnownAnswers(unittest.TestCase):
    def test_rfc7914_section11_vector(self):
        want = ("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")
        self.assertEqual(pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64).hex(), want)
        self.assertEqual(oracle(b"passwd", b"salt", 1, 64).hex(), want)  # sanity of the vector


class VsHashlib(unittest.TestCase):
    def test_grid(self):
        for dklen in (1, 16, 31, 32, 33, 64, 65, 100):
            for c in (1, 2, 3, 10, 100):
                with self.subTest(dklen=dklen, c=c):
                    self.assertEqual(pbkdf2_hmac_sha256(b"password", b"salt", c, dklen),
                                     oracle(b"password", b"salt", c, dklen))

    def test_empty_password_and_salt(self):
        self.assertEqual(pbkdf2_hmac_sha256(b"", b"", 5, 40), oracle(b"", b"", 5, 40))

    def test_long_password_over_block_size(self):
        p = b"p" * 100
        self.assertEqual(pbkdf2_hmac_sha256(p, b"salt", 4, 32), oracle(p, b"salt", 4, 32))

    def test_binary_with_nulls(self):
        p, s = b"pass\x00word", b"sa\x00lt"
        self.assertEqual(pbkdf2_hmac_sha256(p, s, 50, 16), oracle(p, s, 50, 16))

    def test_random(self):
        rng = random.Random(7)
        for _ in range(30):
            p = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 90)))
            s = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 40)))
            c = rng.randint(1, 40)
            n = rng.randint(1, 80)
            self.assertEqual(pbkdf2_hmac_sha256(p, s, c, n), oracle(p, s, c, n))


class Behaviour(unittest.TestCase):
    def test_default_dklen_is_32(self):
        self.assertEqual(len(pbkdf2_hmac_sha256(b"p", b"s", 2)), 32)

    def test_truncation_is_prefix(self):
        full = pbkdf2_hmac_sha256(b"p", b"s", 7, 64)
        self.assertEqual(pbkdf2_hmac_sha256(b"p", b"s", 7, 16), full[:16])
        self.assertEqual(pbkdf2_hmac_sha256(b"p", b"s", 7, 32), full[:32])

    def test_inputs_change_output(self):
        base = pbkdf2_hmac_sha256(b"p", b"s", 5)
        self.assertNotEqual(base, pbkdf2_hmac_sha256(b"q", b"s", 5))
        self.assertNotEqual(base, pbkdf2_hmac_sha256(b"p", b"t", 5))
        self.assertNotEqual(base, pbkdf2_hmac_sha256(b"p", b"s", 6))

    def test_str_is_utf8(self):
        self.assertEqual(pbkdf2_hmac_sha256("p\u00e4ss", "s\u00e4lt", 3),
                         pbkdf2_hmac_sha256("p\u00e4ss".encode(), "s\u00e4lt".encode(), 3))

    def test_bytes_like(self):
        self.assertEqual(pbkdf2_hmac_sha256(bytearray(b"p"), memoryview(b"s"), 3),
                         pbkdf2_hmac_sha256(b"p", b"s", 3))


class Validation(unittest.TestCase):
    def test_bad_values(self):
        for c in (0, -1):
            with self.assertRaises(ValueError):
                pbkdf2_hmac_sha256(b"p", b"s", c)
        for n in (0, -5, (2 ** 32 - 1) * 32 + 1):
            with self.assertRaises(ValueError):
                pbkdf2_hmac_sha256(b"p", b"s", 1, n)

    def test_bad_types(self):
        for bad in (1.5, "10", None, True):
            with self.assertRaises(TypeError):
                pbkdf2_hmac_sha256(b"p", b"s", bad)
            with self.assertRaises(TypeError):
                pbkdf2_hmac_sha256(b"p", b"s", 1, bad)
        for bad in (123, None, [1]):
            with self.assertRaises(TypeError):
                pbkdf2_hmac_sha256(bad, b"s", 1)
            with self.assertRaises(TypeError):
                pbkdf2_hmac_sha256(b"p", bad, 1)


@unittest.skipUnless(os.environ.get("RUN_SLOW"), "set RUN_SLOW=1 to run (about 25 s)")
class Slow(unittest.TestCase):
    def test_80000_iterations_vs_hashlib(self):
        self.assertEqual(pbkdf2_hmac_sha256(b"Password", b"NaCl", 80000, 64),
                         oracle(b"Password", b"NaCl", 80000, 64))


if __name__ == "__main__":
    unittest.main(verbosity=2)
