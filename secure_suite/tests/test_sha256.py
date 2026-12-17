import hashlib
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from secure_suite.hashing.sha256 import SHA256, sha256  # noqa: E402


class KnownAnswers(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(sha256(b"").hex(),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_abc(self):
        self.assertEqual(sha256(b"abc").hex(),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_two_block_nist_vector(self):
        msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        self.assertEqual(sha256(msg).hex(),
                         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")

    def test_million_a(self):
        h = SHA256()
        chunk = b"a" * 1000
        for _ in range(1000):
            h.update(chunk)
        self.assertEqual(h.hexdigest(),
                         "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")


class Padding(unittest.TestCase):
    def test_edge_lengths_vs_hashlib(self):
        for n in list(range(0, 130)) + [191, 192, 193, 255, 256, 257]:
            data = bytes((i * 7 + 3) % 256 for i in range(n))
            self.assertEqual(sha256(data), hashlib.sha256(data).digest(), f"length {n}")


class Streaming(unittest.TestCase):
    def test_every_split_point(self):
        data = bytes(range(200))
        want = hashlib.sha256(data).digest()
        for k in range(len(data) + 1):
            h = SHA256()
            h.update(data[:k])
            h.update(data[k:])
            self.assertEqual(h.digest(), want, f"split at {k}")

    def test_byte_by_byte(self):
        data = bytes(range(150))
        h = SHA256()
        for b in data:
            h.update(bytes([b]))
        self.assertEqual(h.digest(), hashlib.sha256(data).digest())

    def test_constructor_data(self):
        self.assertEqual(SHA256(b"abc").digest(), sha256(b"abc"))

    def test_digest_is_repeatable_and_non_destructive(self):
        h = SHA256(b"hello ")
        d1 = h.digest()
        self.assertEqual(h.digest(), d1)
        h.update(b"world")
        self.assertEqual(h.digest(), hashlib.sha256(b"hello world").digest())
        self.assertEqual(d1, hashlib.sha256(b"hello ").digest())

    def test_copy_is_independent(self):
        a = SHA256(b"x" * 70)
        b = a.copy()
        b.update(b"more")
        self.assertEqual(a.digest(), hashlib.sha256(b"x" * 70).digest())
        self.assertEqual(b.digest(), hashlib.sha256(b"x" * 70 + b"more").digest())
        a.update(b"other")
        self.assertEqual(b.digest(), hashlib.sha256(b"x" * 70 + b"more").digest())


class Inputs(unittest.TestCase):
    def test_str_is_utf8(self):
        s = "FIFA 23 \u00e9\u4e2d"
        self.assertEqual(sha256(s), hashlib.sha256(s.encode("utf-8")).digest())

    def test_bytes_like(self):
        self.assertEqual(sha256(bytearray(b"abc")), sha256(b"abc"))
        self.assertEqual(sha256(memoryview(b"abc")), sha256(b"abc"))

    def test_wrong_types(self):
        for bad in (123, None, 1.5, [1, 2], ("a",)):
            with self.assertRaises(TypeError):
                sha256(bad)
            with self.assertRaises(TypeError):
                SHA256().update(bad)

    def test_attributes_and_hexdigest(self):
        h = SHA256(b"abc")
        self.assertEqual((h.digest_size, h.block_size), (32, 64))
        self.assertEqual(len(h.digest()), 32)
        self.assertEqual(len(h.hexdigest()), 64)


class Fuzz(unittest.TestCase):
    def test_random_vs_hashlib(self):
        rng = random.Random(1234)
        for _ in range(300):
            n = rng.randint(0, 1000)
            data = bytes(rng.getrandbits(8) for _ in range(n))
            self.assertEqual(sha256(data), hashlib.sha256(data).digest(), f"length {n}")

    def test_random_chunking(self):
        rng = random.Random(99)
        data = bytes(rng.getrandbits(8) for _ in range(2000))
        h = SHA256()
        pos = 0
        while pos < len(data):
            step = rng.randint(1, 150)
            h.update(data[pos:pos + step])
            pos += step
        self.assertEqual(h.digest(), hashlib.sha256(data).digest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
