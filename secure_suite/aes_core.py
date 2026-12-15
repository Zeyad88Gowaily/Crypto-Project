

# AES-256 parameters per NIST FIPS 197
BLOCK_SIZE = 16  # 128-bit block
KEY_SIZE = 32    # 256-bit key
NB = 4           # Number of columns in the State
NK = 8           # Number of 32-bit words in the cipher key (AES-256)
NR = 14          # Number of rounds (AES-256: 14 rounds -> 15 round keys)

# Precomputed FIPS 197 / GF(2^8) lookup tables
# Forward S-Box (NIST FIPS 197-upd1, Section 5.1.1, Table 4)
S_BOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

# Round constants (NIST FIPS 197-upd1, Section 5.2, Table 5)
# 1-indexed leading bytes of Rcon[j] = [rc, 0x00, 0x00, 0x00]; AES-256 uses RCON[1..7].
RCON = (
    0x00,  # unused placeholder for 1-based indexing (j = 1..10)
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
)

# GF(2^8) MixColumns multiplication lookup tables (NIST FIPS 197-upd1, Sec. 4.2 & 5.1.3)
# Modulus: m(x) = x^8 + x^4 + x^3 + x + 1 -> reduction byte 0x1B
GF_REDUCTION = 0x1B
MUL2 = tuple(
    ((b << 1) ^ (GF_REDUCTION if b & 0x80 else 0)) & 0xFF
    for b in range(256)
)
MUL3 = tuple(
    MUL2[b] ^ b
    for b in range(256)
)


class AESBlockCipher:
    """Pure-Python AES-256 forward block cipher.

    Key expansion runs once in ``__init__``. ``encrypt_block`` is stateless
    and thread-safe (no mutable state is stored on ``self``).
    """

    def __init__(self, key):
        """Initialize the cipher and expand the 256-bit key into 15 round keys.

        Args:
            key: 32-byte AES-256 key.

        Raises:
            TypeError: If ``key`` is not ``bytes`` or ``bytearray``.
            ValueError: If ``len(key) != 32``.
        """
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError(f"AES-256 key must be bytes or bytearray, got {type(key).__name__}.")
        if len(key) != KEY_SIZE:
            raise ValueError(f"AES-256 key must be {KEY_SIZE} bytes, got {len(key)}.")

        self._round_keys = self._key_expansion(bytes(key))

    @staticmethod
    def _rot_word(word):
        """Rotate a 32-bit word left by 8 bits (FIPS 197 Section 5.2)."""
        return ((word << 8) | (word >> 24)) & 0xFFFFFFFF

    @staticmethod
    def _sub_word(word):
        """Apply S-Box substitution to each byte of a 32-bit word."""
        return (
            (S_BOX[(word >> 24) & 0xFF] << 24)
            | (S_BOX[(word >> 16) & 0xFF] << 16)
            | (S_BOX[(word >> 8) & 0xFF] << 8)
            | S_BOX[word & 0xFF]
        )

    def _key_expansion(self, key):
        """Expand a 32-byte key into 15 round keys (60 32-bit words).

        Includes the extra ``SubWord(temp)`` step when ``i % NK == 4``
        as required by FIPS 197 Section 5.2 for AES-256.
        """
        total_words = NB * (NR + 1)
        w = [0] * total_words

        for i in range(NK):
            w[i] = (
                (key[4 * i] << 24)
                | (key[4 * i + 1] << 16)
                | (key[4 * i + 2] << 8)
                | key[4 * i + 3]
            )

        for i in range(NK, total_words):
            temp = w[i - 1]
            if i % NK == 0:
                temp = self._sub_word(self._rot_word(temp)) ^ (RCON[i // NK] << 24)
            elif i % NK == 4:
                temp = self._sub_word(temp)
            w[i] = w[i - NK] ^ temp

        round_keys = []
        for r in range(NR + 1):
            rk = []
            for word in w[r * NB : (r + 1) * NB]:
                rk.extend((
                    (word >> 24) & 0xFF,
                    (word >> 16) & 0xFF,
                    (word >> 8) & 0xFF,
                    word & 0xFF,
                ))
            round_keys.append(rk)

        return round_keys

    @staticmethod
    def _bytes_to_state(block):
        """Convert a 16-byte block into a 4x4 column-major state matrix."""
        return [
            [block[row + 4 * col] for col in range(NB)]
            for row in range(4)
        ]

    @staticmethod
    def _state_to_bytes(state):
        """Convert a 4x4 column-major state matrix back into 16 bytes."""
        return bytes(
            state[row][col]
            for col in range(NB)
            for row in range(4)
        )

    @staticmethod
    def _sub_bytes(state):
        """Apply the FIPS 197 forward S-Box to every byte in the state."""
        return [
            [S_BOX[byte] for byte in row]
            for row in state
        ]

    @staticmethod
    def _shift_rows(state):
        """Cyclically shift rows 0..3 left by 0, 1, 2, 3 bytes respectively."""
        return [
            state[row][row:] + state[row][:row]
            for row in range(4)
        ]

    @staticmethod
    def _mix_columns(state):
        """Multiply each column by the FIPS 197 MDS matrix over GF(2^8)."""
        mixed = [[0] * NB for _ in range(4)]
        for col in range(NB):
            s0 = state[0][col]
            s1 = state[1][col]
            s2 = state[2][col]
            s3 = state[3][col]
            mixed[0][col] = MUL2[s0] ^ MUL3[s1] ^ s2 ^ s3
            mixed[1][col] = s0 ^ MUL2[s1] ^ MUL3[s2] ^ s3
            mixed[2][col] = s0 ^ s1 ^ MUL2[s2] ^ MUL3[s3]
            mixed[3][col] = MUL3[s0] ^ s1 ^ s2 ^ MUL2[s3]
        return mixed

    @staticmethod
    def _add_round_key(state, round_key):
        """XOR the 4x4 state matrix with the 16-byte round key."""
        return [
            [state[row][col] ^ round_key[row + 4 * col] for col in range(NB)]
            for row in range(4)
        ]

    def encrypt_block(self, block):
        """Encrypt a single 16-byte block using AES-256 (14 rounds).

        Args:
            block: Exactly 16 bytes of plaintext/counter input.

        Returns:
            Exactly 16 bytes of ciphertext/keystream output.

        Raises:
            TypeError: If ``block`` is not ``bytes`` or ``bytearray``.
            ValueError: If ``len(block) != 16``.
        """
        if not isinstance(block, (bytes, bytearray)):
            raise TypeError(f"AES block must be bytes or bytearray, got {type(block).__name__}.")
        if len(block) != BLOCK_SIZE:
            raise ValueError(f"AES block must be {BLOCK_SIZE} bytes, got {len(block)}.")

        state = self._bytes_to_state(block)
        state = self._add_round_key(state, self._round_keys[0])

        for round_num in range(1, NR):
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            state = self._add_round_key(state, self._round_keys[round_num])

        state = self._sub_bytes(state)
        state = self._shift_rows(state)
        state = self._add_round_key(state, self._round_keys[NR])

        return self._state_to_bytes(state)
