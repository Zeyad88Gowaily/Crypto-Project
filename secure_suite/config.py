"""Algorithm selection and defaults (FR1, FR3, FR6, FR12, FR16).

Defaults are the secure ones. DES and MD5 require an explicit opt-in flag.
"""

from dataclasses import dataclass
import warnings

SYMMETRIC_CIPHERS = ("AES-EAX", "AES-CTR", "DES")
PUBLIC_KEY_KINDS = ("RSA", "ECC")
HASH_ALGORITHMS = ("SHA-256", "MD5")
AUTH_MODES = ("password", "certificate")

MAX_FAILED_LOGINS = 5


@dataclass
class SuiteConfig:
    """Selected algorithms for one suite instance."""

    cipher: str = "AES-EAX"
    aes_key_bits: int = 256
    public_key: str = "RSA"
    rsa_bits: int = 2048
    hash_algo: str = "SHA-256"
    auth_mode: str = "password"
    allow_weak: bool = False  # must be True to use DES or MD5


def warn_if_weak(config: SuiteConfig) -> None:
    """Show the DES/MD5 warning (FR16)."""
    weak = []
    if config.cipher == "DES":
        weak.append("DES (56-bit broken block cipher)")
    if config.hash_algo == "MD5":
        weak.append("MD5 (broken hash with practical collisions)")
    if weak:
        msg = f"WARNING: Weak/broken cryptography selected: {', '.join(weak)}."
        warnings.warn(msg, UserWarning, stacklevel=2)
        print(msg)


def validate(config: SuiteConfig) -> None:
    """Raise ValueError for unsupported choices; warn if DES or MD5 selected."""
    if config.cipher not in SYMMETRIC_CIPHERS:
        raise ValueError(f"Unsupported symmetric cipher: {config.cipher}")
    if config.public_key not in PUBLIC_KEY_KINDS:
        raise ValueError(f"Unsupported public key kind: {config.public_key}")
    if config.hash_algo not in HASH_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm: {config.hash_algo}")
    if config.auth_mode not in AUTH_MODES:
        raise ValueError(f"Unsupported auth mode: {config.auth_mode}")

    if config.cipher == "DES" or config.hash_algo == "MD5":
        if not config.allow_weak:
            raise ValueError("DES and MD5 are disabled unless allow_weak=True is explicitly set.")
        warn_if_weak(config)
