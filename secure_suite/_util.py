"""Shared helpers for the hashing package."""


def to_bytes(data, name="data"):
    """Return `data` as bytes.

    str                          -> UTF-8 encoded bytes (no Unicode normalization)
    bytes / bytearray / memoryview -> bytes
    anything else                -> TypeError
    """
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be bytes or str, not {type(data).__name__}")
