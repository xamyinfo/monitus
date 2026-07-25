"""Hashing utilities for packages and files."""

import hashlib


def sha256_hex(data: bytes | str) -> str:
    """Compute SHA-256 hex digest."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sha1_hex(data: bytes | str) -> str:
    """Compute SHA-1 hex digest."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha1(data).hexdigest()


def md5_hex(data: bytes | str) -> str:
    """Compute MD5 hex digest (for legacy compatibility checks)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.md5(data).hexdigest()
