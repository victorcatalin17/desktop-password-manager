"""Cryptographic helpers for password hashing, key derivation, and vault encryption."""

import base64
import hashlib
import hmac
import os


def hash_master_password(master_password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Hash a master password using PBKDF2-HMAC-SHA256 and a random salt."""
    if salt is None:
        salt = os.urandom(16)
    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt,
        100_000,
    )
    return base64.b64encode(salt).decode("utf-8"), base64.b64encode(derived_key).decode("utf-8")


def verify_master_password(master_password: str, salt_b64: str, expected_hash_b64: str) -> bool:
    """Verify a master password against its stored salt and PBKDF2 hash."""
    salt = base64.b64decode(salt_b64.encode("utf-8"))
    _, computed_hash_b64 = hash_master_password(master_password, salt=salt)
    return hmac.compare_digest(computed_hash_b64, expected_hash_b64)


def derive_vault_key(master_password: str, salt_b64: str) -> bytes:
    """Derive a 32-byte encryption/MAC key from the master password and user salt."""
    salt = base64.b64decode(salt_b64.encode("utf-8"))
    return hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt,
        100_000,
        dklen=32,
    )


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic byte stream from key and nonce using SHA-256 blocks."""
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def encrypt_secret(plaintext: str, key: bytes) -> str:
    """Encrypt plaintext and attach an HMAC-SHA256 tag for integrity verification."""
    nonce = os.urandom(16)
    data = plaintext.encode("utf-8")
    ks = _keystream(key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, ks))
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    payload = nonce + tag + ciphertext
    return base64.b64encode(payload).decode("utf-8")


def decrypt_secret(token_b64: str, key: bytes) -> str:
    """Verify integrity and decrypt a stored secret token back into plaintext."""
    payload = base64.b64decode(token_b64.encode("utf-8"))
    if len(payload) < 48:
        raise ValueError("Invalid encrypted payload.")
    nonce = payload[:16]
    tag = payload[16:48]
    ciphertext = payload[48:]

    expected_tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Data integrity check failed or key is invalid.")

    ks = _keystream(key, nonce, len(ciphertext))
    plaintext_bytes = bytes(a ^ b for a, b in zip(ciphertext, ks))
    return plaintext_bytes.decode("utf-8")