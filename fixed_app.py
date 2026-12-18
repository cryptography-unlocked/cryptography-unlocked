"""fixed_app.py -- SAFE PATTERN: the patched vulnerable_app.py."""

import hmac, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def get_api_secret() -> str:
    # FIX 4: injected at run time / from a secrets manager
    return os.environ["BOOKLAB_API_SECRET"]


def make_session_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)  # FIX 1: OS CSPRNG


def encrypt_message(key: bytes, msg: bytes) -> bytes:
    # FIX 2: fresh random nonce, stored with ciphertext
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, msg, None)


def decrypt_message(key: bytes, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


def check_token(supplied: str, expected: str) -> bool:
    # FIX 3: constant time
    return hmac.compare_digest(supplied.encode(), expected.encode())
