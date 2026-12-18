"""vulnerable_app.py -- DELIBERATELY BROKEN code for the Chapter 11 'Spot
the Vulnerable Crypto' lab.
Every function here contains a classic mistake. Do not copy any of it."""

import random, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# BUG 4: secret hard-coded in source
API_SECRET = "booklab_demo_7f3c9a1e5b2d4f60a8c1"


def make_session_key() -> bytes:
    # BUG 1: predictable seed, non-crypto RNG
    random.seed(int(time.time()))
    return bytes(random.getrandbits(8) for _ in range(16))


STATIC_NONCE = b"\x00" * 12  # BUG 2: the same nonce for every message


def encrypt_message(key: bytes, msg: bytes) -> bytes:
    return AESGCM(key).encrypt(STATIC_NONCE, msg, None)


def check_token(supplied: str, expected: str) -> bool:
    # BUG 3: early-exit comparison leaks timing
    return supplied == expected
