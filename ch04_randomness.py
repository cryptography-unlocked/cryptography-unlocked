"""Chapter 4 lab: Predict the Key.
Part A (attack): the `random` module is a Mersenne Twister. After seeing
624 consecutive
32-bit outputs, an attacker can rebuild its internal state and predict
every future value.
Part B (fix): use `secrets` for tokens and HKDF to derive separate keys
from one secret.
"""

import random
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------- Part A: a vulnerable token service (TOY -- never use `random`
# for secrets) ----------
# seeded from the OS, but still predictable afterwards
server_rng = random.Random()


def issue_token():
    return server_rng.getrandbits(32)  # e.g. a "password reset code"


# attacker requests 624 tokens for themselves
observed = [issue_token() for _ in range(624)]


def unshift_right(y, shift):
    result = y
    for _ in range(32 // shift + 1):
        result = y ^ (result >> shift)
    return result & 0xFFFFFFFF


def unshift_left(y, shift, mask):
    result = y
    for _ in range(32 // shift + 1):
        result = y ^ ((result << shift) & mask)
    return result & 0xFFFFFFFF


def untemper(y):
    """Invert the Mersenne Twister output transformation."""
    y = unshift_right(y, 18)
    y = unshift_left(y, 15, 0xEFC60000)
    y = unshift_left(y, 7, 0x9D2C5680)
    y = unshift_right(y, 11)
    return y


state = [untemper(v) for v in observed]
clone = random.Random()
# 624 = "state fully used"
clone.setstate((3, tuple(state + [624]), None))

victim_token = issue_token()  # issued to someone else
predicted = clone.getrandbits(32)
print("Victim's reset code :", victim_token)
print("Attacker's guess    :", predicted)
print("Prediction correct  :", victim_token == predicted)

# ---------- Part B: the fix ----------
print("\nsecrets.token_hex(16)     :", secrets.token_hex(16))
print("secrets.token_urlsafe(16) :", secrets.token_urlsafe(16))
print("secrets.randbelow(10**6)  : %06d" % secrets.randbelow(10**6))

master = secrets.token_bytes(32)  # one high-entropy master secret
salt = secrets.token_bytes(16)


def derive(purpose: bytes) -> bytes:
    """SAFE PATTERN: HKDF gives independent keys for each purpose."""
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=purpose
    ).derive(master)


enc_key, mac_key = derive(b"file-encryption v1"), derive(
    b"api-authentication v1"
)
print("\nencryption key :", enc_key.hex()[:32], "...")
print("MAC key        :", mac_key.hex()[:32], "...")
print("keys differ    :", enc_key != mac_key)
print("reproducible   :", derive(b"file-encryption v1") == enc_key)
