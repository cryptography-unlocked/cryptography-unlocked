"""Chapter 8 lab: toy Diffie-Hellman and RSA (and breaking them), then two
hybrid designs."""

import os, secrets
from crypto_math import (
    random_prime,
    mod_inverse,
    fast_mod_exp,
    gcd,
    ec_mul,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------- Part A (TOY): Diffie-Hellman with small numbers ----------
p, g = 23, 5
a, b = 6, 15  # Alice's and Bob's private values
A, B = pow(g, a, p), pow(g, b, p)  # exchanged in public
print("DH public values A, B :", A, B)
print("Shared secrets        :", pow(B, a, p), pow(A, b, p))

# The same exchange on the toy elliptic curve from Chapter 3
G, CURVE_A, CURVE_P = (0, 10), 2, 97
print(
    "ECDH shared points    :",
    ec_mul(a, ec_mul(b, G, CURVE_A, CURVE_P), CURVE_A, CURVE_P),
    ec_mul(b, ec_mul(a, G, CURVE_A, CURVE_P), CURVE_A, CURVE_P),
)

# ---------- Part B (TOY): textbook RSA, then break it by factoring
# ----------
p_, q_ = random_prime(20), random_prime(20)  # TOY: ~40-bit modulus
n, phi = p_ * q_, (p_ - 1) * (q_ - 1)
e = 65537
while gcd(e, phi) != 1 or p_ == q_:
    p_, q_ = random_prime(20), random_prime(20)
    n, phi = p_ * q_, (p_ - 1) * (q_ - 1)
d = mod_inverse(e, phi)
m = int.from_bytes(b"HI", "big")
c = fast_mod_exp(m, e, n)
print(f"\nToy RSA  n={n} (bits={n.bit_length()})  c={c}")
print("Decrypted:", fast_mod_exp(c, d, n).to_bytes(2, "big").decode())


def pollard_rho(n):
    if n % 2 == 0:
        return 2
    while True:
        x = y = secrets.randbelow(n - 2) + 2
        cst, f = secrets.randbelow(n - 1) + 1, 1
        while f == 1:
            x = (x * x + cst) % n
            y = (y * y + cst) % n
            y = (y * y + cst) % n
            f = gcd(abs(x - y), n)
        if f != n:
            return f


f = pollard_rho(n)
d_attacker = mod_inverse(e, (f - 1) * (n // f - 1))
print(
    "Attacker factored n:",
    f,
    "x",
    n // f,
    "-> recovers",
    fast_mod_exp(c, d_attacker, n).to_bytes(2, "big").decode(),
)

# ---------- Part C (legacy pattern): RSA-OAEP wraps a random AES key
# ----------
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
session_key = AESGCM.generate_key(bit_length=256)
oaep = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
wrapped = rsa_key.public_key().encrypt(session_key, oaep)
nonce = os.urandom(12)
body = AESGCM(session_key).encrypt(
    nonce, b"Quarterly results: confidential" * 1000, None
)
unwrapped = rsa_key.decrypt(wrapped, oaep)
print(
    f"\nRSA-OAEP: wrapped key {len(wrapped)} bytes; plaintext:\n ",
    AESGCM(unwrapped).decrypt(nonce, body, None)[:31].decode(),
)


# ---------- Part D (SAFE PATTERN): X25519 + HKDF + AES-GCM, the idea
# behind HPKE ----------
def seal(recipient_public, plaintext, info=b"book-demo v1"):
    eph = x25519.X25519PrivateKey.generate()  # fresh key per message
    shared = eph.exchange(recipient_public)
    eph_pub = eph.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    key = HKDF(hashes.SHA256(), 32, salt=eph_pub, info=info).derive(
        shared
    )
    nonce = os.urandom(12)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, plaintext, info)


def open_sealed(recipient_private, blob, info=b"book-demo v1"):
    eph_pub, nonce, ct = blob[:32], blob[32:44], blob[44:]
    shared = recipient_private.exchange(
        x25519.X25519PublicKey.from_public_bytes(eph_pub)
    )
    key = HKDF(hashes.SHA256(), 32, salt=eph_pub, info=info).derive(
        shared
    )
    return AESGCM(key).decrypt(nonce, ct, info)


bob = x25519.X25519PrivateKey.generate()
sealed = seal(bob.public_key(), b"Meet at the library at 9")
print(
    f"X25519 hybrid: overhead {len(sealed) - 24} bytes; Bob reads:",
    open_sealed(bob, sealed).decode(),
)
