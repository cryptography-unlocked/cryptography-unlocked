"""Chapter 7 lab: password storage done badly and well, HMAC, and a
length-extension attack."""

import hashlib, hmac, secrets, struct, time
from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# ---------- Part A: unsalted SHA-256 falls to a dictionary attack
# ----------
users = {
    "amal": "sunshine",
    "badr": "muscat2026",
    "chen": "dragon",
    "dana": "correct horse battery staple",
}
# BAD storage
leaked = {
    u: hashlib.sha256(p.encode()).hexdigest() for u, p in users.items()
}

wordlist = [
    "123456",
    "password",
    "dragon",
    "qwerty",
    "sunshine",
    "letmein",
    "muscat2026",
    "football",
]
t0 = time.perf_counter()
# one table cracks everyone
table = {hashlib.sha256(w.encode()).hexdigest(): w for w in wordlist}
cracked = {u: table[h] for u, h in leaked.items() if h in table}
elapsed_ms = 1e3 * (time.perf_counter() - t0)
print(
    f"Cracked {len(cracked)} of {len(users)} unsalted hashes "
    f"in {elapsed_ms:.2f} ms:"
)
for user, password in cracked.items():
    print(f"  {user:<5} -> {password}")


# ---------- Part B: salted, memory-hard Argon2id ----------
def hash_password(password: str):
    salt = secrets.token_bytes(16)  # unique per user
    # 64 MiB
    kdf = Argon2id(
        salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024
    )
    return salt, kdf.derive(password.encode())


def verify_password(password: str, salt: bytes, stored: bytes) -> bool:
    kdf = Argon2id(
        salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024
    )
    try:
        # constant-time comparison inside
        kdf.verify(password.encode(), stored)
        return True
    except InvalidKey:
        return False


t0 = time.perf_counter()
salt, stored = hash_password("sunshine")
per_guess = time.perf_counter() - t0
print(f"\nArgon2id (64 MiB, 3 passes): {per_guess*1000:.0f} ms per guess")
print("verify('sunshine') :", verify_password("sunshine", salt, stored))
print("verify('Sunshine') :", verify_password("Sunshine", salt, stored))
_, other = hash_password("sunshine")
print("same password, different salt -> different hash:", other != stored)
print(
    f"A 10-million-word dictionary: about {per_guess * 1e7 / 86400:.0f} "
    "days per user on one core"
)

# ---------- Part C: HMAC and constant-time comparison ----------
mac_key = secrets.token_bytes(32)
message = b"amount=100&to=1234"
tag = hmac.new(mac_key, message, hashlib.sha256).hexdigest()
print("\nHMAC-SHA256 tag   :", tag[:32], "...")
print(
    "valid tag accepted:",
    hmac.compare_digest(
        tag, hmac.new(mac_key, message, hashlib.sha256).hexdigest()
    ),
)

# ---------- Part D: length extension against naive SHA-256(key ||
# message) ----------
K = [
    0x428A2F98,
    0x71374491,
    0xB5C0FBCF,
    0xE9B5DBA5,
    0x3956C25B,
    0x59F111F1,
    0x923F82A4,
    0xAB1C5ED5,
    0xD807AA98,
    0x12835B01,
    0x243185BE,
    0x550C7DC3,
    0x72BE5D74,
    0x80DEB1FE,
    0x9BDC06A7,
    0xC19BF174,
    0xE49B69C1,
    0xEFBE4786,
    0x0FC19DC6,
    0x240CA1CC,
    0x2DE92C6F,
    0x4A7484AA,
    0x5CB0A9DC,
    0x76F988DA,
    0x983E5152,
    0xA831C66D,
    0xB00327C8,
    0xBF597FC7,
    0xC6E00BF3,
    0xD5A79147,
    0x06CA6351,
    0x14292967,
    0x27B70A85,
    0x2E1B2138,
    0x4D2C6DFC,
    0x53380D13,
    0x650A7354,
    0x766A0ABB,
    0x81C2C92E,
    0x92722C85,
    0xA2BFE8A1,
    0xA81A664B,
    0xC24B8B70,
    0xC76C51A3,
    0xD192E819,
    0xD6990624,
    0xF40E3585,
    0x106AA070,
    0x19A4C116,
    0x1E376C08,
    0x2748774C,
    0x34B0BCB5,
    0x391C0CB3,
    0x4ED8AA4A,
    0x5B9CCA4F,
    0x682E6FF3,
    0x748F82EE,
    0x78A5636F,
    0x84C87814,
    0x8CC70208,
    0x90BEFFFA,
    0xA4506CEB,
    0xBEF9A3F7,
    0xC67178F2,
]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def sha256_compress(state, block):
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        t1 = (
            h
            + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25))
            + ((e & f) ^ (~e & g))
            + K[i]
            + w[i]
        ) & 0xFFFFFFFF
        t2 = (
            (_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22))
            + ((a & b) ^ (a & c) ^ (b & c))
        ) & 0xFFFFFFFF
        a, b, c, d, e, f, g, h = (
            (t1 + t2) & 0xFFFFFFFF,
            a,
            b,
            c,
            (d + t1) & 0xFFFFFFFF,
            e,
            f,
            g,
        )
    return [
        (x + y) & 0xFFFFFFFF
        for x, y in zip(state, [a, b, c, d, e, f, g, h])
    ]


def md_padding(length):
    return (
        b"\x80"
        + b"\x00" * ((55 - length) % 64)
        + struct.pack(">Q", 8 * length)
    )


def extend(known_digest_hex, original_len, extra):
    """Compute SHA-256(secret || msg || pad || extra) knowing only the
    digest and the length."""
    state = list(struct.unpack(">8I", bytes.fromhex(known_digest_hex)))
    glue = md_padding(original_len)
    total = original_len + len(glue) + len(extra)
    data = extra + md_padding(total)
    for i in range(0, len(data), 64):
        state = sha256_compress(state, data[i : i + 64])
    return glue, struct.pack(">8I", *state).hex()


secret_key = secrets.token_bytes(16)  # unknown to the attacker
msg = b"user=amal&role=student"
naive_tag = hashlib.sha256(
    secret_key + msg
).hexdigest()  # BAD MAC: hash(key || message)

glue, forged_tag = extend(
    naive_tag, len(secret_key) + len(msg), b"&role=admin"
)
forged_msg = msg + glue + b"&role=admin"
print("\nForged message ends with  :", forged_msg[-11:])
print(
    "Server accepts forgery    :",
    hashlib.sha256(secret_key + forged_msg).hexdigest() == forged_tag,
)
hmac_tag = hmac.new(secret_key, msg, hashlib.sha256).hexdigest()
# same attack
glue_h, forged_hmac = extend(
    hmac_tag, len(secret_key) + len(msg), b"&role=admin"
)
forged_msg_h = msg + glue_h + b"&role=admin"
print(
    "Same trick against HMAC   :",
    hmac.compare_digest(
        hmac.new(secret_key, forged_msg_h, hashlib.sha256).hexdigest(),
        forged_hmac,
    ),
)
