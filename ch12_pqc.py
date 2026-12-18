"""Chapter 12 lab: why noise hides a secret (LWE), real ML-KEM and ML-DSA,
and a hybrid key exchange."""

import secrets, time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
    mldsa,
    mlkem,
    rsa,
    x25519,
    padding,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------- Part A (TOY): Learning With Errors ----------
q, n, m = 97, 4, 8  # TOY sizes; ML-KEM uses n=256 polynomials, q=3329
rng = secrets.SystemRandom()
s = [rng.randrange(q) for _ in range(n)]  # the secret


def solve_mod(A, b, q):
    """Gaussian elimination mod prime q; the solution is read from the
    first n reduced rows."""
    M = [row[:] + [bi] for row, bi in zip(A, b)]
    for col in range(n):
        piv = next(r for r in range(col, len(M)) if M[r][col] % q)
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], -1, q)
        M[col] = [v * inv % q for v in M[col]]
        for r in range(len(M)):
            if r != col and M[r][col]:
                f = M[r][col]
                M[r] = [(a - f * c) % q for a, c in zip(M[r], M[col])]
    return [M[i][-1] for i in range(n)]


while True:
    A = [[rng.randrange(q) for _ in range(n)] for _ in range(m)]
    try:
        exact_b = [sum(a * x for a, x in zip(row, s)) % q for row in A]
        recovered_exact = solve_mod(A, exact_b, q)
        break
    except StopIteration:  # singular matrix: draw again
        continue
# non-zero noise on every equation
noisy_b = [(bi + rng.choice([-2, -1, 1, 2])) % q for bi in exact_b]
recovered_noisy = solve_mod(A, noisy_b, q)
print("secret s                    :", s)
print(
    "solved without noise        :",
    recovered_exact,
    "->",
    recovered_exact == s,
)
print(
    "solved WITH small noise     :",
    recovered_noisy,
    "->",
    recovered_noisy == s,
)


# ---------- Part B: real post-quantum algorithms (cryptography >= 48)
# ----------
def raw_pub(k):
    return k.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def timed(fn, reps=200):
    t0 = time.perf_counter()
    for _ in range(reps):
        out = fn()
    return out, (time.perf_counter() - t0) / reps * 1e6


print("\nKey establishment        public key  ciphertext  time (us)")
kem = mlkem.MLKEM768PrivateKey.generate()
(ss_enc, ct), t_enc = timed(lambda: kem.public_key().encapsulate())
assert kem.decapsulate(ct) == ss_enc
print(
    f"  {'ML-KEM-768 (encaps.)':<22}"
    f"{len(raw_pub(kem.public_key())):>8} B{len(ct):>10} B{t_enc:11.1f}"
)
xa, xb = (
    x25519.X25519PrivateKey.generate(),
    x25519.X25519PrivateKey.generate(),
)
_, t_x = timed(lambda: xa.exchange(xb.public_key()))
print(
    f"  {'X25519 (exchange)':<22}"
    f"{len(raw_pub(xa.public_key())):>8} B{32:>10} B{t_x:11.1f}"
)

print("\nSignatures               public key   signature  sign (us)")
msg = b"firmware-image-v7"
for label, key in (
    ("ML-DSA-65", mldsa.MLDSA65PrivateKey.generate()),
    ("Ed25519", ed25519.Ed25519PrivateKey.generate()),
):
    sig, t_sig = timed(lambda: key.sign(msg))
    key.public_key().verify(sig, msg)
    print(
        f"  {label:<22}{len(raw_pub(key.public_key())):>8} B"
        f"{len(sig):>10} B{t_sig:11.1f}"
    )
rk = rsa.generate_private_key(public_exponent=65537, key_size=3072)
sig, t_rsa = timed(
    lambda: rk.sign(
        msg,
        padding.PSS(
            padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    ),
    reps=50,
)
pub_der = rk.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
print(
    f"  {'RSA-3072 (DER key)':<22}{len(pub_der):>8} B"
    f"{len(sig):>10} B{t_rsa:11.1f}"
)

# ---------- Part C: a hybrid X25519 + ML-KEM-768 key exchange ----------
# The shared key stays secret unless BOTH X25519 and ML-KEM are broken
# (same idea as X25519MLKEM768 in TLS).
bob_x, bob_kem = (
    x25519.X25519PrivateKey.generate(),
    mlkem.MLKEM768PrivateKey.generate(),
)

alice_x = x25519.X25519PrivateKey.generate()
ss_classic = alice_x.exchange(bob_x.public_key())
ss_pq, kem_ct = bob_kem.public_key().encapsulate()
transcript = raw_pub(alice_x.public_key()) + kem_ct
alice_key = HKDF(
    hashes.SHA256(), 32, salt=None, info=b"hybrid-demo v1" + transcript
).derive(ss_pq + ss_classic)

bob_ss_classic = bob_x.exchange(alice_x.public_key())
bob_ss_pq = bob_kem.decapsulate(kem_ct)
bob_key = HKDF(
    hashes.SHA256(), 32, salt=None, info=b"hybrid-demo v1" + transcript
).derive(bob_ss_pq + bob_ss_classic)
print(
    "\nHybrid key agreed:",
    alice_key == bob_key,
    "| bytes sent by Alice:",
    len(transcript),
)
