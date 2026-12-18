"""Chapter 13 lab: a Schnorr zero-knowledge proof and toy Paillier
homomorphic addition.
TOY -- for learning only."""

import secrets
from crypto_math import ec_add, ec_mul, random_prime, mod_inverse, gcd

# NIST P-256 (same parameters as Chapter 9)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def neg(Pt):
    return None if Pt is None else (Pt[0], (-Pt[1]) % P)


# ---------- Part A: Schnorr identification (prove you know x with X = xG)
# ----------
x = secrets.randbelow(N - 1) + 1  # prover's secret
X = ec_mul(x, G, A, P)  # public key everyone knows


def honest_round():
    r = secrets.randbelow(N - 1) + 1
    R = ec_mul(r, G, A, P)  # 1. prover commits
    c = secrets.randbelow(N)  # 2. verifier challenges
    s = (r + c * x) % N  # 3. prover responds
    # 4. verifier checks sG = R + cX
    return ec_mul(s, G, A, P) == ec_add(R, ec_mul(c, X, A, P), A, P)


print("Honest prover, 5 rounds:", [honest_round() for _ in range(5)])


# A cheater who does NOT know x can pass only if they guess the challenge
# in advance.
def cheating_round(challenge_bits):
    guess_c = secrets.randbelow(2**challenge_bits)
    s = secrets.randbelow(N)
    # R = sG - cX for the guessed c
    R = ec_add(ec_mul(s, G, A, P), neg(ec_mul(guess_c, X, A, P)), A, P)
    # the verifier's real challenge
    c = secrets.randbelow(2**challenge_bits)
    return ec_mul(s, G, A, P) == ec_add(R, ec_mul(c, X, A, P), A, P)


trials = 400
wins = sum(cheating_round(1) for _ in range(trials))
print(f"Cheater, 1-bit challenge  : passed {wins}/{trials} (about 50%)")
print(f"Cheater, 20 rounds in a row: probability 2^-20 = {2**-20:.7f}")
print(
    f"Cheater, 256-bit challenge: passed "
    f"{sum(cheating_round(256) for _ in range(50))}/50"
)

# Zero knowledge: a transcript (R, c, s) can be simulated WITHOUT x, so it
# reveals nothing about x
c_sim, s_sim = secrets.randbelow(N), secrets.randbelow(N)
R_sim = ec_add(ec_mul(s_sim, G, A, P), neg(ec_mul(c_sim, X, A, P)), A, P)
print(
    "Simulated transcript verifies:",
    ec_mul(s_sim, G, A, P) == ec_add(R_sim, ec_mul(c_sim, X, A, P), A, P),
)


# ---------- Part B: Paillier -- add numbers while they stay encrypted
# ----------
def paillier_keygen(bits=512):
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        n = p * q
        if p != q and gcd(n, (p - 1) * (q - 1)) == 1:
            lam = (p - 1) * (q - 1)
            return n, (lam, mod_inverse(lam, n))


def encrypt(n, m):
    n2 = n * n
    while True:
        r = secrets.randbelow(n - 1) + 1
        if gcd(r, n) == 1:
            return pow(n + 1, m, n2) * pow(r, n, n2) % n2


def decrypt(n, priv, c):
    lam, mu = priv
    return (pow(c, lam, n * n) - 1) // n * mu % n


n, priv = paillier_keygen()
salaries = [1250, 980, 1430]  # OMR per month, encrypted by each employee
ciphertexts = [encrypt(n, s) for s in salaries]
encrypted_total = 1
for c in ciphertexts:
    # multiplying ciphertexts adds plaintexts
    encrypted_total = encrypted_total * c % (n * n)
print(
    "\nFirst salary, encrypted:",
    str(ciphertexts[0])[:40],
    "...",
)
print(
    "Total computed without decrypting any salary:",
    decrypt(n, priv, encrypted_total),
)
print("Check:", sum(salaries))
