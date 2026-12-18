"""Chapter 3 lab: exercising and benchmarking crypto_math.py."""

import time
from crypto_math import (
    gcd,
    egcd,
    mod_inverse,
    fast_mod_exp,
    is_probable_prime,
    gf256_mul,
    ec_add,
    ec_mul,
)

print("gcd(252, 198)        =", gcd(252, 198))
g, x, y = egcd(240, 46)
print(f"egcd(240, 46)        = {g} = 240*({x}) + 46*({y})")
print(
    "inverse of 17 mod 3120 =",
    mod_inverse(17, 3120),
    "(check:",
    17 * mod_inverse(17, 3120) % 3120,
    ")",
)
print(
    "7^560 mod 561        =",
    fast_mod_exp(7, 560, 561),
    "(561 is a Carmichael number)",
)
print("561 prime?           =", is_probable_prime(561))
print("2^127 - 1 prime?     =", is_probable_prime(2**127 - 1))

# Fermat's little theorem: a^(p-1) = 1 mod p for prime p not dividing a
p = 1_000_000_007
print("3^(p-1) mod p        =", fast_mod_exp(3, p - 1, p))

# XOR properties
a, k = 0b10110010, 0b01101100
print("a ^ k ^ k == a       =", (a ^ k ^ k) == a)

# GF(2^8): the AES MixColumns example {57} x {83} = {C1}
print("GF(2^8) 0x57 * 0x83  = 0x%02X" % gf256_mul(0x57, 0x83))

# Benchmark: square-and-multiply versus naive power-then-reduce
base, exp, mod = 123456789, 200_000, 1_000_000_007
t0 = time.perf_counter()
r1 = fast_mod_exp(base, exp, mod)
t1 = time.perf_counter()
r2 = (base**exp) % mod
t2 = time.perf_counter()
print(
    f"fast_mod_exp: {1e3*(t1-t0):8.3f} ms | "
    f"naive: {1e3*(t2-t1):8.1f} ms | equal: {r1 == r2}"
)

# Elliptic curve y^2 = x^3 + 2x + 3 over GF(97)
A, PRIME = 2, 97
G = (0, 10)
assert (
    G[1] ** 2 - (G[0] ** 3 + A * G[0] + 3)
) % PRIME == 0, "G is not on the curve"
print("G + G                =", ec_add(G, G, A, PRIME))
print("7G                   =", ec_mul(7, G, A, PRIME))
order = next(n for n in range(1, 200) if ec_mul(n, G, A, PRIME) is None)
print("order of G           =", order)
