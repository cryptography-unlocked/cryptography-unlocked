"""Chapter 2 lab: breaking Caesar and Vigenere, and the danger of reusing
a one-time pad.
TOY -- never use for real data."""

from collections import Counter
import secrets

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
# Relative letter frequencies of English (percent)
ENGLISH = dict(
    zip(
        ALPHA,
        [
            8.2,
            1.5,
            2.8,
            4.3,
            12.7,
            2.2,
            2.0,
            6.1,
            7.0,
            0.15,
            0.77,
            4.0,
            2.4,
            6.7,
            7.5,
            1.9,
            0.095,
            6.0,
            6.3,
            9.1,
            2.8,
            0.98,
            2.4,
            0.15,
            2.0,
            0.074,
        ],
    )
)


def clean(text):
    return "".join(c for c in text.upper() if c in ALPHA)


def caesar(text, shift):
    return "".join(
        ALPHA[(ALPHA.index(c) + shift) % 26] for c in clean(text)
    )


def chi_squared(text):
    """Lower score = closer to English letter frequencies."""
    n = len(text)
    counts = Counter(text)
    return sum(
        (counts.get(L, 0) - n * p / 100) ** 2 / (n * p / 100)
        for L, p in ENGLISH.items()
    )


def break_caesar(ciphertext):
    scored = sorted(
        (chi_squared(caesar(ciphertext, -s)), s) for s in range(26)
    )
    return scored[0][1]


def vigenere(text, key, decrypt=False):
    text, key = clean(text), clean(key)
    sign = -1 if decrypt else 1
    return "".join(
        ALPHA[
            (ALPHA.index(c) + sign * ALPHA.index(key[i % len(key)])) % 26
        ]
        for i, c in enumerate(text)
    )


def index_of_coincidence(text):
    n = len(text)
    return sum(v * (v - 1) for v in Counter(text).values()) / (
        n * (n - 1)
    )


def guess_key_length(ciphertext, max_len=12):
    """English text has IoC about 0.066; random letters about 0.038."""
    scores = []
    for L in range(1, max_len + 1):
        columns = [ciphertext[i::L] for i in range(L)]
        scores.append(
            (sum(index_of_coincidence(c) for c in columns) / L, L)
        )
    best = max(s for s, _ in scores)
    # the smallest length whose average IoC is close to the best avoids
    # picking multiples
    return min(L for s, L in scores if s > 0.9 * best)


def break_vigenere(ciphertext):
    L = guess_key_length(ciphertext)
    key = "".join(ALPHA[break_caesar(ciphertext[i::L])] for i in range(L))
    return key, vigenere(ciphertext, key, decrypt=True)


plaintext = (
    "Cryptography protects the messages we send every day. Banks, "
    "hospitals and schools rely on it to keep records private and to "
    "prove that data has not been changed. Classical ciphers failed "
    "because they preserved the patterns of the language, and a "
    "patient analyst with a frequency table could recover the key. "
    "Modern ciphers are designed so that the ciphertext looks random "
    "and reveals nothing useful about the message or the key, even to"
    " an attacker who can see a great deal of encrypted traffic."
)

# Part A: Caesar
c1 = caesar(plaintext, 7)
s = break_caesar(c1)
print("Caesar ciphertext :", c1[:40], "...")
print("Recovered shift   :", s)
print("Recovered text    :", caesar(c1, -s)[:40], "...")

# Part B: Vigenere
c2 = vigenere(plaintext, "SECRET")
print("\nVigenere ciphertext:", c2[:40], "...")
print("IoC of plaintext  : %.4f" % index_of_coincidence(clean(plaintext)))
print("IoC of ciphertext : %.4f" % index_of_coincidence(c2))
key, recovered = break_vigenere(c2)
print("Recovered key     :", key)
print("Recovered text    :", recovered[:40], "...")

# Part C: one-time pad key reuse
m1 = b"ATTACK AT DAWN TOMORROW"
m2 = b"RETREAT TO THE HILLTOPS"
pad = secrets.token_bytes(len(m1))  # a real random pad...
c_a = bytes(a ^ b for a, b in zip(m1, pad))
c_b = bytes(a ^ b for a, b in zip(m2, pad))  # ...but used twice
# = m1 XOR m2: the pad has cancelled out
xored = bytes(a ^ b for a, b in zip(c_a, c_b))
crib = b"ATTACK"
print(
    "\nc1 XOR c2 == m1 XOR m2 :",
    xored == bytes(a ^ b for a, b in zip(m1, m2)),
)
print(
    "Crib 'ATTACK' reveals  :",
    bytes(x ^ c for x, c in zip(xored, crib)).decode(),
)
