"""Chapter 5 lab: diffusion and the avalanche effect, then safe file
encryption."""

import os, time, secrets
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    ChaCha20Poly1305,
)


def bit_diff(a: bytes, b: bytes) -> float:
    return (
        100
        * sum(bin(x ^ y).count("1") for x, y in zip(a, b))
        / (8 * len(a))
    )


def flip_bit(data: bytes, i: int) -> bytes:
    out = bytearray(data)
    out[i // 8] ^= 1 << (i % 8)
    return bytes(out)


# ---------- Part A (TOY): one round of substitution + XOR has almost no
# diffusion ----------
SBOX = list(range(256))
secrets.SystemRandom().shuffle(SBOX)  # a random byte substitution


def toy_round(block: bytes, key: bytes) -> bytes:
    """TOY -- never use for real data."""
    return bytes(SBOX[b ^ k] for b, k in zip(block, key))


def aes_block(block: bytes, key: bytes) -> bytes:
    # Raw single-block AES, used here ONLY to measure diffusion of the
    # block cipher itself.
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


key = secrets.token_bytes(16)
trials, toy_total, aes_total = 200, 0.0, 0.0
for _ in range(trials):
    p = secrets.token_bytes(16)
    i = secrets.randbelow(128)
    toy_total += bit_diff(
        toy_round(p, key), toy_round(flip_bit(p, i), key)
    )
    aes_total += bit_diff(
        aes_block(p, key), aes_block(flip_bit(p, i), key)
    )
print(f"Avalanche, toy cipher : {toy_total/trials:5.1f}% of bits change")
print(
    f"Avalanche, AES-128    : {aes_total/trials:5.1f}% of bits change"
    " (ideal 50%)"
)


# ---------- Part B (SAFE PATTERN): authenticated file encryption
# ----------
def encrypt_file(path_in, path_out, key, aead_cls):
    nonce = os.urandom(12)  # 96-bit nonce, never reused with this key
    with open(path_in, "rb") as f:
        data = f.read()
    # file name bound as associated data
    ct = aead_cls(key).encrypt(nonce, data, path_in.encode())
    with open(path_out, "wb") as f:
        f.write(nonce + ct)


def decrypt_file(path_in, key, aead_cls, associated):
    with open(path_in, "rb") as f:
        blob = f.read()
    return aead_cls(key).decrypt(blob[:12], blob[12:], associated)


key256 = AESGCM.generate_key(bit_length=256)
print("\nRound trip: encrypt + decrypt, including file I/O")
for size_mb in (1, 10, 50):
    name = f"sample_{size_mb}MB.bin"
    original = os.urandom(size_mb * 1024 * 1024)
    with open(name, "wb") as f:
        f.write(original)
    row = [f"{size_mb:>3} MB"]
    for cls in (AESGCM, ChaCha20Poly1305):
        t0 = time.perf_counter()
        encrypt_file(name, name + ".enc", key256, cls)
        assert (
            decrypt_file(name + ".enc", key256, cls, name.encode())
            == original
        )
        row.append(
            f"{cls.__name__}: {(time.perf_counter() - t0) * 1000:7.1f} ms"
        )
    print(" | ".join(row))
    os.remove(name)
    os.remove(name + ".enc")
