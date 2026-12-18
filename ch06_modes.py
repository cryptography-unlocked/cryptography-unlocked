"""Chapter 6 lab: the ECB 'penguin', tamper-evident AES-GCM, and a CBC
padding-oracle attack."""

import os
from PIL import Image, ImageDraw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------- Part A: ECB leaks structure ----------
# a simple logo with large flat areas
img = Image.new("RGB", (320, 200), "white")
d = ImageDraw.Draw(img)
d.ellipse((30, 30, 150, 170), fill=(20, 40, 90))
d.rectangle((180, 40, 290, 160), fill=(230, 120, 30))
d.polygon([(90, 60), (120, 140), (60, 140)], fill="white")
img.save("logo.png")

pixels = img.tobytes()  # raw RGB bytes; 320*200*3 is a multiple of 16
key = os.urandom(16)


def encrypt_raw(mode):
    # Raw modes are used ONLY to visualise their behaviour -- never for
    # real data.
    enc = Cipher(algorithms.AES(key), mode).encryptor()
    return enc.update(pixels) + enc.finalize()


Image.frombytes("RGB", img.size, encrypt_raw(modes.ECB())).save(
    "logo_ecb.png"
)
Image.frombytes(
    "RGB", img.size, encrypt_raw(modes.CBC(os.urandom(16)))
).save("logo_cbc.png")
print(
    "Wrote logo.png, logo_ecb.png (outline visible), logo_cbc.png (noise)"
)

blocks = [pixels[i : i + 16] for i in range(0, len(pixels), 16)]
ecb = encrypt_raw(modes.ECB())
ecb_blocks = [ecb[i : i + 16] for i in range(0, len(ecb), 16)]
print(
    f"Distinct plaintext blocks: {len(set(blocks))} of {len(blocks)}; "
    f"distinct ECB ciphertext blocks: {len(set(ecb_blocks))}"
)

# ---------- Part B: AES-GCM detects tampering ----------
gcm_key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)
aad = b"invoice-2026-0417"
ct = AESGCM(gcm_key).encrypt(nonce, b"Pay 100 OMR to account 1234", aad)
tampered = bytearray(ct)
tampered[4] ^= 0x01  # flip one bit
try:
    AESGCM(gcm_key).decrypt(nonce, bytes(tampered), aad)
except InvalidTag:
    print("\nGCM: one flipped bit -> InvalidTag, message rejected")
try:
    AESGCM(gcm_key).decrypt(nonce, ct, b"invoice-2026-0418")
except InvalidTag:
    print("GCM: wrong associated data -> InvalidTag, message rejected")
print(
    "GCM: untouched message ->",
    AESGCM(gcm_key).decrypt(nonce, ct, aad).decode(),
)

# ---------- Part C: padding-oracle attack on unauthenticated CBC
# ----------
server_key = os.urandom(16)


def server_encrypt(msg: bytes) -> bytes:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(server_key), modes.CBC(iv)).encryptor()
    return (
        iv
        + enc.update(padder.update(msg) + padder.finalize())
        + enc.finalize()
    )


def padding_oracle(blob: bytes) -> bool:
    """A vulnerable server that reveals only whether padding was valid."""
    iv, body = blob[:16], blob[16:]
    dec = Cipher(algorithms.AES(server_key), modes.CBC(iv)).decryptor()
    padded = dec.update(body) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        unpadder.update(padded) + unpadder.finalize()
        return True
    except ValueError:
        return False


def attack_block(prev: bytes, block: bytes) -> bytes:
    intermediate = bytearray(16)
    for pad_len in range(1, 17):
        pos = 16 - pad_len
        for guess in range(256):
            forged = bytearray(16)
            forged[pos] = guess
            for j in range(pos + 1, 16):
                forged[j] = intermediate[j] ^ pad_len
            if padding_oracle(bytes(forged) + block):
                if pad_len == 1:  # rule out an accidental longer padding
                    check = bytearray(forged)
                    check[pos - 1] ^= 1
                    if not padding_oracle(bytes(check) + block):
                        continue
                intermediate[pos] = guess ^ pad_len
                break
    return bytes(i ^ p for i, p in zip(intermediate, prev))


secret_blob = server_encrypt(b"Exam answers: 1-B, 2-D, 3-A")
chunks = [secret_blob[i : i + 16] for i in range(0, len(secret_blob), 16)]
recovered = b"".join(
    attack_block(chunks[i - 1], chunks[i]) for i in range(1, len(chunks))
)
print("\nPadding oracle recovered:", recovered[: -recovered[-1]].decode())
