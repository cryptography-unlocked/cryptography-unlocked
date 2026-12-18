"""Chapter 1 lab: Encoding is not encryption."""

import base64

secret = "Meet at the library at 9"
data = secret.encode("utf-8")

print("ASCII codes :", list(data[:8]), "...")
print("Binary      :", " ".join(f"{b:08b}" for b in data[:3]), "...")
print("Hex         :", data.hex())
b64 = base64.b64encode(data).decode()
print("Base64      :", b64)

# Anyone can reverse an encoding -- no key is involved
print("Decoded     :", base64.b64decode(b64).decode())

# TOY -- never use for real data: a single-byte XOR "mask" is a keyed
# transformation
key = 0x5A
masked = bytes(b ^ key for b in data)
print("XOR-masked  :", masked.hex())
print("Unmasked    :", bytes(b ^ key for b in masked).decode())

# ...but a 1-byte key has only 256 possibilities, so brute force is
# instant
for k in range(256):
    guess = bytes(b ^ k for b in masked)
    if guess.isascii() and b"library" in guess:
        print(f"Brute force : key=0x{k:02X} -> {guess.decode()}")
        break
