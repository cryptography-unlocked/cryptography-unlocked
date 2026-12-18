"""Capstone: SecureShare -- encrypt a file for a recipient and sign it.
Combines HKDF (Ch. 4), AES-GCM (Ch. 6), X25519 (Ch. 8), Ed25519 (Ch. 9)
and ML-KEM-768 (Ch. 12).
Usage:
  python capstone_secureshare.py keygen alice
  python capstone_secureshare.py keygen bob
  # writes report.pdf.ss
  python capstone_secureshare.py send alice bob report.pdf
  # writes report.pdf.out
  python capstone_secureshare.py receive bob alice report.pdf.ss
"""

import json, os, sys
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
    mlkem,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC, INFO = b"SSv1", b"SecureShare v1 hybrid X25519+MLKEM768"
RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)


def keygen(name):
    keys = {
        "x25519": x25519.X25519PrivateKey.generate(),
        "mlkem": mlkem.MLKEM768PrivateKey.generate(),
        "ed25519": ed25519.Ed25519PrivateKey.generate(),
    }
    private = {
        k: v.private_bytes(
            ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()
        ).hex()
        for k, v in keys.items()
    }
    public = {
        k: v.public_key().public_bytes(**RAW).hex()
        for k, v in keys.items()
    }
    # Create the private file readable by its owner only (POSIX; on
    # Windows rely on NTFS permissions).
    fd = os.open(
        f"{name}.private.json",
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )
    with os.fdopen(fd, "w") as f:
        # in real use: encrypt this file with a password-derived key
        json.dump(private, f)
    with open(f"{name}.public.json", "w") as f:
        json.dump(public, f)
    print(
        f"keys for {name}: {name}.public.json (share), "
        f"{name}.private.json (secret)"
    )


def load(name, kind):
    with open(f"{name}.{kind}.json") as f:
        return {k: bytes.fromhex(v) for k, v in json.load(f).items()}


def derive(ss_pq, ss_classic, header):
    return HKDF(
        hashes.SHA256(), 32, salt=None, info=INFO + header
    ).derive(ss_pq + ss_classic)


def send(sender, recipient, path):
    me, them = load(sender, "private"), load(recipient, "public")
    eph = x25519.X25519PrivateKey.generate()
    ss_classic = eph.exchange(
        x25519.X25519PublicKey.from_public_bytes(them["x25519"])
    )
    ss_pq, kem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(
        them["mlkem"]
    ).encapsulate()
    # 4 + 32 + 1088 bytes
    header = MAGIC + eph.public_key().public_bytes(**RAW) + kem_ct
    nonce = os.urandom(12)
    with open(path, "rb") as f:
        body = AESGCM(derive(ss_pq, ss_classic, header)).encrypt(
            nonce, f.read(), header
        )
    signed = header + nonce + body
    signature = ed25519.Ed25519PrivateKey.from_private_bytes(
        me["ed25519"]
    ).sign(signed)
    with open(path + ".ss", "wb") as f:
        f.write(signed + signature)
    print(f"{path} -> {path}.ss ({len(signed) + 64} bytes)")


def receive(recipient, sender, path):
    me, them = load(recipient, "private"), load(sender, "public")
    with open(path, "rb") as f:
        blob = f.read()
    # header 1124 + nonce 12 + tag 16 + signature 64 bytes at minimum
    if len(blob) < 1124 + 12 + 16 + 64:
        raise ValueError("file too short to be a SecureShare file")
    signed, signature = blob[:-64], blob[-64:]
    # raises if forged
    ed25519.Ed25519PublicKey.from_public_bytes(them["ed25519"]).verify(
        signature, signed
    )
    if signed[:4] != MAGIC:
        raise ValueError("not a SecureShare file")
    eph_pub, kem_ct = signed[4:36], signed[36:1124]
    header, nonce, body = signed[:1124], signed[1124:1136], signed[1136:]
    ss_classic = x25519.X25519PrivateKey.from_private_bytes(
        me["x25519"]
    ).exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
    # a raw ML-KEM private key is its 64-byte seed
    ss_pq = mlkem.MLKEM768PrivateKey.from_seed_bytes(
        me["mlkem"]
    ).decapsulate(kem_ct)
    plaintext = AESGCM(derive(ss_pq, ss_classic, header)).decrypt(
        nonce, body, header
    )
    out = path.removesuffix(".ss") + ".out"
    with open(out, "wb") as f:
        f.write(plaintext)
    print(f"signature OK, decrypted {len(plaintext)} bytes -> {out}")


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    try:
        {"keygen": keygen, "send": send, "receive": receive}[cmd](*args)
    except (InvalidSignature, InvalidTag, ValueError):
        sys.exit(
            "REJECTED: the file is not authentic or has been modified"
        )
