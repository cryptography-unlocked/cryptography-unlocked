from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def session():
    return x25519.X25519PrivateKey.generate(), AESGCM.generate_key(
        bit_length=256
    )
