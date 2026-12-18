from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import hashlib


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def legacy_checksum(data):
    return hashlib.md5(data).hexdigest()
