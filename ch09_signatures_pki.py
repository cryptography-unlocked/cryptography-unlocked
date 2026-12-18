"""Chapter 9 lab: signing releases, the ECDSA nonce-reuse disaster, and a
two-level CA."""

import datetime, hashlib, secrets
from crypto_math import ec_mul, mod_inverse
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store

# ---------- Part A: sign and verify a software release with Ed25519
# ----------
release = b"myapp-2.4.1.tar.gz contents..." * 1000
signing_key = ed25519.Ed25519PrivateKey.generate()
signature = signing_key.sign(release)
public = signing_key.public_key()
public.verify(signature, release)  # raises if invalid
print(f"Ed25519 signature: {len(signature)} bytes, verifies OK")
tampered = bytearray(release)
tampered[100] ^= 0x01
try:
    public.verify(signature, bytes(tampered))
except InvalidSignature:
    print("One changed byte -> InvalidSignature")

# ---------- Part B (TOY ECDSA): reusing the nonce k leaks the private key
# ----------
# NIST P-256 parameters
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def toy_ecdsa_sign(priv, msg, k):
    """TOY -- the nonce k is passed in so we can misuse it on purpose."""
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    r = ec_mul(k, G, A, P)[0] % N
    s = mod_inverse(k, N) * (z + r * priv) % N
    return r, s


priv = secrets.randbelow(N - 1) + 1
k = secrets.randbelow(N - 1) + 1  # generated once... and reused (the bug)
m1, m2 = b"Transfer 10 OMR", b"Transfer 99 OMR"
r1, s1 = toy_ecdsa_sign(priv, m1, k)
r2, s2 = toy_ecdsa_sign(priv, m2, k)
z1 = int.from_bytes(hashlib.sha256(m1).digest(), "big")
z2 = int.from_bytes(hashlib.sha256(m2).digest(), "big")
print("\nSame r in both signatures:", r1 == r2)
k_rec = (z1 - z2) * mod_inverse(s1 - s2, N) % N
priv_rec = (s1 * k_rec - z1) * mod_inverse(r1, N) % N
print("Private key recovered from two signatures:", priv_rec == priv)

# ---------- Part C: build a root CA, an intermediate CA and a server
# certificate ----------
now = datetime.datetime.now(datetime.timezone.utc)


def name(cn):
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "OM"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Book Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def make_cert(
    subject_cn,
    subject_key,
    issuer_cn,
    issuer_key,
    days,
    ca,
    path_len=None,
    san=None,
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject_cn))
        .issuer_name(name(issuer_cn))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=path_len),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                subject_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_key.public_key()
            ),
            critical=False,
        )
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                False,
                False,
                False,
                False,
                False,
                True,
                True,
                False,
                False,
            ),
            critical=True,
        )
    else:
        builder = (
            builder.add_extension(
                x509.KeyUsage(
                    True,
                    False,
                    False,
                    False,
                    False,
                    False,
                    False,
                    False,
                    False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName(d) for d in san]
                ),
                critical=False,
            )
        )
    return builder.sign(issuer_key, hashes.SHA256())


root_key = ec.generate_private_key(ec.SECP384R1())
inter_key = ec.generate_private_key(ec.SECP384R1())
server_key = ec.generate_private_key(ec.SECP256R1())
root = make_cert(
    "Book Lab Root CA",
    root_key,
    "Book Lab Root CA",
    root_key,
    3650,
    True,
    1,
)
inter = make_cert(
    "Book Lab Issuing CA",
    inter_key,
    "Book Lab Root CA",
    root_key,
    1825,
    True,
    0,
)
leaf = make_cert(
    "localhost",
    server_key,
    "Book Lab Issuing CA",
    inter_key,
    47,
    False,
    san=["localhost"],
)

for label, cert in (
    ("root", root),
    ("intermediate", inter),
    ("server", leaf),
):
    print(f"{label:>12}: {cert.subject.rfc4514_string()}")
    print(f"{'':>12}  valid until {cert.not_valid_after_utc.date()}")

verifier = (
    PolicyBuilder()
    .store(Store([root]))
    .time(now)
    .build_server_verifier(x509.DNSName("localhost"))
)
chain = verifier.verify(leaf, [inter])
print(
    "Chain verified:",
    " -> ".join(
        c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        for c in chain
    ),
)

# Save for the Chapter 10 TLS lab
with open("server.pem", "wb") as f:
    f.write(
        leaf.public_bytes(serialization.Encoding.PEM)
        + inter.public_bytes(serialization.Encoding.PEM)
    )
with open("server.key", "wb") as f:
    f.write(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
with open("root.pem", "wb") as f:
    f.write(root.public_bytes(serialization.Encoding.PEM))
print("Wrote server.pem (leaf + intermediate), server.key and root.pem")
