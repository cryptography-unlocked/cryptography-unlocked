"""Chapter 12 lab, Part D: build a simple cryptographic inventory (CBOM)
and rank migration priorities."""

import csv, json, pathlib, re, shutil
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519

# pattern -> (algorithm, category, quantum status)
RULES = [
    (
        r"rsa\.generate_private_key|RS256|ECDHE-RSA|PS256",
        "RSA",
        "asymmetric",
        "vulnerable (Shor)",
    ),
    (
        r"\bec\.|ECDSA|ES256|ECDHE",
        "ECC (ECDH/ECDSA)",
        "asymmetric",
        "vulnerable (Shor)",
    ),
    (r"x25519|X25519", "X25519", "asymmetric", "vulnerable (Shor)"),
    (r"ed25519|Ed25519", "Ed25519", "asymmetric", "vulnerable (Shor)"),
    (r"mlkem|ML-KEM|MLKEM", "ML-KEM", "asymmetric", "quantum-resistant"),
    (r"mldsa|ML-DSA", "ML-DSA", "asymmetric", "quantum-resistant"),
    (r"md5", "MD5", "hash", "broken (classical)"),
    (r"sha1\b|SHA-1", "SHA-1", "hash", "broken (classical)"),
    (
        r"AESGCM|AES-?\d{3}|AES128|AES256",
        "AES",
        "symmetric",
        "OK with 256-bit keys",
    ),
]
PRIORITY = {
    "broken (classical)": 1,
    "vulnerable (Shor)": 2,
    "OK with 256-bit keys": 3,
    "quantum-resistant": 4,
}


def scan(root):
    findings = []
    for path in sorted(pathlib.Path(root).rglob("*")):
        if path.suffix in {".py", ".yaml", ".yml", ".json", ".conf"}:
            for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1
            ):
                for pattern, algo, cat, status in RULES:
                    if re.search(pattern, line):
                        findings.append(
                            {
                                "file": path.name,
                                "line": lineno,
                                "algorithm": algo,
                                "category": cat,
                                "quantum_status": status,
                            }
                        )
        elif path.suffix == ".pem":
            for cert in x509.load_pem_x509_certificates(
                path.read_bytes()
            ):
                key = cert.public_key()
                algo = (
                    "RSA-%d" % key.key_size
                    if isinstance(key, rsa.RSAPublicKey)
                    else (
                        "ECDSA " + key.curve.name
                        if isinstance(key, ec.EllipticCurvePublicKey)
                        else (
                            "Ed25519"
                            if isinstance(key, ed25519.Ed25519PublicKey)
                            else type(key).__name__
                        )
                    )
                )
                expires = cert.not_valid_after_utc.date().isoformat()
                findings.append(
                    {
                        "file": path.name,
                        "line": 0,
                        "algorithm": f"cert {algo}",
                        "category": "certificate",
                        "quantum_status": "vulnerable (Shor)",
                        "expires": expires,
                        "validity_days": (
                            cert.not_valid_after_utc
                            - cert.not_valid_before_utc
                        ).days,
                        "is_ca": cert.extensions.get_extension_for_class(
                            x509.BasicConstraints
                        ).value.ca,
                    }
                )
    return sorted(
        findings,
        key=lambda f: (
            PRIORITY[f["quantum_status"]],
            f["file"],
            f["line"],
        ),
    )


if not pathlib.Path("sample_project/server.pem").exists():
    # the certificate chain from the Chapter 9 lab
    shutil.copy("server.pem", "sample_project/server.pem")
inventory = scan("sample_project")
with open("cbom.json", "w") as f:
    json.dump(inventory, f, indent=2)
with open("cbom.csv", "w", newline="") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=[
            "file",
            "line",
            "algorithm",
            "category",
            "quantum_status",
            "expires",
            "validity_days",
            "is_ca",
        ],
    )
    writer.writeheader()
    writer.writerows(inventory)
print(f"{'prio':<5}{'file':<16}{'line':>4}  {'algorithm':<26}status")
for item in inventory:
    print(
        f"{PRIORITY[item['quantum_status']]:<5}{item['file']:<16}"
        f"{item['line']:>4}  {item['algorithm']:<26}"
        f"{item['quantum_status']}"
    )
print(f"\n{len(inventory)} findings written to cbom.json and cbom.csv")
print(f"\n{len(inventory)} findings written to cbom.json and cbom.csv")
