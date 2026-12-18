"""Chapter 14 lab: turn a written cryptography policy into an automatic
check.
Reads the inventory (cbom.json) produced in Chapter 12 and reports policy
violations.
"""

import json, datetime

POLICY = {
    "approved": {"AES", "ML-KEM", "ML-DSA"},
    # allowed until the migration deadline
    "transitional": {
        "X25519",
        "Ed25519",
        "ECC (ECDH/ECDSA)",
        "RSA",
    },
    "prohibited": {"MD5", "SHA-1"},
    # organisation's own target date
    "migration_deadline": datetime.date(2030, 12, 31),
}


def classify(algorithm):
    if algorithm in POLICY["prohibited"]:
        return "VIOLATION", "prohibited - replace now"
    if algorithm in POLICY["approved"]:
        return "OK", "approved"
    transitional = algorithm in POLICY["transitional"]
    if transitional or algorithm.startswith("cert "):
        return (
            "PLAN",
            f"migrate by {POLICY['migration_deadline']}",
        )
    return "REVIEW", "not covered by policy"


with open("cbom.json") as f:
    inventory = json.load(f)

counts = {}
for item in inventory:
    verdict, reason = classify(item["algorithm"])
    counts[verdict] = counts.get(verdict, 0) + 1
    where = f"{item['file']}:{item['line']}"
    print(f"{verdict:<10}{where:<19}{item['algorithm']:<21}{reason}")
print("\nSummary:", counts)
