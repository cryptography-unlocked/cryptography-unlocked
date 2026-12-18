# Cryptography Unlocked — Companion Lab Code

Tested Python labs for the book **Cryptography Unlocked: Break It, Then Build It Right — A Hands-On Python Guide from Caesar Ciphers to Post-Quantum Security** by Prof Whiz.

Every chapter follows the same pattern: first break a weak design, then build the correct one with the modern Python [`cryptography`](https://cryptography.io) library. All labs run offline on your own machine, and each one comes with its expected output so you can check your results.

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![cryptography](https://img.shields.io/badge/cryptography-%E2%89%A548-green) ![PQC](https://img.shields.io/badge/post--quantum-ML--KEM%20%7C%20ML--DSA-purple)

## Quick start

```bash
git clone https://github.com/<your-account>/cryptography-unlocked-labs.git
cd cryptography-unlocked-labs
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python ch01_encoding.py
```

To run every lab in order and save the outputs to `outputs/` (macOS and Linux):

```bash
./run_all.sh
```

Compare your results with the files in `expected_outputs/`. Values that depend on randomness or your computer's speed will differ; the book points these out.

## Labs

| Chapter | File | What you do |
|---|---|---|
| 1 Why Encryption Matters | `ch01_encoding.py` | Show that encoding is not encryption; brute-force a one-byte XOR key |
| 2 Classical Ciphers | `ch02_classical.py` | Break Caesar and Vigenère automatically; exploit one-time-pad reuse |
| 3 The Mathematics | `crypto_math.py`, `ch03_math_lab.py` | Build a number-theory toolkit: gcd, inverses, Miller–Rabin, GF(2^8), elliptic curves |
| 4 Randomness and KDFs | `ch04_randomness.py` | Predict Python `random` output; fix it with `secrets` and HKDF |
| 5 Block and Stream Ciphers | `ch05_symmetric.py` | Measure the avalanche effect; encrypt files with AES-GCM and ChaCha20-Poly1305 |
| 6 Modes and AEAD | `ch06_modes.py` | Draw the ECB "penguin"; detect tampering with GCM; run a CBC padding-oracle attack |
| 7 Hashes, MACs, Passwords | `ch07_hashes.py` | Crack unsalted hashes; store passwords with Argon2id; forge a length-extension attack |
| 8 Public-Key Foundations | `ch08_public_key.py` | Toy Diffie–Hellman and RSA (and break them); RSA-OAEP and X25519 hybrid encryption |
| 9 Signatures and PKI | `ch09_signatures_pki.py` | Ed25519 signing; recover an ECDSA key from a reused nonce; build a two-level CA |
| 10 Everyday Protocols | `ch10_tls.py` | Run and inspect a local TLS 1.3 server, or any live site |
| 11 Key Management and Pitfalls | `vulnerable_app.py`, `fixed_app.py`, `ch11_lab.py` | Find and exploit four classic bugs, then verify the fixes |
| 12 Post-Quantum Migration | `ch12_pqc.py`, `ch12_cbom.py`, `sample_project/` | LWE intuition; real ML-KEM-768 and ML-DSA-65; hybrid key exchange; a CBOM scanner |
| 13 Emerging Frontiers | `ch13_frontiers.py` | A Schnorr zero-knowledge proof; Paillier homomorphic addition |
| 14 Law and Compliance | `ch14_policy_check.py` | Turn a cryptography policy into an automated check |
| Capstone | `capstone_secureshare.py` | SecureShare: hybrid X25519 + ML-KEM-768 file encryption with Ed25519 signatures |

Run the labs in chapter order: Chapter 10 uses the certificates created in Chapter 9, and Chapter 14 reads the `cbom.json` created by `ch12_cbom.py`.

## Requirements

- Python 3.10 or later (tested on 3.10 and 3.13)
- `cryptography` 48 or later (tested on 51), installed from PyPI with `pip`
- `pillow` (Chapter 6 images)

The PyPI wheels bundle a recent OpenSSL. If Chapter 7 or 12 raises `UnsupportedAlgorithm`, your `cryptography` is linked to an older system OpenSSL; reinstall it from PyPI in a virtual environment.

## Safety and ethics

Code marked **TOY** or **DELIBERATELY BROKEN** exists to show how attacks work. Never use it to protect real data. Every attack in this repository runs against code and servers on your own machine; only test systems you own or have written permission to test.

The secret in `vulnerable_app.py` is a fake value created for the lab.

## Reporting problems

Found a bug, or a lab that behaves differently on your system? Please open an issue with your operating system, Python version, `cryptography` version and the full error message.

## Licence

The code is released under the MIT License (see `LICENSE`). The book's text and figures are not covered by this licence.
