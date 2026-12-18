"""Chapter 11 lab: exploit each bug in vulnerable_app.py, then confirm the
fix."""

import re, time, statistics
import vulnerable_app as bad
import fixed_app as good

# BUG 1: the session key depends only on the current second -> brute-force
# the timestamp
issued_at = int(time.time())
victim_key = bad.make_session_key()
for guess in range(
    issued_at - 3600, issued_at + 5
):  # try every second in the last hour
    bad.random.seed(guess)
    if bytes(bad.random.getrandbits(8) for _ in range(16)) == victim_key:
        print(f"BUG 1  key recovered by trying timestamps (seed={guess})")
        break

# BUG 2: a reused GCM nonce reuses the keystream -> XOR of ciphertexts =
# XOR of plaintexts
key = good.make_session_key()
known = b"Status report: all systems normal."
secret = b"New vault code is 4417-2093-8851.  "
c1, c2 = bad.encrypt_message(key, known), bad.encrypt_message(key, secret)
# attacker knows one plaintext
leak = bytes(a ^ b ^ k for a, b, k in zip(c1, c2, known))
print("BUG 2  second message recovered:", leak.decode())
f1, f2 = good.encrypt_message(key, known), good.encrypt_message(
    key, secret
)
print(
    "       fixed: nonces differ ->",
    f1[:12] != f2[:12],
    "| decrypts:",
    good.decrypt_message(key, f2)[:18].decode(),
)

# BUG 3: early-exit comparison. Python hides most of the effect, so we
# amplify it by
# comparing a long token many times. A real attacker would use many more
# samples.
expected = "A" * 200_000


def median_time(fn, guess, n=400):
    samples = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        fn(guess, expected)
        samples.append(time.perf_counter_ns() - t0)
    return statistics.median(samples)


wrong_first = "B" + "A" * 199_999
wrong_last = "A" * 199_999 + "B"
for label, fn in (
    ("'=='           ", bad.check_token),
    ("compare_digest", good.check_token),
):
    early, late = median_time(fn, wrong_first), median_time(
        fn, wrong_last
    )
    print(
        f"BUG 3 {label:<14}: first {early/1000:6.1f} us | "
        f"last {late/1000:6.1f} us | ratio {late/early:5.1f}"
    )
print(
    "       '==' takes longer the more of the guess is correct;\n"
    "       compare_digest does not."
)

# BUG 4: secrets in source code are found by simple scanners (and by
# attackers)
with open("vulnerable_app.py") as f:
    source = f.read()
hits = re.findall(
    r"(?:secret|key|token)\w*\s*=\s*[\"']([A-Za-z0-9_\-]{16,})[\"']",
    source,
    re.I,
)
print("BUG 4  hard-coded secret found by a regex scan:")
print("      ", hits)
