#!/bin/bash
# Run every lab in book order and capture its output
set -e
cd "$(dirname "$0")"
mkdir -p outputs
cd "$(dirname "$0")"
for s in ch01_encoding ch02_classical ch03_math_lab ch04_randomness ch05_symmetric ch06_modes ch07_hashes ch08_public_key ch09_signatures_pki ch10_tls ch11_lab ch12_pqc ch12_cbom ch13_frontiers ch14_policy_check; do
  python3 $s.py > outputs/$s.txt 2>&1 || { echo "FAILED $s"; cat outputs/$s.txt; exit 1; }
  echo "ok $s"
done
echo "Draft exam paper: questions 1-10" > report.txt
{ python3 capstone_secureshare.py keygen alice; python3 capstone_secureshare.py keygen bob;
  python3 capstone_secureshare.py send alice bob report.txt; python3 capstone_secureshare.py receive bob alice report.txt.ss; } > outputs/capstone.txt
echo ok capstone
cd "$(dirname "$0")"
python3 - > outputs/capstone_tamper.txt 2>&1 <<'PY'
import subprocess
blob = bytearray(open("report.txt.ss", "rb").read())
blob[1140] ^= 0x01            # flip one bit in the encrypted body (bytes 1136-1184)
open("tampered.txt.ss", "wb").write(blob)
r = subprocess.run(["python3", "capstone_secureshare.py", "receive", "bob", "alice", "tampered.txt.ss"],
                   capture_output=True, text=True)
print("exit status:", r.returncode)
print(r.stderr.strip())
PY
echo ok capstone_tamper
