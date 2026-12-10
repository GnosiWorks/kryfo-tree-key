# SPDX-License-Identifier: AGPL-3.0-only
# ml-dsa-65 public keys from 32 B seeds through the openssl 3.5 cli (genpkey hexseed, raw key from the spki).
# usage: openssl_path.py seeds.json out.json ; temp files in $MD_TMP
import json, os, subprocess, sys, hashlib
T = os.environ["MD_TMP"]
d = json.load(open(sys.argv[1]))
ver = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
out = {"impl": "openssl", "version": ver, "keys": []}
for r in d["seeds"]:
    pem, der = os.path.join(T, "k.pem"), os.path.join(T, "k.pub")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:" + r["q_k"], "-out", pem], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER", "-out", der], check=True, capture_output=True)
    spki = open(der, "rb").read()
    pk = spki[-1952:]
    # spki header for ml-dsa-65: 30 82 07 b2 30 0b 06 09 60 86 48 01 65 03 04 03 12 03 82 07 a1 00
    assert spki[:-1952] == bytes.fromhex("308207b2300b0609608648016503040312038207a100"), spki[:24].hex()
    out["keys"].append({"k": r["k"], "pk": pk.hex()})
json.dump(out, open(sys.argv[2], "w"), indent=1)
