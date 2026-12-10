# SPDX-License-Identifier: AGPL-3.0-only
# Kryfo Tree Key spec 0.2, v32 seal: one mention wrap (8.8) to the v18 x-wing key, from the v32 fields of vectors-0.4.json.
# writes inputs.json in the x-wing harness format (one case) and plain.json.
# usage: inputs.py ../vectors-0.4.json ../xwing/xwing-vectors.json inputs.json plain.json
import json, sys
v = json.load(open(sys.argv[1]))["V32_mention"]["value"]
xw = json.load(open(sys.argv[2]))
seed = bytes(range(32))
assert xw["seed"] == seed.hex()
pt = bytes.fromhex(v["plaintext (unpadded)"])
pt = pt + bytes(v["plaintext length padded"] - len(pt))
assert len(pt) == 123
rnd = bytes((0xC0 + i) & 0xFF for i in range(64))
json.dump({"suite": {"mode": 0, "kem": 0x647a, "kdf": 1, "aead": 2}, "seed": seed.hex(), "plaintext": pt.hex(),
           "cases": [{"name": "mention wrap", "info": v["hpke info"], "randomness": rnd.hex()}],
           "x25519_low_order_u": []}, open(sys.argv[3], "w"), indent=1)
json.dump({"address": v["address"], "day": v["day"], "info": v["hpke info"], "plaintext (padded)": pt.hex(),
           "randomness": rnd.hex()}, open(sys.argv[4], "w"), indent=1)
