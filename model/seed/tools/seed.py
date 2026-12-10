# SPDX-License-Identifier: AGPL-3.0-only
# makes vectors/seed/seed.json: V89 (bytes and relay verdicts from relaycheck, merged as given) and V90 (outside
# signatures, 11.4) from python cryptography and the spec text alone. usage: seed.py <vectors dir> <v89.json> <out>
import hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

vec, v89p, out = sys.argv[1:4]
ld = lambda f: json.load(open(f"{vec}/{f}"))
v2, v4, v8, v9 = ld("vectors-0.2.json"), ld("vectors-0.4.json"), ld("vectors-0.8.json"), ld("vectors-0.9.json")
val = lambda f, k: f[k]["value"]
oc, keys = val(v2, "owner_chain"), val(v2, "keys")
v44, v47 = val(v9, "V44_owner_transfer"), val(v9, "V47_descriptor_transfer")

def kp(seed_hex):
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, pub

def lbl(name):
    return b"ktk/1 " + name.encode() + b"\0"

def sign(k, label, msg):
    return k.sign(lbl(label) + msg)

# the descriptors and their owner key by the spec text (4.3, 11.4), from the seeds, not from the bytes
O0, pO0 = kp(keys["O_0 seed"])
O1, pO1 = kp(oc["s_1"])
O2, pO2 = kp(oc["s_2"])
N0, pN0 = kp(v44["inputs"]["O'_0 seed"])
assert pO0.hex() == keys["O_0"] and pO1.hex() == oc["O_1"] and pO2.hex() == oc["O_2"]
assert pN0.hex() == v44["new chain"]["O'_0"]
descs = {
    "V23a": (val(v4, "V23a_descriptor")["descriptor"], 0, pO0, "no step: O_0"),
    "V43": (val(v8, "V43_descriptor_window")["descriptor"], 1, pO1, "Amendment 16 window: rotation 1 carried, starts at count 0: O_1"),
    "V47": (v47["descriptor"], 1, pN0, "the V44 transfer: the new owner key O'_0, not the O_1 it reveals"),
    "V47 old line": (v47["old line"], 2, pO2, "rotations 1 and 2: O_2"),
    "V47 mixed": (v47["mixed"], 2, pN0, "rotation 1 then a transfer at count 2: O'_0"),
}
cid = bytes.fromhex(val(v2, "genesis")["cid"])
for d in descs.values():
    assert bytes.fromhex(d[0])[1:33] == cid

def body(r, text):
    return cid + r.to_bytes(2, "big") + text

cases = []
def case(name, d, label, signer, r, text, verdict, sign_label=None):
    msg = body(r, text)
    cases.append({"name": name, "descriptor": d, "label": label, "count in message": r,
                  "message": msg.hex(), "signature": sign(signer, sign_label or label, msg).hex(), "verdict": verdict})

L, W = "discover listing", "discover withdraw"
t = b"listing bytes before the signature"
case("r = 0, listing by O_0", "V23a", L, O0, 0, t, "ok")
case("r = 0, withdraw by O_0", "V23a", W, O0, 0, b"withdraw", "ok")
case("r = 0, listing by O_1 (not yet carried)", "V23a", L, O1, 0, t, "Signature")
case("r = 0, listing at count 1: held", "V23a", L, O1, 1, t, "held")
case("window, listing by O_1 at count 1", "V43", L, O1, 1, t, "ok")
case("window, listing by O_0 at count 0: refused", "V43", L, O0, 0, t, "refused")
case("window, listing by O_0 at count 1", "V43", L, O0, 1, t, "Signature")
case("rotation 2, listing by O_2", "V47 old line", L, O2, 2, t, "ok")
case("rotation 2, listing by O_1 at count 1: refused", "V47 old line", L, O1, 1, t, "refused")
case("transfer, listing by O'_0 at count 1", "V47", L, N0, 1, t, "ok")
case("transfer, withdraw by O'_0 at count 1", "V47", W, N0, 1, b"withdraw", "ok")
case("transfer, listing by the revealed O_1 at count 1", "V47", L, O1, 1, t, "Signature")
case("transfer, listing by O_0 at count 0: refused", "V47", L, O0, 0, t, "refused")
case("transfer, listing at count 2: held", "V47", L, N0, 2, t, "held")
case("rotation then transfer, listing by O'_0 at count 2", "V47 mixed", L, N0, 2, t, "ok")
case("rotation then transfer, listing by O_1 at count 1: refused", "V47 mixed", L, O1, 1, t, "refused")
case("another label (entry sig)", "V47", "entry sig", N0, 1, t, "Value")
case("withdraw label on a listing signature", "V47", W, N0, 1, t, "Signature", sign_label=L)
for n, v in ((65536, "ok"), (65537, "Cap")):
    msg = body(1, b"\x5a" * (n - 34))
    cases.append({"name": f"{n} B", "descriptor": "V47", "label": L, "count in message": 1,
                  "message": {"head": msg[:34].hex(), "fill": 0x5a, "length": n},
                  "signature": sign(N0, L, msg).hex(), "verdict": v})

v89 = json.load(open(v89p))
f = {
    "V89_evidence_above_transfer": {"value": v89},
    "V90_outside_signatures": {"value": {
        "inputs": {
            "labels": [L, W],
            "cap": "65,536 B before the signature (2.4, pending)",
            "message layout": "cid (32), count r u16 big-endian, then the object's own bytes: the vectors' layout; 11.4 names the fields, not their offsets (owed with the listing bytes)",
            "verdicts": "count below the descriptor's: refused; above: held; equal: the SIG-1 check under O(r) (ok, Signature); other label: Value; over the cap: Cap",
            "seeds": "O_0: vectors-0.2 keys O_0 seed; O_1, O_2: owner_chain s_1, s_2; O'_0: V44 inputs O'_0 seed",
        },
        "descriptors": {k: {"bytes": d[0], "count": d[1], "owner key": d[2].hex(), "note": d[3]} for k, d in descs.items()},
        "cases": cases,
    }},
}
json.dump(f, open(out, "w"), indent=1, sort_keys=False)
open(out, "a").write("\n")
print(len(cases), "cases", hashlib.sha256(open(out, "rb").read()).hexdigest()[:16])
