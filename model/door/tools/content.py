# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v21b (door half) and v23 (work): the door contents around the cross-checked seals, and the work.
# usage: content.py ../vectors-0.4.json plain.json s0-go.json s0-ossl.json s1-go.json s1-ossl.json st-go.json st-ossl.json door.json
import hashlib, json, struct, sys

def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def H(b): return hashlib.sha256(b).digest()
def u32(x): return struct.pack(">I", x)

def zero_bits(w):
    n = 0
    for b in w:
        if b:
            return n + 8 - b.bit_length()
        n += 8
    return n

v4 = json.load(open(sys.argv[1]))
p = json.load(open(sys.argv[2]))
d = bytes.fromhex(v4["V23a_descriptor"]["value"]["descriptor"])
at = 1 + 32 + 8 + 350 + 1
n = d[at]
at += 1
for _ in range(n):
    at += 2 + struct.unpack(">H", d[at:at + 2])[0]
kids = [d[at + i * 1294:at + i * 1294 + 8] for i in range(3)]
pow_alone = d[at + 3 * 1294 + 64 + 4]
cid, door_kid, day = bytes.fromhex(p["cid"]), bytes.fromhex(p["door key id"]), p["day"]
token = bytes((0x70 + i) & 0xff for i in range(354))
seals, paths, ok = [], [], True
for i, r in enumerate(p["requests"]):
    a, b = json.load(open(sys.argv[3 + 2 * i])), json.load(open(sys.argv[4 + 2 * i]))
    ca, cb = a["cases"][0], b["cases"][0]
    ok = ok and ca["enc"] == cb["enc"] and ca["ct"] == cb["ct"] and ca["ss"] == cb["ss"] and a["pk"] == b["pk"]
    paths = [a.get("version", a["impl"]), b["version"]]
    enc, ct = bytes.fromhex(ca["enc"]), bytes.fromhex(ca["ct"])
    seals.append(dict(r, **{"enc": enc.hex(), "ciphertext": ct.hex(), "kem shared secret": ca["ss"],
                            "hpke key": cb["key"], "base nonce": cb["nonce"],
                            "door public key sha-256": H(bytes.fromhex(a["pk"])).hex()}))
assert ok, "go crypto/hpke and the openssl path differ"

def content(gate, enc, ct, kid=door_kid, dday=day):
    c = b"\x01" + kid + u32(dday) + gate + enc + ct
    assert len(c) == 3584
    return c

def work(c):
    sealed = H(lbl("door sealed") + c[31:])
    return H(lbl("door pow") + cid + c[1:9] + c[9:13] + sealed + c[14:30])

s0 = seals[0]
enc0, ct0 = bytes.fromhex(s0["enc"]), bytes.fromhex(s0["ciphertext"])
sealed0 = H(lbl("door sealed") + enc0 + ct0)
nonce = 0
while True:
    g = b"\x01" + nonce.to_bytes(16, "big") + bytes([pow_alone])
    if zero_bits(work(content(g, enc0, ct0))) >= pow_alone:
        break
    nonce += 1
good = content(g, enc0, ct0)
w = work(good)
short = 0
while zero_bits(work(content(b"\x01" + short.to_bytes(16, "big") + bytes([pow_alone]), enc0, ct0))) >= pow_alone:
    short += 1
other_kid = H(b"no door key")[:8]
assert other_kid not in kids
refused = [
    {"case": "difficulty byte one below the descriptor's", "error": "Value",
     "content": content(b"\x01" + nonce.to_bytes(16, "big") + bytes([pow_alone - 1]), enc0, ct0).hex()},
    {"case": "a nonce whose work falls short (the first such, counting from 0)", "nonce": short, "error": "Value",
     "content": content(b"\x01" + short.to_bytes(16, "big") + bytes([pow_alone]), enc0, ct0).hex()},
    {"case": "day %d: the door key id is carried, no carried key has that day" % (day + 3), "error": "Value",
     "content": content(g, enc0, ct0, dday=day + 3).hex()},
    {"case": "a door key id no carried door key has", "error": "NotHeld",
     "content": content(g, enc0, ct0, kid=other_kid).hex()},
]
for s in seals:
    if s["gate"] == "work":
        g_s = g if s is s0 else b"\x01" + bytes(16) + bytes([0])
    else:
        g_s = b"\x02" + token
    c = content(g_s, bytes.fromhex(s["enc"]), bytes.fromhex(s["ciphertext"]))
    s["door content"], s["door content sha-256"] = c.hex(), H(c).hex()
    s["gate bytes"] = g_s.hex()
src = "script: python cryptography (ed25519 signatures, the contents); seals by go crypto/hpke and the openssl 3.5 composed path, byte-equal"
out = {
    "V21b_door_requests": {"value": {"inputs": {k: v for k, v in p.items() if k != "requests"},
                                     "seals": seals, "paths": paths, "ok": ok,
                                     "rule": "each request zero-padded inside the seal to the room its gate leaves; the content opens with the door seed back to the request; the gate bytes are outside the seal (the first content carries the V23 work, the second a zero gate, the third a fixed token)"},
                           "source": src},
    "V23_door_work": {"value": {"difficulty (V23a, proof of work alone)": pow_alone,
                                "sealed hash H(LBL(door sealed) || enc || ciphertext)": sealed0.hex(),
                                "nonce (u128, counted up from 0)": nonce, "w": w.hex(), "leading zero bits": zero_bits(w),
                                "content": good.hex(), "content sha-256": H(good).hex(), "refused": refused,
                                "token content": seals[2]["door content"],
                                "rule": "w = H(LBL(door pow) || cid || door key id || day u32 || sealed hash || nonce) has at least d leading zero bits from the top bit of byte 0, d the gate's difficulty byte and at least the descriptor's; a token carries no work (the profile's)"},
                      "source": "script: hashlib; on the V21b content (python and go only: the core leaves the work to the caller)"},
}
json.dump(out, open(sys.argv[9], "w"), indent=1)
print(ok, nonce, zero_bits(w), H(good).hex()[:16])
