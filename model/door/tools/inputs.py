# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v21b (door half): join requests sealed to the V23a door key of the day.
# usage: inputs.py keys ../vectors-0.2.json joiner.json mention.json
#        inputs.py requests ../vectors-0.2.json ../vectors-0.4.json kj-go.json kj-ossl.json km-go.json km-ossl.json
#                  seal-note0.json seal-note256.json seal-token.json plain.json
# the key runs only take the x-wing public keys of two fixed seeds from both seal paths.
import hashlib, json, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def H(b): return hashlib.sha256(b).digest()
def seq(a, n): return bytes((a + i) & 0xff for i in range(n))
def kid(pub): return H(lbl("key id") + pub)[:8]
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)
def pub(seed): return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
def sign(seed, name, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(lbl(name) + msg)

SUITE = {"mode": 0, "kem": 0x647a, "kdf": 1, "aead": 2}
JOINER_XW, MENTION_XW = seq(0x40, 32), seq(0x60, 32)
MC_SEED, RK_SEED = seq(0xA1, 32), seq(0xC1, 32)
DOOR_SEED = seq(0x00, 32)  # the V18 seed: the door key of V23a
CONTENT, GATE_WORK, GATE_TOKEN, ENC, TAG = 3584, 17, 354, 1120, 16
# the request room inside the seal: what the content leaves after its clear part, enc and tag
ROOM = {"work": CONTENT - 14 - GATE_WORK - ENC - TAG, "token": CONTENT - 14 - GATE_TOKEN - ENC - TAG}

def keyrun(seed, path):
    json.dump({"suite": SUITE, "seed": seed.hex(), "plaintext": "00",
               "cases": [{"name": "key", "info": "", "randomness": seq(0x10, 64).hex()}],
               "x25519_low_order_u": []}, open(path, "w"), indent=1)

def pk_of(a, b):
    x, y = json.load(open(a))["pk"], json.load(open(b))["pk"]
    assert x == y and len(x) == 2432, "the two paths give two public keys"
    return bytes.fromhex(x)

def join_request(cid, xw_pk, mention_pk, note):
    body = (b"\x01\x01" + cid + seq(0x20, 32) + pub(MC_SEED) + H(lbl("rollover") + pub(RK_SEED))
            + H(lbl("mention key") + mention_pk) + xw_pk + seq(0x80, 32) + b"Ada".ljust(64, b"\x00")
            + seq(0x90, 16) + u64(1795000700) + seq(0xE0, 16) + u16(len(note)) + note)
    assert len(body) == 1516 + len(note)
    return body + sign(MC_SEED, "join request", body)

def main():
    if sys.argv[1] == "keys":
        keyrun(JOINER_XW, sys.argv[3])
        keyrun(MENTION_XW, sys.argv[4])
        return
    v2, v4 = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
    cid = bytes.fromhex(v2["genesis"]["value"]["cid"])
    xw_pk, mention_pk = pk_of(sys.argv[4], sys.argv[5]), pk_of(sys.argv[6], sys.argv[7])
    day = v4["inputs"]["value"]["day"]
    d = bytes.fromhex(v4["V23a_descriptor"]["value"]["descriptor"])
    # today's door key: the second of the three, after the genesis, the step count, the start and its length
    at = 1 + 32 + 8 + 350
    assert d[at] == 0, "V23a carries no owner step"
    at += 1
    n_starts = d[at]
    at += 1
    for _ in range(n_starts):
        at += 2 + struct.unpack(">H", d[at:at + 2])[0]
    dk = d[at + 1294:at + 2 * 1294]
    door_kid, door_day, door_pk = dk[:8], struct.unpack(">I", dk[8:12])[0], dk[14:14 + 1216]
    assert door_day == day and kid(door_pk) == door_kid
    info = lbl("door") + cid + door_kid + u32(day)
    note = (b"Hello from the door. " * 13)[:256]
    plain = {"cid": cid.hex(), "door key id": door_kid.hex(), "day": day, "door seed (V18)": DOOR_SEED.hex(),
             "door public key sha-256": H(door_pk).hex(), "door info": info.hex(),
             "joiner x-wing seed": JOINER_XW.hex(), "joiner x-wing public key": xw_pk.hex(),
             "mention x-wing seed": MENTION_XW.hex(), "Mc seed": MC_SEED.hex(), "Mc": pub(MC_SEED).hex(),
             "RK seed": RK_SEED.hex(), "RK": pub(RK_SEED).hex(), "room inside the seal": ROOM, "requests": []}
    runs = [(b"", "work", sys.argv[8]), (note, "work", sys.argv[9]), (b"", "token", sys.argv[10])]
    for i, (n, gate, out) in enumerate(runs):
        req = join_request(cid, xw_pk, mention_pk, n)
        assert len(req) <= 2080 and len(req) == 1580 + len(n)
        pt = req + bytes(ROOM[gate] - len(req))
        rnd = seq(0x50 + i, 64)
        json.dump({"suite": SUITE, "seed": DOOR_SEED.hex(), "plaintext": pt.hex(),
                   "cases": [{"name": "door", "info": info.hex(), "randomness": rnd.hex()}],
                   "x25519_low_order_u": []}, open(out, "w"), indent=1)
        plain["requests"].append({"gate": gate, "note length": len(n), "request": req.hex(), "request length": len(req),
                                  "request hash": H(lbl("door request") + req).hex(), "randomness": rnd.hex()})
    json.dump(plain, open(sys.argv[11], "w"), indent=1)

main()
