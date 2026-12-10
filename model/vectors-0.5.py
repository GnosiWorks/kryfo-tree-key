#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# test vector generator for the Kryfo Tree Key spec 0.2, draft 4 additions: lifting a ban and ending a timeout
# early (V36), the grow rekey with its renumbering (V37).
# reads vectors-0.2.json and vectors-0.3.json for shared inputs, writes vectors-0.5.json.
# hashlib/hmac (stdlib) and python cryptography (hkdf, aes-gcm, ed25519 rfc 8032 signing) only.
# run: python3 -I vectors-0.5.py
import hashlib
import hmac
import json
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
V2 = json.load(open(os.path.join(HERE, "vectors-0.2.json")))
V3 = json.load(open(os.path.join(HERE, "vectors-0.3.json")))
OUT = {}
SRC_CRY = "script: python cryptography 46 (hkdf, aes-gcm, ed25519 rfc 8032 signing)"


def put(name, value, source):
    OUT[name] = {"value": value, "source": source}


def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def H(b): return hashlib.sha256(b).digest()
def hkdf(ikm, salt, info, n=32): return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)
def u8(x): return struct.pack(">B", x)
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)
def hx(b): return b.hex()
def ub(h): return bytes.fromhex(h)
def seq(a, n): return bytes((a + i) & 0xFF for i in range(n))
def kid(pub): return H(lbl("key id") + pub)[:8]
def aead(key, pt, aad): return AESGCM(key).encrypt(bytes(12), pt, aad)


def pub_of(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(seed, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def mth(leaves):
    if len(leaves) == 0:
        return H(b"")
    if len(leaves) == 1:
        return H(b"\x00" + leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return H(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


def pad_class(n):
    if n <= 4096:
        return ((n + 255) // 256) * 256
    for c in (8192, 16384, 32768, 65536):
        if n <= c:
            return c
    return None


HDR_PREFIX, HDR = 133, 169


def header(typ, cid, rot, term, sq, prev, time, eid, period, signer, body, flags=0):
    h = (u8(1) + u8(typ) + u8(flags) + cid + u16(rot) + u32(term) + u64(sq) + prev + u64(time)
         + eid + u32(period) + signer)
    assert len(h) == HDR_PREFIX
    h += u32(len(body)) + H(lbl("body") + body)
    assert len(h) == HDR
    return h


def entry_id(h, body): return H(lbl("entry") + h + body)
def entry_sig(seed, h): return sign(seed, lbl("entry sig") + h)
def wire(h, body, sig, trailer=b""): return h + body + sig + u16(len(trailer)) + trailer


v = lambda k: V2[k]["value"]
w = lambda k: V3[k]["value"]
CID = ub(v("genesis")["cid"])
assert ub(v("genesis")["body"])[82] == 1  # history on: period 0, rekeys carry a history link
E1 = ub(v("rekey")["epoch id E1 = entry id"])
R1 = ub(v("rekey")["root R"])
CK1 = ub(v("key_schedule_E1")["content"])
LK = ub(v("key_schedule_E1")["log"])
SEED_TERM1 = ub(v("keys")["term key 1 seed"])
TK1 = ub(v("keys")["term key 1"])
SEED_ADMIN = [ub(s) for s in v("keys")["admin seeds K,A,B,C"]]
CPID = ub(w("V25_checkpoint")["entry id"])
CTID = ub(w("V30_continuity")["entry id"])
CT_TIME = int.from_bytes(ub(w("V30_continuity")["header"])[81:89], "big")
assert ub(w("V30_continuity")["header"])[35:49] == u16(0) + u32(1) + u64(5)
assert hkdf(R1, CID, lbl("log") + E1 + u32(0)) == LK
assert hkdf(R1, CID, lbl("content") + E1 + u32(0)) == CK1
LINE = H(b"line head of some member")  # the line banned in V10
assert ub(w("V24_set_roots")["ban items"][0]) == LINE + u8(1)
put("inputs", {"cid": hx(CID), "epoch id E1": hx(E1), "checkpoint V25 entry id": hx(CPID),
               "continuity V30 entry id (0, 1, 5)": hx(CTID), "line head (V10 ban)": hx(LINE)},
    "vectors-0.2.json, vectors-0.3.json")


def request(action, body, signer_seed, made_at, rid, time):
    pre = (u8(1) + u8(action) + CID + made_at + kid(pub_of(signer_seed)) + u64(time) + rid
           + u16(len(body)) + body)
    assert len(pre) == 114 + len(body)
    return pre + sign(signer_seed, lbl("request") + pre)


def sealed_entry(typ, sq, prev, time, pt, salt, eid=E1):
    pos = u16(0) + u32(1) + u64(sq)
    ek = hkdf(LK, salt, lbl("log entry") + CID + pos)
    pre = (u8(1) + u8(typ) + u8(0) + CID + pos + prev + u64(time) + eid + u32(0) + kid(TK1))
    body = salt + aead(ek, pt, pre)
    h = header(typ, CID, 0, 1, sq, prev, time, eid, 0, kid(TK1), body)
    assert h[:HDR_PREFIX] == pre
    eid_ = entry_id(h, body)
    sg = entry_sig(SEED_TERM1, h)
    return {"plaintext": hx(pt), "entry key": hx(ek), "body (salt || ct)": hx(body), "header": hx(h),
            "entry id": hx(eid_), "signature": hx(sg), "wire": hx(wire(h, body, sg)),
            "wire length": len(wire(h, body, sg))}, eid_


# V36 lift ban, early timeout end
T0 = CT_TIME + 600
made_at = u16(0) + u32(1) + u64(5) + CTID          # the head admin A holds: the V30 continuity entry
TARGET = pub_of(seq(0xC1, 32))
r_end = request(5, TARGET + u64(T0 - 1), SEED_ADMIN[1], made_at, seq(0x23, 16), T0)  # end time before the request
r_lift = request(10, u8(1) + LINE, SEED_ADMIN[1], made_at, seq(0x24, 16), T0 + 1)
assert len(r_lift) == 211 and len(r_end) == 218
rq_pt = u16(2) + u16(len(r_end)) + r_end + u16(len(r_lift)) + r_lift
rq, RQ6 = sealed_entry(0x04, 6, CTID, T0 + 5, rq_pt, seq(0x33, 16))
rq["note"] = "requests entry at (0, 1, 6): the early timeout end, then the lift of the V10 line"


def set_root(kind, items):
    items = sorted(items)
    return H(lbl("set root") + u8(kind) + u32(len(items)) + mth(items))


roots = w("V24_set_roots")
ban_root_empty = set_root(3, [])
delta = (u16(0)                    # role changes
         + u16(0)                  # setting changes
         + u16(1) + LINE + u8(0)   # ban changes: the line is lifted (kind 0, delta only)
         + u16(0))                 # timeout changes
cp_fixed = (u8(1) + CPID + ub(roots["roles root"]) + ub(roots["settings hash"]) + ban_root_empty
            + ub(roots["removed set root"]) + ub(roots["empty set root (kind 5)"]) + u8(17) + u8(1)
            + u16(len(delta)))
assert len(cp_fixed) == 197
cp, CP7 = sealed_entry(0x05, 7, RQ6, T0 + 3000, cp_fixed + delta, seq(0x34, 16))
cp["note"] = ("checkpoint at (0, 1, 7) after the lift; previous checkpoint V25; ban set root is the empty kind 3 "
              "set, the other roots are V24's fixed sets, as in V25")
put("V36_lift_ban", {"timeout early end request": hx(r_end), "timeout early end length": len(r_end),
                     "lift request": hx(r_lift), "lift request length": len(r_lift),
                     "requests entry": rq, "empty ban set root (kind 3)": hx(ban_root_empty),
                     "checkpoint": cp,
                     "timeout delta item, ended early (end time 0)": hx(TARGET + u64(0)),
                     "note": "the target's running timeout is a fixed input (no timeout request is in the V10 chain); the timeout end item is a standalone delta item, since no timeout was in force at V25"},
    SRC_CRY)

# V37 grow rekey (kind 4)


def grow_map(n):
    return n + (1 << (n.bit_length() - 1))


DEPTH_OLD, DEPTH_NEW = 17, 18
C2 = seq(0x67, 16)       # the keeper's caller salt
D1 = seq(0x56, 32)       # the keeper's draw for node 1
D3 = seq(0x57, 32)       # the keeper's draw for node 3, the empty half (keeper only)
prev = CP7
# the old tree: depth 17, root R1, leaf 5 the only member. each fresh key is the draw bound to the grow:
# its period 0 and the one held key it wraps under, the old root R1 as node 2
taken = bytearray((1 << DEPTH_OLD) // 8)
taken[5 // 8] |= 1 << (5 % 8)
OP = H(lbl("rekey op") + u8(DEPTH_OLD) + bytes(taken) + u32(0) + u32(0) + u32(0) + u32(1) + u32(2) + R1)


def fresh_key(draw, v):
    return hkdf(draw, C2, lbl("fresh key") + CID + u8(4) + prev + u32(v) + OP)


R2 = fresh_key(D1, 1)    # fresh root, node 1
K3 = fresh_key(D3, 3)    # fresh key of node 3
S2 = hkdf(R2, C2, lbl("rekey salt"))[:16]


def wrap_key(u, salt, kind, context, child):
    return hkdf(u, salt, lbl("wrap") + CID + u8(kind) + context + u32(child))


items = []
for child, u in ((2, R1), (3, K3)):  # node 2 holds the old root
    wk = wrap_key(u, S2, 1, prev, child)
    items.append(u32(child) + aead(wk, R2, CID + u8(1) + prev + u32(child)))
assert all(len(i) == 52 for i in items)
item_bytes = b"".join(items)
parts_root = mth([item_bytes])
kcv = hmac.new(R2, lbl("root check") + CID + u32(0), hashlib.sha256).digest()[:16]
ra_seed = hkdf(R2, S2, lbl("read-auth") + CID)
ra_pub = seq(0xAC, 32)  # profile: derived from ra_seed; any 32 bytes here, as in V8
hist_key = hkdf(R2, S2, lbl("history") + CID + prev)
# E1's history secret is V8's history key: E1 is the first keying, its prev the owner start
HS1 = ub(v("rekey")["history secret (standalone)"])
link = aead(hist_key, CK1 + HS1, CID + prev)
body = (S2 + u8(4) + u32(2) + u8(DEPTH_NEW) + u32(2) + u16(1) + parts_root + ra_pub + kcv + u8(80) + link)
assert len(body) == 189
GT = T0 + 3600
gh = header(0x0A, CID, 0, 1, 8, prev, GT, E1, 0, kid(TK1), body)
E2 = entry_id(gh, body)
gsig = entry_sig(SEED_TERM1, gh)
gw = wire(gh, body, gsig)
assert len(gw) == 424
pre = (u8(1) + u8(1) + CID + E2 + u64(0) + u8(0xFF) + u8(0) + u8(1) + u16(2) + u16(0))
assert len(pre) == 81
content = pre + item_bytes
total = pad_class(len(content) + 64)
content += bytes(total - len(content) - 64)
part = content + sign(SEED_TERM1, lbl("part") + content)
assert len(part) == 256
leaf = 5
old_path = [(1 << DEPTH_OLD) + leaf]
while old_path[-1] > 1:
    old_path.append(old_path[-1] // 2)
new_path = [grow_map(n) for n in old_path] + [1]
assert new_path[0] == (1 << DEPTH_NEW) + leaf and new_path[-2] == 2
assert all(new_path[i] // 2 == new_path[i + 1] for i in range(len(new_path) - 1))
small = {d: {n: grow_map(n) for n in range(1, 2 << d)} for d in (1, 2, 3)}
sched2 = {k: hx(hkdf(R2, CID, lbl(k) + E2 + u32(0))) for k in ("content", "log", "mention")}
put("V37_grow", {"old depth": DEPTH_OLD, "new depth": DEPTH_NEW, "prev (V36 checkpoint)": hx(prev),
                 "caller salt": hx(C2), "draw node 1": hx(D1), "draw node 3": hx(D3),
                 "rekey op (old tree: leaf 5 alone, period 0, held node 2 = R1)": hx(OP),
                 "salt S": hx(S2), "new root R (node 1)": hx(R2), "fresh node 3 key": hx(K3),
                 "wrap items (child 2 under the old root, child 3 under the fresh node 3)": [hx(i) for i in items],
                 "parts root": hx(parts_root), "KCV": hx(kcv), "read-auth seed": hx(ra_seed),
                 "history link (CK and hs of E1 under E2's hs)": hx(link), "body": hx(body), "header": hx(gh),
                 "epoch id E2 = entry id": hx(E2), "signature": hx(gsig), "wire": hx(gw), "wire length": len(gw),
                 "top part": hx(part), "top part length": len(part), "on the wire": len(gw) + len(part),
                 "key schedule E2": sched2,
                 "member at leaf 5: held path before (leaf first)": old_path,
                 "member at leaf 5: path after (leaf first)": new_path,
                 "renumbering, depths 1 to 3 (old node: new node)": small},
    SRC_CRY + "; the keeper's grow of a depth 17 tree with root R1 and leaf 5 taken")

with open(os.path.join(HERE, "vectors-0.5.json"), "w") as f:
    json.dump(OUT, f, indent=1)
print("lift", len(r_lift), "end", len(r_end))
print("rq6", hx(RQ6), rq["wire length"])
print("cp7", hx(CP7), cp["wire length"])
print("E2", hx(E2), "part sha", hx(H(part)), "wire", len(gw) + len(part))
print("kcv", hx(kcv))
