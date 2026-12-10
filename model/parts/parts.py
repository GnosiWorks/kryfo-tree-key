#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 vectors on one real history-off tree: v23 (parts) with the leaf list of top part 0, v22 (b) the two
# running digests of day 20775, the checkpoint before them, and v21b (c) the join packet plaintext for leaf 7.
# the chain: the V28 genesis (private, history off, P = 900 s), an owner start by O_0 at term 1 (V6's voters,
# term key 1), the first keying of a depth 8 tree (kind 3), a requests entry with one owner grant, the
# checkpoint at 00:00 of day 20775, a path rekey removing leaves 64 and 200 at 05:00, and a path rekey joining
# leaf 7 at 06:00. the key tree is tree/tree.py's, run on these inputs. the join packet seal is made by
# run.sh (go crypto/hpke and the openssl path). run: python3 -I parts.py <out.json>
import hashlib
import json
import os
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.dirname(HERE)

# the tree reference: everything in tree.py above its scenarios
_src = open(os.path.join(MODEL, "tree", "tree.py")).read()
T = {"__file__": os.path.join(MODEL, "tree", "tree.py")}
exec(compile(_src[:_src.index("\ndef scenario(")], "tree.py", "exec"), T)
lbl, H, hkdf, aead, aead_open, mth = T["lbl"], T["H"], T["hkdf"], T["aead"], T["aead_open"], T["mth"]
u8, u16, u32 = T["u8"], T["u16"], T["u32"]
tick_n, kcv, seal_wrap, open_wrap, bucket = T["tick_n"], T["kcv"], T["seal_wrap"], T["open_wrap"], T["bucket"]
read_auth_seed = T["read_auth_seed"]
Keeper = T["Keeper"]


def u64(x): return struct.pack(">Q", x)
def hx(b): return b.hex()
def ub(s): return bytes.fromhex(s)
def seq(a, n): return bytes((a + i) & 0xff for i in range(n))
def kid(pub): return H(lbl("key id") + pub)[:8]
def pub(seed): return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
def sign(seed, name, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(lbl(name) + msg)


def load(*p):
    return json.load(open(os.path.join(MODEL, *p)))


V2, V3, DOOR = load("vectors-0.2.json"), load("vectors-0.3.json"), load("door", "door.json")
K = V2["keys"]["value"]
SEED_O0, SEED_TK1 = ub(K["O_0 seed"]), ub(K["term key 1 seed"])
SEED_ADM = [ub(s) for s in K["admin seeds K,A,B,C"]]
O0, TK1, ADM = pub(SEED_O0), pub(SEED_TK1), [pub(s) for s in SEED_ADM]
assert O0.hex() == K["O_0"] and TK1.hex() == K["term key 1"]
X28 = V3["V28_missed_epoch_list"]["value"]
GBODY = ub(X28["history-off genesis body"])
CID = H(lbl("genesis") + GBODY)
assert CID.hex() == X28["cid (history off)"]
P = struct.unpack(">H", GBODY[83:85])[0]
assert P == 900 and GBODY[80] == 1 and GBODY[82] == 0
DAY = 86400
D = 20775
DEPTH = 8
MEMBERS = [0, 5, 64, 65, 200, 202, 255]
RA_PUB = bytes(range(0xAB, 0xAB + 32))  # profile read-auth public key: any 32 B in a vector, as tree.json
WRAP, LEAF_ITEM, HEAD, SIG = 52, 35, 81, 64


def period(t):
    return t // P


def pad_class(n):
    if n <= 4096:
        return max(1, -(-n // 256)) * 256
    for c in (8192, 16384, 32768, 65536):
        if n <= c:
            return c
    raise ValueError("over 64 KB")


# entries (5.1, 5.2, 5.3)

def header(typ, rot, term, sq, prev, time, eid, per, signer, body, cid=CID):
    h = (u8(1) + u8(typ) + u8(0) + cid + u16(rot) + u32(term) + u64(sq) + prev + u64(time) + eid + u32(per)
         + signer)
    assert len(h) == 133
    return h + u32(len(body)) + H(lbl("body") + body)


def entry(typ, term, sq, prev, time, eid, signer_seed, body, cid=CID, per=None):
    per = period(time) if per is None else per
    h = header(typ, 0, term, sq, prev, time, eid, per, kid(pub(signer_seed)), body, cid)
    e_id = H(lbl("entry") + h + body)
    s = sign(signer_seed, "entry sig", h)
    return {"type": typ, "pos": [0, term, sq], "time": time, "period": per, "header": h, "body": body,
            "id": e_id, "sig": s, "wire": h + body + s + u16(0)}


def head(e):
    rot, term, sq = e["pos"]
    return u16(rot) + u32(term) + u64(sq) + e["id"]


def er(epoch, per):
    return epoch + u32(per)


def log_key(root, cid, epoch, per):
    return hkdf(root, cid, lbl("log") + er(epoch, per))


def sealed(typ, sq, prev, time, epoch, root_at, pt, salt):
    per = period(time)
    pos = u16(0) + u32(1) + u64(sq)
    ek = hkdf(log_key(root_at(per), CID, epoch, per), salt, lbl("log entry") + CID + pos)
    pre = (u8(1) + u8(typ) + u8(0) + CID + pos + prev + u64(time) + epoch + u32(per) + kid(TK1))
    body = salt + aead(ek, pt, pre)
    return entry(typ, 1, sq, prev, time, epoch, SEED_TK1, body)


# parts (8.4) and the leaf list

def leaf_hash(items):
    return H(b"\x00" + items)


def tree_of(hs):
    if len(hs) == 1:
        return hs[0]
    k = 1
    while k * 2 < len(hs):
        k *= 2
    return H(b"\x01" + tree_of(hs[:k]) + tree_of(hs[k:]))


def leaf_list(bodies):
    if len(bodies) < 2:
        return b""
    return b"".join(u8(b["type"]) + u8(b["bucket"]) + u8(b["index"]) + leaf_hash(b["items"]) for b in bodies)


def part(ptype, obj, wend, b, prefix, seed=SEED_TK1):
    pre = (u8(1) + u8(ptype) + CID + obj + u64(wend) + u8(b["bucket"]) + u8(b["index"]) + u8(b["count"])
           + u16(b["n"]) + u16(len(prefix)) + prefix + b["items"])
    pre += bytes(pad_class(len(pre) + SIG) - len(pre) - SIG)
    return pre + sign(seed, "part", pre)


def all_parts(obj, wend, bodies, hdr=b""):
    pre = hdr + leaf_list(bodies)
    return [part(b["type"], obj, wend, b, pre if i == 0 else b"") for i, b in enumerate(bodies)]


def rekey_bodies(r):
    return [{"type": 1, "bucket": p["bucket"], "index": p["index"], "count": p["count"],
             "n": len(p["items"]) // WRAP, "items": p["items"]} for p in r["parts"]]


def dump_bodies(bodies):
    return [{"type": b["type"], "bucket": b["bucket"], "index": b["index"], "count": b["count"], "item count": b["n"],
             "leaf hash": hx(leaf_hash(b["items"]))} for b in bodies]


def resign(b, seed=SEED_TK1):
    return b[:-SIG] + sign(seed, "part", b[:-SIG])


# the chain

T1 = (D - 1) * DAY + 43200          # noon of day 20774
genesis = entry(0x01, 0, 0, bytes(32), 0, bytes(32), SEED_O0, GBODY, cid=bytes(32), per=0)
WRITE_KEY = seq(0xE0, 32)
os_body = (u8(1) + u8(0) + ADM[0] + TK1 + WRITE_KEY + genesis["id"] + u16(360) + u16(20) + u16(120)
           + u8(3) + ADM[1] + ADM[2] + ADM[3])
ostart = entry(0x03, 1, 0, genesis["id"], T1, bytes(32), SEED_O0, os_body)

kp = Keeper(CID, DEPTH, private=True, history=False)
kp.occ = set(MEMBERS)


def fresh(tag, n):
    return [H(b"parts vectors " + tag.encode() + u32(i)) for i in range(n)]


SALT1, SALT2, SALT3 = seq(0x51, 16), seq(0x52, 16), seq(0x53, 16)
t_fk = T1 + 60
r1 = kp.rebuild(fresh("first keying", 2 * kp.cap() - 1), SALT1, ostart["id"], period(t_fk), None, 1)
fk = entry(0x0A, 1, 1, ostart["id"], t_fk, bytes(32), SEED_TK1, r1["body"])
E1 = fk["id"]
leaf_keys_e1 = {j: kp.keys[kp.cap() + j][0] for j in MEMBERS}


def root_of_e1(per):
    return tick_n(CID, r1["root"], per - r1["period"])


# one owner grant: role 5 to the keeper admin key, its admin channel card hash
CARD = H(b"admin channel card K")
grant_body = ADM[0] + u8(5) + CARD
t_rq = T1 + 120
grant_pre = (u8(1) + u8(1) + CID + head(fk) + kid(O0) + u64(t_rq - 30) + seq(0x30, 16) + u16(len(grant_body))
             + grant_body)
grant = grant_pre + sign(SEED_O0, "request", grant_pre)
assert len(grant) == 178 + 65
rq_pt = u16(1) + u16(len(grant)) + grant
rq = sealed(0x04, 2, fk["id"], t_rq, E1, root_of_e1, rq_pt, seq(0x31, 16))


def set_root(kind, items):
    items = sorted(items)
    return H(lbl("set root") + u8(kind) + u32(len(items)) + mth(items))


role = ADM[0] + u8(5) + CARD
delta = u16(1) + role + u16(0) + u16(0) + u16(0)
cp_pt = (u8(1) + bytes(32) + set_root(1, [role]) + set_root(2, []) + set_root(3, []) + set_root(4, [])
         + set_root(5, []) + u8(DEPTH) + u8(1) + u16(len(delta)) + delta)
assert len(cp_pt) == 197 + 73
t_cp = D * DAY
cp = sealed(0x05, 3, rq["id"], t_cp, E1, root_of_e1, cp_pt, seq(0x32, 16))

t_rm = D * DAY + 5 * 3600
r2 = kp.remove([64, 200], fresh("remove", len(kp.fresh_nodes([64, 200]))), SALT2, cp["id"], period(t_rm), None, 2)
rm = entry(0x0A, 1, 4, cp["id"], t_rm, E1, SEED_TK1, r2["body"])
E2 = rm["id"]

t_jn = D * DAY + 6 * 3600
JOIN_DRAW = H(b"parts vectors leaf 7 draw")
r3 = kp.path_rekey([], [(7, JOIN_DRAW)], fresh("join", len(kp.fresh_nodes([7]))), SALT3, E2, period(t_jn), None, 3)
jn = entry(0x0A, 1, 5, E2, t_jn, E2, SEED_TK1, r3["body"])
E3 = jn["id"]
chain = [genesis, ostart, fk, rq, cp, rm, jn]

# the parts of the three rekeys
b1, b2, b3 = rekey_bodies(r1), rekey_bodies(r2), rekey_bodies(r3)
assert tree_of([leaf_hash(b["items"]) for b in b2]) == r2["parts root"]
assert [(b["bucket"], b["count"]) for b in b2] == [(0xFF, 1), (16, 1), (50, 1)], [(b["bucket"]) for b in b2]
p1, p2, p3 = all_parts(E1, 0, b1), all_parts(E2, 0, b2), all_parts(E3, 0, b3)
assert len(p1) == 65 and len(p2) == 3

# v23 refusals, each checked with top part 0 of the path rekey
OTHER = seq(0x99, 32)
top2 = p2[0]
flip = bytearray(p2[1])
flip[HEAD] ^= 1
bad_list = bytearray(top2)
bad_list[HEAD + 3] ^= 1                       # the first leaf hash of the list
two = part(1, E2, 0, b2[0], leaf_list(b2[:2]))  # a list of two items for part count 3
prefixed = part(1, E2, 0, b2[1], leaf_list(b2))
v23_refused = {
    "bucket 16 part, one item byte changed (re-signed)": (hx(resign(bytes(flip))), "Value"),
    "top part 0 whose list does not hash to the parts root (re-signed)": (hx(resign(bytes(bad_list))), "Value"),
    "top part 0 with a list of 2 items for part count 3": (hx(two), "Value"),
    "bucket 16 part with a prefix": (hx(prefixed), "Value"),
    "bucket 50 part signed by another term key": (hx(part(1, E2, 0, b2[2], b"", OTHER)), "Signature"),
}

# v22 (b): running digests at 03:00 (with the list, no entries) and 04:00 (without)
start_t = D * DAY
start_er = er(E1, period(start_t))
x_w = {3: seq(0x22, 32), 4: seq(0x23, 32)}
salt_d = {3: seq(0x34, 16), 4: seq(0x35, 16)}


def missed_key(r_start, xw, s, start, end, end_head_id, i):
    return hkdf(r_start + xw, s, lbl("missed") + CID + start + end + end_head_id + u16(i))


def running(hour):
    end_t = start_t + hour * 3600
    pe = period(end_t)
    end = er(E1, pe)
    root_end = root_of_e1(pe)
    s, xw = salt_d[hour], x_w[hour]
    present = hour % 3 == 0
    # no rekey in 00:00 to 04:00: no node changed, so no digest wraps; nothing joined, so the cover is node 1
    top = {"type": 3, "bucket": 0xFF, "index": 0, "count": 1, "n": 0, "items": b""}
    cw = seal_wrap(root_end, s, CID, 3, cp["id"], 1, xw)
    cover = {"type": 5, "bucket": 0xFF, "index": 0, "count": 1, "n": 1, "items": cw}
    bodies = [top, cover]
    lp_pt = u16(0)
    if present:
        ml = missed_key(root_of_e1(period(start_t)), xw, s, start_er, end, cp["id"], 0)
        lct = aead(ml, lp_pt, CID + end + u16(0))
        bodies.append({"type": 4, "bucket": 0xFD, "index": 0, "count": 1, "n": 1, "items": lct})
    proot = tree_of([leaf_hash(b["items"]) for b in bodies])
    extras_pt = r1["read-auth seed"] + bytes(32) + cp["id"]
    pre = (u8(1) + u8(2) + CID + u16(0) + u32(1) + start_er + end + u64(start_t) + u64(end_t) + head(cp) + s + proot
           + kcv(root_end, CID, pe))
    assert len(pre) == 238
    xk = hkdf(root_end, s, lbl("digest extra") + CID + end)
    extras = aead(xk, extras_pt, pre)
    signed = pre + extras + u8(int(present)) + u8(DEPTH) + u32(0) + kid(TK1)
    assert len(signed) == 364
    dh = signed + sign(SEED_TK1, "digest", signed)
    did = H(lbl("digest id") + signed)
    prts = all_parts(did, end_t, bodies, dh)
    # a member present throughout opens the cover wrap with its root and the list with X_W
    assert open_wrap(root_end, s, CID, 3, cp["id"], cw) == xw
    out = {"end time": end_t, "end ER": hx(end), "end root": hx(root_end), "salt S": hx(s), "X_W": hx(xw),
           "list present": present, "cover nodes": [1], "cover wrap item": hx(cw),
           "extras plaintext": hx(extras_pt), "extras key": hx(xk), "digest header": hx(dh), "digest id": hx(did),
           "parts root": hx(proot), "bodies": dump_bodies(bodies), "parts": [hx(p) for p in prts]}
    if present:
        out["list key ML_0"] = hx(ml)
        out["list item"] = hx(bodies[2]["items"])
    return out, prts, did, end_t


run3, run3_parts, did3, end3 = running(3)
run4, run4_parts, did4, end4 = running(4)
# refusals: a list part of 1 entry's worth under L = 0 (re-signed), a running digest's list at 04:00 is
# refused at the header, a digest part of another window end
lp3 = run3_parts[2]
fat = part(4, did3, end3, {"bucket": 0xFD, "index": 0, "count": 1, "n": 1, "items": seq(0x40, 18 + 68)}, b"")
late = part(5, did3, end3 + 3600, {"bucket": 0xFF, "index": 0, "count": 1, "n": 1, "items": ub(run3["cover wrap item"])}, b"")
v22_refused = {
    "03:00 list part with an 86 B item under list length 0": (hx(fat), "Padding"),
    "03:00 cover part naming window end 04:00": (hx(late), "Value"),
}
hdr4 = bytearray(ub(run4["digest header"]))
hdr4[350] = 1
hdr4 = bytes(hdr4[:364]) + sign(SEED_TK1, "digest", bytes(hdr4[:364]))
v22_header_refused = {"04:00 header with the list present": (hx(hdr4), "Value")}

# v21b (c): the join packet plaintext for leaf 7, answering a join request at this community's door
door_in = DOOR["V21b_door_requests"]["value"]["inputs"]
req0 = ub(DOOR["V21b_door_requests"]["value"]["seals"][0]["request"])
assert req0[0:2] == b"\x01\x01" and len(req0) == 1580
SEED_MC = ub(door_in["Mc seed"])
assert pub(SEED_MC) == req0[66:98]
# the same pseudonym, commitments, x-wing key and fields as V21b (a), for this community's cid
jr_body = req0[:2] + CID + req0[34:1516]
jreq = jr_body + sign(SEED_MC, "join request", jr_body)
assert len(jreq) == 1580
req_hash = H(lbl("door request") + jreq)
cert_pre = (u8(1) + CID + jreq[66:98] + jreq[130:162] + jreq[98:130] + u8(1) + u32(1) + u64(t_jn - 10) + kid(TK1)
            + jreq[1410:1474] + jreq[1474:1490])
assert len(cert_pre) == 230
cert = cert_pre + sign(SEED_TK1, "certificate", cert_pre)
per3 = period(t_jn)
path7 = kp.path_keys(7, per3)
assert path7[-1] == r3["root"]
mention_d = hkdf(root_of_e1(period(start_t)), CID, lbl("mention") + start_er)
state = u16(1) + u16(len(grant)) + grant
jp = (u8(1) + CID + u32(7) + er(E3, per3) + u32(3) + u8(DEPTH) + b"".join(path7) + cert + head(jn)
      + r3["read-auth seed"] + mention_d + req_hash + u32(len(state)) + state + u16(0))
jp += sign(SEED_TK1, "join packet sig", jp)
assert len(jp) == 584 + 32 * (DEPTH + 1) + len(state)
ENC, TAG = 1120, 16
padded = jp + bytes(pad_class(ENC + len(jp) + TAG) - ENC - TAG - len(jp))
seal_in = {"suite": {"mode": 0, "kem": 0x647a, "kdf": 1, "aead": 2}, "seed": door_in["joiner x-wing seed"],
           "plaintext": hx(padded),
           "cases": [{"name": "join packet", "info": hx(lbl("join packet") + CID + req_hash),
                      "randomness": hx(seq(0xC0, 64))}], "x25519_low_order_u": []}


def dump_entry(e):
    return {"pos": e["pos"], "time": e["time"], "period": e["period"], "header": hx(e["header"]),
            "body": hx(e["body"]), "entry id": hx(e["id"]), "signature": hx(e["sig"]), "wire": hx(e["wire"])}


def dump_rekey(r, bodies, prts):
    return {"kind": r["kind"], "period": r["period"], "prev": hx(r["prev"]), "caller salt": hx(r["caller salt"]),
            "salt S": hx(r["salt"]), "wrap count": len(r["wraps"]), "parts root": hx(r["parts root"]),
            "root": hx(r["root"]), "KCV": hx(r["KCV"]), "read-auth seed": hx(r["read-auth seed"]),
            "bodies": dump_bodies(bodies), "parts": [hx(p) for p in prts],
            "part sha-256": [hashlib.sha256(p).hexdigest() for p in prts]}


OUT = {
    "chain": {"value": {
        "cid (V28, history off)": hx(CID), "P": P, "members": MEMBERS, "depth": DEPTH,
        "read-auth public key (profile, every rekey)": hx(RA_PUB), "relay write key": hx(WRITE_KEY),
        "fresh draws": "H(\"parts vectors \" || tag || u32 i), tags: first keying, remove, join; ascending node id",
        "leaf 7 draw": hx(JOIN_DRAW), "caller salts": [hx(SALT1), hx(SALT2), hx(SALT3)],
        "entries (genesis, owner start, first keying, requests, checkpoint, remove, join)":
            [dump_entry(e) for e in chain],
        "owner grant (role 5 to K)": hx(grant), "requests plaintext": hx(rq_pt),
        "checkpoint plaintext": hx(cp_pt), "leaf keys after the first keying": {str(j): hx(k) for j, k in leaf_keys_e1.items()},
    }, "source": "script"},
    "V23_parts": {"value": {
        "first keying (E1)": dump_rekey(r1, b1, p1),
        "remove leaves 64 and 200 (E2)": dump_rekey(r2, b2, p2),
        "join leaf 7 (E3)": dump_rekey(r3, b3, p3),
        "refused (with E2's top part 0)": {k: {"part": v[0], "code": v[1]} for k, v in v23_refused.items()},
    }, "source": "script"},
    "V22b_running_digests": {"value": {
        "window start time": start_t, "window start ER": hx(start_er), "end head (the checkpoint)": hx(head(cp)),
        "hour 3": run3, "hour 4": run4,
        "refused (with the digest's top part 0)": {k: {"part": v[0], "code": v[1]} for k, v in v22_refused.items()},
        "refused headers": {k: {"header": v[0], "code": v[1]} for k, v in v22_header_refused.items()},
    }, "source": "script"},
    "V21b_join_packet": {"value": {
        "join request (V21b (a) fields, this cid)": hx(jreq), "request hash": hx(req_hash), "certificate": hx(cert),
        "leaf": 7, "leaf key": hx(path7[0]), "path keys (leaf first)": [hx(k) for k in path7],
        "mention seed (day 20775)": hx(mention_d), "state": hx(state), "packet": hx(jp), "packet length": len(jp),
        "padded plaintext length": len(padded), "joiner x-wing seed": door_in["joiner x-wing seed"],
        "seal randomness": hx(seq(0xC0, 64)),
    }, "source": "script"},
}

if __name__ == "__main__":
    json.dump(OUT, open(sys.argv[1], "w"), indent=1)
    json.dump(seal_in, open(sys.argv[2], "w"), indent=1)
    print("ok", len(p1), len(p2), len(p3), len(jp), len(padded))
