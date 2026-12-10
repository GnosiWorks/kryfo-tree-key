#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# test vector generator for the Kryfo Tree Key spec 0.2: refusals of non-canonical bytes (one rule broken per
# vector), quorum starts with a trigger proof in the trailer (tag 3), and held sets with the state they resolve
# to, taken from the held-set rule of chain_toy.py mapped onto signed entries.
# reads vectors-0.2.json and vectors-0.4.json for shared inputs, writes vectors-0.6.json.
# hashlib (stdlib) and python cryptography (ed25519 rfc 8032 signing) only.
# run: python3 -I vectors-0.6.py
import hashlib
import json
import os
import random
import struct
import sys
import unicodedata

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain_toy as toy  # noqa: E402

V2 = json.load(open(os.path.join(HERE, "vectors-0.2.json")))
V4 = json.load(open(os.path.join(HERE, "vectors-0.4.json")))
OUT = {}
SRC_CRY = "script: python cryptography 46 (ed25519 rfc 8032 signing)"
SRC_TOY = "script: the held-set rule of the toy chain model, each object built as a signed entry"


def put(name, value, source):
    OUT[name] = {"value": value, "source": source}


def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def H(b): return hashlib.sha256(b).digest()
def u8(x): return struct.pack(">B", x)
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)
def hx(b): return b.hex()
def ub(h): return bytes.fromhex(h)
def seq(a, n): return bytes((a + i) & 0xFF for i in range(n))
def kid(pub): return H(lbl("key id") + pub)[:8]


def pub_of(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(seed, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def v2(k): return V2[k]["value"]


KEYS = v2("keys")
SEED_O0 = ub(KEYS["O_0 seed"])
SEED_TERM1 = ub(KEYS["term key 1 seed"])
SEED_TERM2 = ub(KEYS["term key 2 seed"])
SEED_ADMIN = [ub(s) for s in KEYS["admin seeds K,A,B,C"]]
O0, TK1, TK2 = pub_of(SEED_O0), pub_of(SEED_TERM1), pub_of(SEED_TERM2)
ADM = [pub_of(s) for s in SEED_ADMIN]
CID = ub(v2("genesis")["cid"])
GID = ub(v2("genesis")["entry id"])
OSID = ub(v2("owner_term_start")["entry id"])
E1 = ub(v2("rekey")["epoch id E1 = entry id"])
RQID = ub(v2("requests_entry")["entry id"])
T1_TIME = 1795000000
REQ_TIME = T1_TIME + 600
WRITE_KEY = seq(0xE0, 32)
HDR = 169


# envelope
def header(typ, rot, term, sq, prev, time, eid, signer, body, flags=0, period=0):
    h = (u8(1) + u8(typ) + u8(flags) + CID + u16(rot) + u32(term) + u64(sq) + prev + u64(time) + eid
         + u32(period) + signer)
    h += u32(len(body)) + H(lbl("body") + body)
    assert len(h) == HDR
    return h


def entry_id(h, body): return H(lbl("entry") + h + body)
def entry_sig(seed, h): return sign(seed, lbl("entry sig") + h)
def wire(h, body, sig, trailer=b""): return h + body + sig + u16(len(trailer)) + trailer
def vote_msg(term, cand, tkey, base, rsn): return lbl("vote") + CID + u16(0) + u32(term) + cand + tkey + base + u8(rsn)


def votes_item(pairs):
    v = u8(len(pairs)) + b"".join(u8(i) + s for i, s in pairs)
    return u8(2) + u16(len(v)) + v


def quorum(term, base, cand_seed, tkey, reason, voters, time, epoch, trigger=b""):
    """voters: (index, seed) sorted by index"""
    cand = pub_of(cand_seed)
    vm = vote_msg(term, cand, tkey, base, reason)
    pairs = [(i, sign(s, vm)) for i, s in voters]
    body = u8(2) + u8(reason) + cand + tkey + WRITE_KEY
    assert len(body) == 98
    h = header(0x03, 0, term, 0, base, time, epoch, kid(cand), body)
    sg = entry_sig(cand_seed, h)
    trailer = votes_item(pairs) + trigger
    return {"vote message": vm, "votes": pairs, "body": body, "header": h, "id": entry_id(h, body), "sig": sg,
            "trailer": trailer, "wire": wire(h, body, sg, trailer)}


def owner_start(term, base, keeper_admin, tkey, voters, time, pinned=GID):
    body = (u8(1) + u8(0) + keeper_admin + tkey + WRITE_KEY + pinned + u16(360) + u16(20) + u16(120)
            + u8(len(voters)) + b"".join(voters))
    h = header(0x03, 0, term, 0, base, time, bytes(32), kid(O0), body)
    sg = entry_sig(SEED_O0, h)
    return {"body": body, "header": h, "id": entry_id(h, body), "sig": sg, "wire": wire(h, body, sg)}


# the builders reproduce the shared vectors before they make new ones
os1 = owner_start(1, GID, ADM[0], TK1, ADM[1:4], T1_TIME)
assert os1["wire"] == ub(v2("owner_term_start")["wire"])
q1 = quorum(2, RQID, SEED_ADMIN[1], TK2, 1, [(1, SEED_ADMIN[2]), (2, SEED_ADMIN[3])], REQ_TIME + 7 * 3600, E1)
assert q1["wire"] == ub(v2("quorum_term_start")["wire"])

# trailer tag 3: trigger proofs
# hand-off (6.5): the old term key signs cid, rotations, old term, base, candidate admin key, new term key
ALL3 = [(0, SEED_ADMIN[1]), (1, SEED_ADMIN[2]), (2, SEED_ADMIN[3])]
ho_msg = lbl("hand-off") + CID + u16(0) + u32(1) + RQID + ADM[1] + TK2
ho_sig = sign(SEED_TERM1, ho_msg)
ho_item = u8(3) + u16(65) + u8(1) + ho_sig
qh = quorum(2, RQID, SEED_ADMIN[1], TK2, 4, ALL3, REQ_TIME + 7 * 3600, E1, ho_item)
assert len(qh["wire"]) == V2["sizes"]["value"]["quorum start, 3 votes, hand-off proof"]
V38 = {}
V38["hand-off"] = {
    "vote message": hx(qh["vote message"]), "votes (index, signature)": [[i, hx(s)] for i, s in qh["votes"]],
    "hand-off message": hx(ho_msg), "hand-off signature": hx(ho_sig), "body": hx(qh["body"]),
    "header": hx(qh["header"]), "entry id": hx(qh["id"]), "candidate signature": hx(qh["sig"]),
    "trailer": hx(qh["trailer"]), "wire": hx(qh["wire"]), "wire length": len(qh["wire"]),
}


# keeper lost report (6.6): standalone 119 B; in the trailer kind 2, then bytes 39 to 118 of the standalone
# report as they are (time, signer kid, signature)
def lost(signer_seed, time):
    fields = CID + u16(0) + u32(1) + u64(time) + kid(pub_of(signer_seed))
    sg = sign(signer_seed, lbl("keeper lost") + fields)
    standalone = u8(1) + fields + sg
    assert len(standalone) == 119
    item = u8(3) + u16(81) + u8(2) + standalone[39:]
    assert standalone[39:] == u64(time) + kid(pub_of(signer_seed)) + sg
    return standalone, item, sg


for name, seed in (("keeper lost, O_0", SEED_O0), ("keeper lost, the lost keeper's admin key", SEED_ADMIN[0])):
    sa, item, lsig = lost(seed, REQ_TIME + 3600)
    ql = quorum(2, RQID, SEED_ADMIN[1], TK2, 3, ALL3, REQ_TIME + 7 * 3600, E1, item)
    V38[name] = {
        "report signer": hx(pub_of(seed)), "report time": REQ_TIME + 3600, "lost report": hx(sa),
        "vote message": hx(ql["vote message"]), "votes (index, signature)": [[i, hx(s)] for i, s in ql["votes"]],
        "body": hx(ql["body"]), "header": hx(ql["header"]), "entry id": hx(ql["id"]),
        "trailer value": hx(item[3:]), "candidate signature": hx(ql["sig"]), "trailer": hx(ql["trailer"]),
        "wire": hx(ql["wire"]), "wire length": len(ql["wire"]),
    }
# refusal: the report value with the signer kid before the time parses, and fails FK-0 (no key has that kid)
sa, _, lsig = lost(SEED_O0, REQ_TIME + 3600)
swapped = u8(3) + u16(81) + u8(2) + sa[47:55] + sa[39:47] + sa[55:]
qs = quorum(2, RQID, SEED_ADMIN[1], TK2, 3, ALL3, REQ_TIME + 7 * 3600, E1, swapped)
V38["refused: signer kid before time"] = {"wire": hx(qs["wire"]), "error": "Trigger",
                                          "state": "term 1 stays in force"}
put("V38_trailer_tag3", V38, SRC_CRY)

# refusals: one rule broken per vector
REFUSE = []


def refuse(obj, rule, error, base, bad):
    assert base != bad
    REFUSE.append({"object": obj, "rule": rule, "error": error, "valid": hx(base), "refused": hx(bad)})


def at(b, i, x):
    b = bytearray(b)
    b[i] = x
    return bytes(b)


osw = os1["wire"]
qw = q1["wire"]
qtrail = len(qw) - len(q1["trailer"])
refuse("entry", "version byte 1", "Version", osw, at(osw, 0, 2))
refuse("entry", "unused flag bits zero", "Reserved", osw, at(osw, 2, 0x02))
refuse("entry", "nothing after the last field", "Trailing", osw, osw + b"\x00")
refuse("entry", "body hash matches the body", "Body", osw, at(osw, HDR, osw[HDR] ^ 1))
refuse("entry", "trailer tags known", "Tag", qw, at(qw, qtrail, 5))
refuse("entry", "vote indices ascending, no repeats", "Order", qw, at(qw, qtrail + 4 + 65, 1))
refuse("entry", "vote count 1 to 4", "Votes", qw, at(qw, qtrail + 3, 0))
gb = ub(v2("genesis")["body"])
refuse("genesis body", "reserved bytes zero", "Reserved", gb, at(gb, 114, 1))
refuse("genesis body", "booleans 0 or 1", "Value", gb, at(gb, 82, 2))
refuse("genesis body", "version byte 1", "Version", gb, at(gb, 81, 2))
refuse("term start body", "kind 1 or 2", "Value", os1["body"], at(os1["body"], 0, 3))
small = bytes([1]) + bytes(31)  # the identity point: small order
refuse("term start body", "keys at issue canonical and not of small order", "KeyAtIssue", os1["body"],
       os1["body"][:34] + small + os1["body"][66:])
cert = ub(v2("certificate")["bytes"])
NAME = 150
refuse("certificate", "no zero before the padding", "Text", cert, at(cert, NAME + 4, ord("x")))
nfd = unicodedata.normalize("NFD", "René").encode()
assert unicodedata.normalize("NFC", nfd.decode()) != nfd.decode()
refuse("certificate", "text in Unicode NFC", "Text", cert, cert[:NAME] + nfd + bytes(64 - len(nfd)) + cert[NAME + 64:])
refuse("certificate", "version byte 1", "Version", cert, at(cert, 0, 2))


def request(action, body, signer_seed, made_at, rid, time):
    pre = (u8(1) + u8(action) + CID + made_at + kid(pub_of(signer_seed)) + u64(time) + rid + u16(len(body)) + body)
    return pre + sign(signer_seed, lbl("request") + pre)


heads = sorted([H(b"line head of some member"), H(b"line head of another member")])
assert heads[1][0] > 0
head_os = u16(0) + u32(1) + u64(0) + OSID
rq2 = request(4, u8(0) + u8(2) + heads[0] + heads[1], SEED_ADMIN[1], head_os, seq(0x11, 16), REQ_TIME)
second = 1 + 1 + 32 + 46 + 8 + 8 + 16 + 2 + 2 + 32
refuse("request", "keys in one action sorted ascending, no repeats", "Order", rq2, at(rq2, second, heads[0][0] - 1 if heads[0][0] > 0 else 0))
vm = q1["vote message"]
vote = u8(1) + vm[len(lbl("vote")):] + kid(ADM[2]) + q1["votes"][0][1]
assert len(vote) == 208
refuse("vote", "version byte 1", "Version", vote, at(vote, 0, 2))
lsa, _, _ = lost(SEED_O0, REQ_TIME + 3600)
refuse("lost report", "version byte 1", "Version", lsa, at(lsa, 0, 2))
refuse("lost report", "nothing after the last field", "Trailing", lsa, lsa + b"\x00")
ev = ub(v2("fork_evidence_entries")["bytes"])
refuse("evidence", "kind 1 to 3", "Value", ev, at(ev, 1, 4))


def size_class(n):
    if n <= 4096:
        return max(1, -(-n // 256)) * 256
    for c in (8192, 16384, 32768, 65536):
        if n <= c:
            return c


desc = ub(V4["V23a_descriptor"]["value"]["descriptor"])
bigger = size_class(len(desc) + 1)
assert size_class(len(desc)) == len(desc) and bigger > len(desc)
# padding is zeros before the signature: a larger class than the smallest that fits
refuse("descriptor", "the smallest size class that fits", "Padding", desc,
       desc[:-64] + bytes(bigger - len(desc)) + desc[-64:])

put("refusals_noncanonical", REFUSE, SRC_CRY)

# held sets: objects to state
NOW = T1_TIME + 86400
seed_of = {"owner": SEED_O0, "K": SEED_ADMIN[0], "A": SEED_ADMIN[1], "B": SEED_ADMIN[2], "C": SEED_ADMIN[3],
           "K0": SEED_TERM1}


def seed(name):
    if name not in seed_of:
        seed_of[name] = H(lbl("vector seed") + name.encode())
    return seed_of[name]


def build_set(objs):
    """toy objects to wires; toy term t is term t+1, the toy genesis is the genesis and the term 1 owner start"""
    by = {o.id: o for o in objs}
    by["G"] = toy.G
    real = {"G": OSID}
    wires = {}

    def owner_list(st):
        # the voter list votes index into: the owner start the chain of quorum starts comes from
        while not st.owner:
            st = toy.term_start_of(by[st.prev], by)
        return sorted(st.vset)

    def make(o):
        if o.id in real:
            return real[o.id]
        prev = make(by[o.prev])
        term = o.term + 1
        if o.start and o.owner:
            r = owner_start(term, prev, ADM[0], pub_of(seed(o.keeper)), [pub_of(seed(v)) for v in sorted(o.vset)],
                            T1_TIME + 100 * term)
            w, i = r["wire"], r["id"]
        elif o.start:
            lst = owner_list(toy.term_start_of(by[o.prev], by))
            voters = sorted((lst.index(v), seed(v)) for v in o.votes if v in lst)
            r = quorum(term, prev, seed(o.signer), pub_of(seed(o.keeper)), 1, voters, T1_TIME + 100 * term, bytes(32))
            w, i = r["wire"], r["id"]
        else:
            body = H(lbl("vector salt") + o.id.encode())[:16] + H(lbl("vector body") + o.id.encode())
            k = seed(o.signer)
            h = header(0x04, 0, term, o.seq, prev, T1_TIME + 100 * term + o.seq, bytes(32), kid(pub_of(k)), body)
            w, i = wire(h, body, entry_sig(k, h)), entry_id(h, body)
        real[o.id] = i
        wires[o.id] = w
        return i

    for o in objs:
        make(o)
    return real, wires


def expect(objs, real):
    by = {o.id: o for o in objs}
    by["G"] = toy.G
    starts = [o for o in by.values() if toy.valid_start(o, by)]
    top, tops = toy.top_starts(starts)
    path = toy.resolve(objs)
    m = lambda i: hx(real[i])
    rpath = [hx(GID)] + [m(i) for i in path]
    out = {"path": rpath, "head": rpath[-1], "disputed": len(tops) > 1, "fork_at": None, "term_start": None,
           "settled": None, "dispute": sorted(m(t.id) for t in tops) if len(tops) > 1 else []}
    if len(tops) == 1:
        st = tops[0]
        out["term_start"] = m(st.id)
        se = toy.settled(objs)
        out["settled"] = m(se[-1]) if se else hx(GID)
        ops = [o for o in by.values() if not o.start and o.term == top and o.signer == st.keeper]
        seen = {}
        for o in ops:
            if o.seq in seen and seen[o.seq] != o.id:
                out["fork_at"] = o.seq if out["fork_at"] is None else min(out["fork_at"], o.seq)
            seen.setdefault(o.seq, o.id)
    return out


rng = random.Random(7)
OBJECTS = {}
SETS = []
seen_flags = {}
while len(SETS) < 24:
    objs, flags = toy.scenario(rng)
    key = tuple(sorted(flags))
    if seen_flags.get(key, 0) >= 2:
        continue
    seen_flags[key] = seen_flags.get(key, 0) + 1
    real, wires = build_set(objs)
    for o in objs:
        OBJECTS[hx(real[o.id])] = hx(wires[o.id])
    s = {"flags": sorted(flags), "objects": [hx(real[o.id]) for o in objs]}
    s.update(expect(objs, real))
    SETS.append(s)
small = [toy.E("k1", 0, 1, "G", "K0"), toy.E("k2", 0, 2, "k1", "K0"), toy.E("r2", 0, 2, "k1", "K0"),
         toy.E("T1a", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1a"),
         toy.E("a1", 1, 1, "T1a", "K1a"), toy.E("x3", 0, 3, "k2", "K0")]
real, wires = build_set(small)
for o in small:
    OBJECTS[hx(real[o.id])] = hx(wires[o.id])
s = {"flags": ["small fork set, every order"], "objects": [hx(real[o.id]) for o in small]}
s.update(expect(small, real))
SETS.append(s)
# amendment 17 case 2: two or more owner starts and a quorum start at one term. The quorum start's base is
# below the owner bases, so the old rule (quorum starts stay in the dispute) gives a shorter path
E = toy.E
k_chain = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0"), E("k3", 0, 3, "k2", "K0"), E("k4", 0, 4, "k3", "K0")]
quorum_low = E("T1a", 1, 0, "k1", "A", start=True, votes=("A", "B"), keeper="K1a")
def own(name, base, keeper):
    return E(name, 1, 0, base, "owner", start=True, owner=True, keeper=keeper, vset=("A", "B", "C"))
CASE2 = [
    (["owner starts on two bases, a quorum start below them"],
     k_chain + [quorum_low, own("O1a", "k3", "K1o"), own("O1b", "k4", "K1p")]),
    (["owner starts on one base, a quorum start and its entries below them"],
     k_chain + [quorum_low, E("a1", 1, 1, "T1a", "K1a"), E("a2", 1, 2, "a1", "K1a"),
                own("O1a", "k3", "K1o"), own("O1b", "k3", "K1p")]),
    (["three owner starts, a quorum start below them"],
     k_chain + [quorum_low, own("O1a", "k2", "K1o"), own("O1b", "k3", "K1p"), own("O1c", "k4", "K1q")]),
]
for flags, objs in CASE2:
    by = {o.id: o for o in objs}
    by["G"] = toy.G
    starts = [o for o in by.values() if toy.valid_start(o, by)]
    assert any(not o.owner for o in toy.top_starts(starts)[1] + [quorum_low]) and toy.valid_start(quorum_low, by)
    real, wires = build_set(objs)
    for o in objs:
        OBJECTS[hx(real[o.id])] = hx(wires[o.id])
    s = {"flags": flags, "objects": [hx(real[o.id]) for o in objs]}
    s.update(expect(objs, real))
    assert s["disputed"] and len(s["dispute"]) >= 2
    SETS.append(s)
put("held_sets", {
    "now": NOW,
    "genesis": hx(ub(v2("genesis")["header"]) + ub(v2("genesis")["body"]) + ub(v2("genesis")["signature"]) + u16(0)),
    "term 1 owner start": hx(osw),
    "rule": "every object in a set is held; any delivery order gives the state listed",
    "objects": OBJECTS, "sets": SETS,
}, SRC_TOY)

with open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "vectors-0.6.json"), "w") as f:
    json.dump(OUT, f, indent=1)
print("refusals", len(REFUSE), "held sets", len(SETS), "objects", len(OBJECTS))
