#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# test vector generator for the Kryfo Tree Key spec 0.2, draft 6: held sets for amendments 20 and 21.
# V39: no start rests on an outranked term (amendment 20). V40: an owner-signed keeper lost report is voided at
# the quorum start's own position (amendment 21), with rotation 1 carrying the void position.
# the state of each set comes from chain_toy.py (dead_sets, void_sets), each object built as a signed entry.
# reads vectors-0.2.json for shared inputs, writes vectors-0.7.json.
# hashlib (stdlib) and python cryptography (ed25519 rfc 8032 signing) only.
# run: python3 -I vectors-0.7.py
import hashlib
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain_toy as toy  # noqa: E402

V2 = json.load(open(os.path.join(HERE, "vectors-0.2.json")))
OUT = {}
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
SEED_ADMIN = [ub(s) for s in KEYS["admin seeds K,A,B,C"]]
ADM = [pub_of(s) for s in SEED_ADMIN]
OC = v2("owner_chain")
SEED_O1 = ub(OC["s_1"])
assert pub_of(SEED_O1) == ub(OC["O_1"])
CID = ub(v2("genesis")["cid"])
GID = ub(v2("genesis")["entry id"])
OSID = ub(v2("owner_term_start")["entry id"])
T1_TIME = 1795000000
WRITE_KEY = seq(0xE0, 32)
HDR = 169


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
    cand = pub_of(cand_seed)
    vm = vote_msg(term, cand, tkey, base, reason)
    pairs = [(i, sign(s, vm)) for i, s in voters]
    body = u8(2) + u8(reason) + cand + tkey + WRITE_KEY
    h = header(0x03, 0, term, 0, base, time, epoch, kid(cand), body)
    sg = entry_sig(cand_seed, h)
    trailer = votes_item(pairs) + trigger
    return {"id": entry_id(h, body), "wire": wire(h, body, sg, trailer)}


def owner_start(term, base, keeper_admin, tkey, voters, time, pinned=GID):
    body = (u8(1) + u8(0) + keeper_admin + tkey + WRITE_KEY + pinned + u16(360) + u16(20) + u16(120)
            + u8(len(voters)) + b"".join(voters))
    h = header(0x03, 0, term, 0, base, time, bytes(32), kid(pub_of(SEED_O0)), body)
    sg = entry_sig(SEED_O0, h)
    return {"id": entry_id(h, body), "wire": wire(h, body, sg)}


# the builders reproduce the shared vectors before they make new ones
os1 = owner_start(1, GID, ADM[0], pub_of(SEED_TERM1), ADM[1:4], T1_TIME)
assert os1["wire"] == ub(v2("owner_term_start")["wire"])


def lost_item(signer_seed, term, time):
    # keeper lost report (6.6) in a trailer: kind 2, then bytes 39 to 118 of the standalone report
    fields = CID + u16(0) + u32(term) + u64(time) + kid(pub_of(signer_seed))
    standalone = u8(1) + fields + sign(signer_seed, lbl("keeper lost") + fields)
    assert len(standalone) == 119
    return u8(3) + u16(81) + u8(2) + standalone[39:]


def rotation_1(void_term, void_seq, time):
    # rotation 1 (4.2) on the genesis, with the void position (0, void term, void seq)
    body = ub(OC["O_1"]) + ub(OC["r_1"]) + ub(OC["c_2"]) + u32(void_term) + u64(void_seq) + GID
    assert len(body) == 140
    h = header(0x02, 1, 0, 0, GID, time, bytes(32), kid(ub(OC["O_1"])), body)
    return {"id": entry_id(h, body), "wire": wire(h, body, entry_sig(SEED_O1, h))}


r1 = ub(v2("owner_rotation_1")["wire"])
assert rotation_1(1, 2, struct.unpack(">Q", r1[81:89])[0])["wire"] == r1

NOW = T1_TIME + 86400
seed_of = {"owner": SEED_O0, "K": SEED_ADMIN[0], "A": SEED_ADMIN[1], "B": SEED_ADMIN[2], "C": SEED_ADMIN[3],
           "K0": SEED_TERM1}
REPORT_SIGNER = {"owner": SEED_O0, "admin": SEED_ADMIN[0]}


def seed(name):
    if name not in seed_of:
        seed_of[name] = H(lbl("vector seed") + name.encode())
    return seed_of[name]


def build_set(objs):
    """toy objects to wires; toy term t is term t+1, the toy genesis is the genesis and the term 1 owner start;
    a toy rotation is rotation 1 with its void position mapped the same way"""
    by = {o.id: o for o in objs}
    by["G"] = toy.G
    real = {"G": OSID}
    wires = {}

    def owner_list(st):
        while not st.owner:
            st = toy.term_start_of(by[st.prev], by)
        return sorted(st.vset)

    def make(o):
        if o.id in real:
            return real[o.id]
        if o.rot is not None:
            r = rotation_1(o.rot[0] + 1, o.rot[1], T1_TIME + 1000)
            real[o.id], wires[o.id] = r["id"], r["wire"]
            return r["id"]
        prev = make(by[o.prev])
        term = o.term + 1
        if o.start and o.owner:
            r = owner_start(term, prev, ADM[0], pub_of(seed(o.keeper)), [pub_of(seed(v)) for v in sorted(o.vset)],
                            T1_TIME + 100 * term)
        elif o.start:
            lst = owner_list(toy.term_start_of(by[o.prev], by))
            voters = sorted((lst.index(v), seed(v)) for v in o.votes if v in lst)
            # the lost keeper's term is the base's term; its admin key is the one that runs that keeper
            base_term = by[o.prev].term + 1
            trig = lost_item(REPORT_SIGNER[o.report], base_term, T1_TIME + 100 * term - 50) if o.report else b""
            r = quorum(term, prev, seed(o.signer), pub_of(seed(o.keeper)), 3 if o.report else 1, voters,
                       T1_TIME + 100 * term, bytes(32), trig)
        else:
            body = H(lbl("vector salt") + o.id.encode())[:16] + H(lbl("vector body") + o.id.encode())
            k = seed(o.signer)
            h = header(0x04, 0, term, o.seq, prev, T1_TIME + 100 * term + o.seq, bytes(32), kid(pub_of(k)), body)
            r = {"id": entry_id(h, body), "wire": wire(h, body, entry_sig(k, h))}
        real[o.id], wires[o.id] = r["id"], r["wire"]
        return r["id"]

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
        ops = [o for o in by.values() if not o.start and o.rot is None and o.term == top and o.signer == st.keeper]
        seen = {}
        for o in ops:
            if o.seq in seen and seen[o.seq] != o.id:
                out["fork_at"] = o.seq if out["fork_at"] is None else min(out["fork_at"], o.seq)
            seen.setdefault(o.seq, o.id)
    return out


def held_sets(cases, label):
    objects, sets = {}, []
    for flags, objs, want in cases:
        assert toy.top_start(objs) == want, (flags, toy.top_start(objs), want)
        toy.exhaustive(objs)
        real, wires = build_set(objs)
        for o in objs:
            objects[hx(real[o.id])] = hx(wires[o.id])
        s = {"flags": flags, "objects": [hx(real[o.id]) for o in objs]}
        s.update(expect(objs, real))
        sets.append(s)
    put(label, {
        "now": NOW,
        "genesis": hx(ub(v2("genesis")["header"]) + ub(v2("genesis")["body"]) + ub(v2("genesis")["signature"])
                      + u16(0)),
        "term 1 owner start": hx(os1["wire"]),
        "rule": "every object in a set is held; any delivery order gives the state listed",
        "objects": objects, "sets": sets,
    }, SRC_TOY)


held_sets(toy.dead_sets(), "V39_outranked_base")
held_sets(toy.void_sets(), "V40_lost_report_void")

with open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "vectors-0.7.json"), "w") as f:
    json.dump(OUT, f, indent=1)
print("V39 sets", len(OUT["V39_outranked_base"]["value"]["sets"]), "V40 sets",
      len(OUT["V40_lost_report_void"]["value"]["sets"]))
