#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# test vector generator for the Kryfo Tree Key spec 0.2, draft 8: the owner transfer (4.3, amendment 24).
# V44: a transfer at count 1 from the V5 genesis with a new chain and its pin, then rotation 2 on the new chain.
# V45: transfer refusals. V46: held sets on the owner line, the state from chain_toy.py (transfer_sets), each
# object built as a signed entry. V47: a descriptor with a transfer. V48: fork evidence kind 3. V49: owner
# requests in a join packet's state after a transfer.
# reads vectors-0.2.json, vectors-0.4.json and mldsa/mldsa-cross.json, writes vectors-0.9.json. r'_1 to r'_64 of
# V44 come from ML-DSA-65 keys made by openssl 3.5 (genpkey with a seed) and go (crypto/internal/fips140/mldsa,
# through go test -overlay), which must agree; the held sets and the second owner of V48 use made-up r'_j (the
# rules read only the commitments). hashlib, python cryptography (ed25519, hkdf), openssl and go.
# run: python3 -I vectors-0.9.py
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain_toy as toy  # noqa: E402

V2 = json.load(open(os.path.join(HERE, "vectors-0.2.json")))
V4 = json.load(open(os.path.join(HERE, "vectors-0.4.json")))
ML = json.load(open(os.path.join(HERE, "mldsa", "mldsa-cross.json")))
OUT = {}
SRC_TOY = "script: the held-set rule of the toy chain model, each object built as a signed entry"
SRC_CRY = "script: python cryptography, fixed inputs"
SRC_ML = "script: python cryptography, fixed inputs; r'_j from ML-DSA-65 keys by openssl and go, byte-equal"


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
def hkdf(ikm, salt, info): return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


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
def pos_bytes(p): return u16(p[0]) + u32(p[1]) + u64(p[2])
def pos_of(w): return struct.unpack(">HIQ", w[35:49])
def id_of(w): return entry_id(w[:HDR], w[HDR:HDR + struct.unpack(">I", w[133:137])[0]])


def owner_start(term, base, keeper_admin, tkey, voters, time, pinned=GID, rot=0, signer=None):
    signer = signer or SEED_O0
    body = (u8(1) + u8(0) + keeper_admin + tkey + WRITE_KEY + pinned + u16(360) + u16(20) + u16(120)
            + u8(len(voters)) + b"".join(voters))
    h = header(0x03, rot, term, 0, base, time, bytes(32), kid(pub_of(signer)), body)
    sg = entry_sig(signer, h)
    return {"id": entry_id(h, body), "wire": wire(h, body, sg)}


os1 = owner_start(1, GID, ADM[0], pub_of(SEED_TERM1), ADM[1:4], T1_TIME)
assert os1["wire"] == ub(v2("owner_term_start")["wire"])
assert os1["id"] == OSID


# the genesis chain (V2): every O_k, r_k and c_k from S, the salt, O_0 and the V3 keys
class Chain:
    def __init__(self, s, salt, o0, pq):
        self.s_ = [None] + [hkdf(s, salt + o0, lbl("owner key") + u32(j)) for j in range(1, 65)]
        self.o = [o0] + [pub_of(x) for x in self.s_[1:]]
        self.r = [None] + list(pq)
        self.c = [None] * 66
        self.c[65] = bytes(32)
        for j in range(64, 0, -1):
            self.c[j] = H(lbl("owner chain") + self.o[j] + self.r[j] + self.c[j + 1])


R_GEN = [H(lbl("owner pq") + ub(k["pk"])) for k in ML["keys"]]
GEN = Chain(ub(OC["S"]), ub(OC["genesis salt"]), ub(OC["O_0"]), R_GEN)
assert GEN.c[1] == ub(OC["c_1"]) and GEN.c[2] == ub(OC["c_2"]) and GEN.o[1] == ub(OC["O_1"])
assert GEN.r[2] == ub(OC["r_2"]) and GEN.s_[2] == ub(OC["s_2"])


def mldsa_pks(qs):
    # ml-dsa-65 public keys from 32 B seeds, openssl and go; both must agree
    with tempfile.TemporaryDirectory() as t:
        out_ssl = []
        for q in qs:
            pem, der = os.path.join(t, "k.pem"), os.path.join(t, "k.pub")
            subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:" + hx(q),
                            "-out", pem], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER", "-out", der], check=True,
                           capture_output=True)
            spki = open(der, "rb").read()
            assert spki[:-1952] == ub("308207b2300b0609608648016503040312038207a100")
            out_ssl.append(spki[-1952:])
        go = os.path.join(os.path.expanduser("~"), "go1.26.9", "bin", "go")
        env = dict(os.environ, GOTOOLCHAIN="local", PATH=os.path.dirname(go) + os.pathsep + os.environ["PATH"])
        root = subprocess.run([go, "env", "GOROOT"], capture_output=True, text=True, check=True, env=env).stdout.strip()
        ov = os.path.join(t, "overlay.json")
        json.dump({"Replace": {os.path.join(root, "src/crypto/internal/fips140/mldsa/ktk_mldsa_test.go"):
                               os.path.join(HERE, "mldsa", "go", "ktk_mldsa_test.go")}}, open(ov, "w"))
        sin, sout = os.path.join(t, "seeds.json"), os.path.join(t, "out-go.json")
        json.dump({"seeds": [{"k": i + 1, "q_k": hx(q)} for i, q in enumerate(qs)]}, open(sin, "w"))
        subprocess.run([go, "test", "-overlay", ov, "-run", "KTKMLDSA", "-count=1", "crypto/internal/fips140/mldsa"],
                       check=True, capture_output=True, env=dict(env, KTK_IN=sin, KTK_OUT=sout))
        out_go = [ub(k["pk"]) for k in json.load(open(sout))["keys"]]
        assert out_go == out_ssl, "openssl and go disagree"
        ver = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.split()[1]
        gov = subprocess.run([go, "version"], capture_output=True, text=True, env=env).stdout.split()[2]
    return out_ssl, ver, gov


# a successor's chain: S', the new salt and O'_0 (4.3); O'_0 in the hkdf salt as O_0 at creation
class Succ:
    def __init__(self, o0_seed, s, salt, pq=None, name=None):
        self.o0_seed, self.o0, self.s, self.salt = o0_seed, pub_of(o0_seed), s, salt
        self.s_ = [None] + [hkdf(s, salt + self.o0, lbl("owner key") + u32(j)) for j in range(1, 65)]
        self.q = [None] + [hkdf(x, b"", lbl("owner pq key")) for x in self.s_[1:]]
        if pq is None:
            # made-up r'_j: not ml-dsa keys, the rules read only the commitments
            pq = [H(lbl("vector r") + name.encode() + u32(j)) for j in range(1, 65)]
        self.chain = Chain(s, salt, self.o0, pq)


def seed(name): return H(lbl("vector seed") + name.encode())


S_NEW = seq(0x41, 32)
SALT_NEW = seq(0x61, 16)
O0_NEW_SEED = seq(0x71, 32)
PIN_TK = seq(0x91, 32)
pre = Succ(O0_NEW_SEED, S_NEW, SALT_NEW, pq=[bytes(32)] * 64)
PKS, SSL_VER, GO_VER = mldsa_pks(pre.q[1:])
NEW = Succ(O0_NEW_SEED, S_NEW, SALT_NEW, pq=[H(lbl("owner pq") + pk) for pk in PKS])

XFER_TIME = T1_TIME + 500
PIN_TIME = T1_TIME + 400


def transfer_body(revealed, r, nxt, base_pos, base_id, pred, new_o0, new_head, new_salt):
    b = revealed + r + nxt + pos_bytes(base_pos) + base_id + pred + new_o0 + new_head + new_salt
    assert len(b) == 254
    return b


def transfer(n, chain, j, signer_seed, base_pos, base_id, pred, succ, time=XFER_TIME, pin_term=None, pin_tk=None,
             pin_signer=None, pin_named=None, pin_prev=None, pin_count=None, revealed=None, new_head=None,
             new_o0=None, with_pin=True, hdr_signer=None, keeper=None, vset=None, pin_time=PIN_TIME):
    # transfer n revealing index j of `chain`, with the pin: the new owner's owner start at count n on the base
    revealed = revealed or chain.o[j]
    body = transfer_body(revealed, chain.r[j], chain.c[j + 1], base_pos, base_id, pred, new_o0 or succ.o0,
                         new_head or succ.chain.c[1], succ.salt)
    h = header(0x08, n, 0, 0, pred, time, bytes(32), hdr_signer or kid(revealed), body)
    tid = entry_id(h, body)
    pin = owner_start(pin_term if pin_term is not None else base_pos[1] + 1, pin_prev or base_id,
                      keeper or ADM[0], pub_of(pin_tk or PIN_TK), vset or ADM[1:4], pin_time, pin_named or tid,
                      pin_count if pin_count is not None else n, pin_signer or succ.o0_seed)
    trailer = (u8(4) + u16(len(pin["wire"])) + pin["wire"]) if with_pin else b""
    sg = entry_sig(signer_seed, h)
    return {"id": tid, "header": h, "body": body, "sig": sg, "trailer": trailer, "pin": pin,
            "wire": wire(h, body, sg, trailer), "bare": wire(h, body, sg)}


def rotation(k, chain, j, signer_seed, pred, void, time):
    body = chain.o[j] + chain.r[j] + chain.c[j + 1] + u32(void[0]) + u64(void[1]) + pred
    assert len(body) == 140
    h = header(0x02, k, 0, 0, pred, time, bytes(32), kid(chain.o[j]), body)
    return {"id": entry_id(h, body), "wire": wire(h, body, entry_sig(signer_seed, h))}


# V44: the transfer at count 1 on the V6 owner start (the term 1 head), the pin at term 2, then rotation 2 on the
# new chain
x44 = transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW)
assert len(x44["bare"]) == 489 and len(x44["pin"]["wire"]) == 468 and len(x44["wire"]) == 960
r2_44 = rotation(2, NEW.chain, 1, NEW.s_[1], x44["id"], (3, 0), XFER_TIME + 100)
r1_v2 = ub(v2("owner_rotation_1")["wire"])
put("V44_owner_transfer", {
    "inputs": {"S'": hx(S_NEW), "new salt": hx(SALT_NEW), "O'_0 seed": hx(O0_NEW_SEED),
               "pin term key seed": hx(PIN_TK), "transfer time": XFER_TIME, "pin time": PIN_TIME,
               "rotation 2 time": XFER_TIME + 100},
    "new chain": {"O'_0": hx(NEW.o0), "s'_1": hx(NEW.s_[1]), "O'_1": hx(NEW.chain.o[1]), "q'_1": hx(NEW.q[1]),
                  "r'": [hx(x) for x in NEW.chain.r[1:]], "c'_64": hx(NEW.chain.c[64]), "c'_2": hx(NEW.chain.c[2]),
                  "c'_1": hx(NEW.chain.c[1])},
    "ml-dsa": "r'_j = H(LBL(\"owner pq\") || pk'_j), pk'_j from q'_j by openssl %s and %s, byte-equal"
              % (SSL_VER, GO_VER),
    "pin": {"entry id": hx(x44["pin"]["id"]), "wire": hx(x44["pin"]["wire"])},
    "transfer": {"body": hx(x44["body"]), "header": hx(x44["header"]), "entry id": hx(x44["id"]),
                 "signature": hx(x44["sig"]), "trailer": hx(x44["trailer"]), "wire": hx(x44["wire"]),
                 "void position": [0, 1, 1], "wire length, empty trailer": len(x44["bare"])},
    "rotation 2": {"entry id": hx(r2_44["id"]), "wire": hx(r2_44["wire"])},
}, SRC_ML)


# V45: refusals. Each transfer is checked on the genesis (c_1, the genesis id, O_0) with its pin
OTHER = Succ(seed("other owner"), seed("other S'"), seed("other salt")[:16], name="other")
refuse = []


def bad(case, x, err):
    refuse.append({"case": case, "wire": hx(x["wire"]), "error": err})


bad("reveals O_2 at count 1: commitment", transfer(1, GEN, 2, GEN.s_[2], (0, 1, 0), OSID, GID, NEW), "Commitment")
bad("zero new chain head", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW, new_head=bytes(32)),
    "Commitment")
bad("new owner key of small order", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW,
                                             new_o0=u8(1) + bytes(31)), "KeyAtIssue")
bad("new owner key equal to O_1", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW, new_o0=GEN.o[1],
                                           pin_signer=GEN.s_[1]), "Value")
bad("new owner key equal to O_0", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW, new_o0=GEN.o[0],
                                           pin_signer=SEED_O0), "Value")
bad("signed by O_0 instead of O_1", transfer(1, GEN, 1, SEED_O0, (0, 1, 0), OSID, GID, NEW,
                                             hdr_signer=kid(GEN.o[0])), "Signer")
bad("no tag 4", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW, with_pin=False), "Trailer")
bad("pin under another key", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW, pin_signer=OTHER.o0_seed),
    "Signer")
bad("pin naming another id", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW, pin_named=OSID),
    "Predecessor")
bad("pin prev other than the base head id", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, NEW,
                                                     pin_prev=GID), "TermStart")
bad("base head at count 1", transfer(1, GEN, 1, GEN.s_[1], (1, 1, 0), OSID, GID, NEW), "Position")
bad("count 64", transfer(64, GEN, 1, GEN.s_[1], (63, 1, 0), OSID, GID, NEW, pin_count=1), "Position")
r1_wire = ub(v2("owner_rotation_1")["wire"])
bad("count 2 resting on rotation 1 (a base at term 0)", transfer(2, GEN, 2, GEN.s_[2], (1, 0, 0), id_of(r1_wire),
                                                             id_of(r1_wire), NEW, pin_term=1), "Position")
bad("base at the last seq", transfer(1, GEN, 1, GEN.s_[1], (0, 1, 2 ** 64 - 1), OSID, GID, NEW), "Position")
bad("count 1, a term 0 base at seq 5", transfer(1, GEN, 1, GEN.s_[1], (0, 0, 5), GID, GID, NEW), "Position")
bad("count 1, a term 0 base other than the genesis", transfer(1, GEN, 1, GEN.s_[1], (0, 0, 0), OSID, GID, NEW),
    "Position")
# the 0.6 refusals that named trailer tag 4 and evidence kind 3 as unknown, kept with today's answer
qw = ub(v2("quorum_term_start")["wire"])
qt = len(qw) - len(ub(v2("quorum_term_start")["trailer"]))
old_tag4 = qw[:qt] + u8(4) + qw[qt + 1:]
ev1 = ub(v2("fork_evidence_entries")["bytes"])
old_kind3 = ev1[:1] + u8(3) + ev1[2:]
old2 = rotation(2, GEN, 2, GEN.s_[2], x44["id"], (3, 0), XFER_TIME + 100)
o1_start = owner_start(3, OSID, ADM[0], pub_of(seed("K-o1")), ADM[1:4], PIN_TIME + 10, x44["id"], 1, GEN.s_[1])
# kind 3 with a transfer without its pin (m3): still one step per id, and no other trailer
x45 = x44
cosig = u8(1) + u16(72) + seq(0x20, 72)
k3_refused = [
    {"case": "one transfer with and without its pin", "evidence": hx(u8(1) + u8(3) + CID + u32(len(x45["wire"])) +
                                                                     x45["wire"] + u32(len(x45["bare"])) +
                                                                     x45["bare"]), "error": "Evidence"},
    {"case": "a transfer without its pin, with a co-signature in its trailer",
     "evidence": hx(u8(1) + u8(3) + CID + u32(len(x45["bare"]) + 75) +
                    x45["header"] + x45["body"] + x45["sig"] + u16(75) + cosig +
                    u32(len(r1_wire)) + r1_wire), "error": "Trailer"},
]
put("V45_transfer_refusals", {
    "transfers": refuse,
    "kind 3": k3_refused,
    "old chain rotation 2 on the transfer": hx(old2["wire"]), "old chain rotation error": "Commitment",
    "owner start at count 1 by O_1": hx(o1_start["wire"]), "owner start error": "Signer",
    "old 0.6 tag 4": hx(old_tag4), "old 0.6 tag 4 error": "Version",
    "old 0.6 kind 3": hx(old_kind3), "old 0.6 kind 3 error": "Truncated",
    "rule": "each transfer checked on the V5 genesis (commitment c_1, predecessor the genesis id, O(0) = O_0) "
            "with its pin; the rotation against c'_1 of V44 on the V44 transfer; the start as an owner start at "
            "count 1 under O(1) = O'_0, pinned the V44 transfer; the old 0.6 bytes: the V11 quorum start with its "
            "trailer tag 2 made 4 (parsed as an entry), the V12 entries evidence with kind 1 made 3 (read as owner steps); "
            "kind 3: the V44 transfer with and without its pin (one id), and without its pin but with a co-signature "
            "beside the V2 rotation 1, each read as owner steps",
}, SRC_CRY)


# V46: held sets on the owner line, from chain_toy.transfer_sets
NOW = T1_TIME + 86400
seed_of = {"owner": SEED_O0, "K": SEED_ADMIN[0], "A": SEED_ADMIN[1], "B": SEED_ADMIN[2], "C": SEED_ADMIN[3],
           "K0": SEED_TERM1}
SUCC = {}


def vseed(name):
    if name not in seed_of:
        seed_of[name] = seed(name)
    return seed_of[name]


def succ_of(xid):
    if xid not in SUCC:
        SUCC[xid] = Succ(seed("O'_0 " + xid), seed("S' " + xid), seed("salt " + xid)[:16], name=xid)
    return SUCC[xid]


def build_set(objs, known):
    """toy objects to wires; toy term t is term t+1, the toy genesis is the genesis and the term 1 owner start;
    a toy rotation at count k reveals the key of the chain in force, the genesis chain or the new chain of the
    transfer it names; a toy transfer carries its pin, an owner start at its count under its new owner key; a
    toy owner start at count r is signed by O(r) and pins the line's step there"""
    by = dict(known)
    by.update(toy.held(objs))
    real = {"G": OSID}
    wires = {}
    posr = {"G": (0, 1, 0)}

    def chain_of(o):
        if o.chain == "G":
            return GEN, o.count
        return succ_of(o.chain).chain, o.count - by[o.chain].count

    def step_key(sid):
        # (signer seed, public key) of the owner key a step makes
        o = by[sid]
        if o.xfer is not None:
            s = succ_of(o.xfer.get("owner") or o.id)
            return s.o0_seed, s.o0
        ch, j = chain_of(o)
        return ch.s_[j], ch.o[j]

    def make(o):
        if o.id in real:
            return real[o.id]
        if o.rot is not None:
            ch, j = chain_of(o)
            pred = GID if o.pred == "G" else make(by[o.pred])
            r = rotation(o.count, ch, j, ch.s_[j], pred, (o.rot[0] + 1, o.rot[1]), T1_TIME + 1000 + o.count)
            real[o.id], wires[o.id], posr[o.id] = r["id"], r["wire"], (o.count, 0, 0)
            return r["id"]
        if o.xfer is not None:
            ch, j = chain_of(o)
            pred = GID if o.pred == "G" else make(by[o.pred])
            base = by[o.xfer["base"]]
            bid = make(base)
            bpos = posr[base.id]
            assert (bpos[1] - 1, bpos[2] + 1) == o.xfer["void"] and bpos[0] == o.count - 1
            if "named" in o.xfer:
                # a base named at a position it does not have
                bpos = (bpos[0], o.xfer["named"][0] + 1, o.xfer["named"][1])
            p = o.xfer["pin"]
            s = succ_of(o.xfer.get("owner") or o.id)
            if p is None:
                # without its pin, as kind 3 carries it (m3); the pin does not change the transfer's bytes
                x = transfer(o.count, ch, j, ch.s_[j], bpos, bid, pred, s, time=T1_TIME + 1000 + o.count,
                             with_pin=False)
                real[o.id], wires[o.id], posr[o.id] = x["id"], x["bare"], (o.count, 0, 0)
                return x["id"]
            x = transfer(o.count, ch, j, ch.s_[j], bpos, bid, pred, s, time=T1_TIME + 1000 + o.count,
                         pin_term=p.term + 1, pin_tk=vseed(p.keeper), vset=[pub_of(vseed(v)) for v in sorted(p.vset)],
                         pin_time=T1_TIME + 100 * (p.term + 1))
            real[o.id], wires[o.id], posr[o.id] = x["id"], x["wire"], (o.count, 0, 0)
            real[p.id], posr[p.id] = x["pin"]["id"], (p.rots, p.term + 1, 0)
            return x["id"]
        prev = make(by[o.prev])
        term = o.term + 1
        if o.start and o.owner:
            if o.rots == 0:
                pin, signer = GID, SEED_O0
            else:
                step = o.okey or next(x.id for x in objs if x.rot is not None and x.count == o.rots)
                pin = make(by[step])
                signer = step_key(step)[0]
            r = owner_start(term, prev, ADM[0], pub_of(vseed(o.keeper)), [pub_of(vseed(v)) for v in sorted(o.vset)],
                            T1_TIME + 100 * term, pin, o.rots, signer)
        elif o.start:
            assert o.rots == 0 and o.report is None
            lst = owner_list(toy.term_start_of(by[o.prev], by))
            voters = sorted((lst.index(v), vseed(v)) for v in o.votes if v in lst)
            r = quorum(term, prev, vseed(o.signer), pub_of(vseed(o.keeper)), 1, voters, T1_TIME + 100 * term)
        else:
            body = H(lbl("vector salt") + o.id.encode())[:16] + H(lbl("vector body") + o.id.encode())
            k = vseed(o.signer)
            h = header(0x04, o.rots, term, o.seq, prev, T1_TIME + 100 * term + o.seq, bytes(32), kid(pub_of(k)),
                       body)
            r = {"id": entry_id(h, body), "wire": wire(h, body, entry_sig(k, h))}
        real[o.id], wires[o.id], posr[o.id] = r["id"], r["wire"], (o.rots, term, o.seq)
        return r["id"]

    def owner_list(st):
        while not st.owner:
            st = toy.term_start_of(by[st.prev], by)
        return sorted(st.vset)

    for o in objs:
        make(o)
    return real, wires


def quorum(term, base, cand_seed, tkey, reason, voters, time):
    cand = pub_of(cand_seed)
    vm = lbl("vote") + CID + u16(0) + u32(term) + cand + tkey + base + u8(reason)
    pairs = [(i, sign(s, vm)) for i, s in voters]
    body = u8(2) + u8(reason) + cand + tkey + WRITE_KEY
    h = header(0x03, 0, term, 0, base, time, bytes(32), kid(cand), body)
    v = u8(len(pairs)) + b"".join(u8(i) + s for i, s in pairs)
    return {"id": entry_id(h, body), "wire": wire(h, body, entry_sig(cand_seed, h), u8(2) + u16(len(v)) + v)}


def expect(objs, real):
    by = toy.held(objs)
    if toy.frozen(by):
        return {"path": [hx(GID)], "head": hx(GID), "disputed": False, "fork_at": None, "term_start": None,
                "settled": None, "dispute": [], "frozen": True}
    starts = [o for o in by.values() if toy.valid_start(o, by)]
    top, tops = toy.top_starts(starts)
    path = toy.resolve(objs)
    m = lambda i: hx(real[i])
    rpath = [hx(GID)] + [m(i) for i in path]
    out = {"path": rpath, "head": rpath[-1], "disputed": len(tops) > 1, "fork_at": None, "term_start": None,
           "settled": None, "dispute": sorted(m(t.id) for t in tops) if len(tops) > 1 else [], "frozen": False}
    if len(tops) == 1:
        st = tops[0]
        out["term_start"] = m(st.id)
        se = toy.settled(objs)
        out["settled"] = m(se[-1]) if se else hx(GID)
        ops = [o for o in by.values() if not o.start and o.rot is None and o.xfer is None
               and (o.rots, o.term) == (st.rots, top) and o.signer == st.keeper]
        seen = {}
        for o in ops:
            if o.seq in seen and seen[o.seq] != o.id:
                out["fork_at"] = o.seq if out["fork_at"] is None else min(out["fork_at"], o.seq)
            seen.setdefault(o.seq, o.id)
    return out


def ev3(a, b):
    a, b = sorted([a, b], key=id_of)
    return u8(1) + u8(3) + CID + u32(len(a)) + a + u32(len(b)) + b


def is_bare(o): return o.xfer is not None and o.xfer.get("bare")


objects, sets = {}, []
# a base the pin rests on may not be held in a set: it is built from the other sets' objects
KNOWN = {}
for _, objs, _ in toy.transfer_sets():
    KNOWN.update(toy.held(objs))
for flags, objs, want in toy.transfer_sets():
    assert toy.top_start(objs) == want, (flags, toy.top_start(objs), want)
    toy.exhaustive(objs)
    real, wires = build_set(objs, KNOWN)
    for o in objs:
        if not is_bare(o):
            objects[hx(real[o.id])] = hx(wires[o.id])
    s = {"flags": flags, "objects": [hx(real[o.id]) for o in objs if not is_bare(o)]}
    # a transfer without its pin comes only in kind 3, beside the first other step at its count
    ev, covered = [], set()
    for b in [o for o in objs if is_bare(o)]:
        if b.id in covered:
            continue
        mate = next(o for o in objs if o is not b and (o.rot is not None or o.xfer is not None)
                    and o.count == b.count)
        ev.append(hx(ev3(wires[b.id], wires[mate.id])))
        covered |= {b.id, mate.id}
    if ev:
        s["evidence"] = ev
    s.update(expect(objs, real))
    if flags[0] == "transfer: with its pin it counts":
        # the same transfer without its pin: refused, and nothing changes
        bare = [o for o in objs if o.xfer is not None][0]
        w = wires[bare.id]
        n = struct.unpack(">I", w[133:137])[0]
        s["refused"] = [{"wire": hx(w[:HDR + n + 64] + u16(0)), "error": "Trailer"}]
    sets.append(s)
put("V46_owner_line", {
    "now": NOW,
    "genesis": hx(ub(v2("genesis")["header"]) + ub(v2("genesis")["body"]) + ub(v2("genesis")["signature"]) + u16(0)),
    "term 1 owner start": hx(os1["wire"]),
    "rule": "every object in a set is held; any delivery order gives the state listed; a frozen community has no "
            "term start and its path is the genesis; a refused wire is refused with the error listed; the kind 3 "
            "evidence of a set is held too, after its objects: a transfer in it without its pin is a step of the "
            "dispute only",
    "objects": objects, "sets": sets,
}, SRC_TOY)


# V47: descriptors with transfers, the V23a door keys and profile signed by the term key of the last start
def pad_class(n):
    if n <= 4096:
        return ((n + 255) // 256) * 256
    for c in (8192, 16384, 32768, 65536):
        if n <= c:
            return c
    return None


D23 = ub(V4["V23a_descriptor"]["value"]["descriptor"])
GEN_WIRE = ub(v2("genesis")["header"]) + ub(v2("genesis")["body"]) + ub(v2("genesis")["signature"]) + u16(0)
at = 41 + len(GEN_WIRE)
n_os = struct.unpack(">H", D23[at + 2:at + 4])[0]
assert D23[at + 4:at + 4 + n_os] == os1["wire"]
DK_AT = at + 4 + n_os
XW_PK = D23[DK_AT + 14:DK_AT + 14 + 1216]
PROFILE = D23[DK_AT + 3 * 1294:DK_AT + 3 * 1294 + 64 + 4 + 1 + 1 + 2 + 1 + 2]
DAY = V4["inputs"]["value"]["day"]


def door_keys(tk_seed):
    out = b""
    for day in (DAY - 1, DAY, DAY + 1):
        m = CID + u32(day) + u16(0x647A) + XW_PK
        out += kid(XW_PK) + u32(day) + u16(0x647A) + XW_PK + sign(tk_seed, lbl("door key") + m)
    return out


def descriptor(rots, starts, tk_seed, seqno=1):
    b = u8(1) + CID + u64(seqno) + GEN_WIRE + u8(len(rots)) + b"".join(rots)
    b += u8(len(starts)) + b"".join(u16(len(s)) + s for s in starts)
    b += door_keys(tk_seed) + PROFILE + kid(pub_of(tk_seed))
    total = pad_class(len(b) + 64)
    b += bytes(total - len(b) - 64)
    return b + sign(tk_seed, lbl("descriptor") + b)


assert descriptor([], [os1["wire"]], SEED_TERM1) == D23
d47 = descriptor([x44["bare"]], [x44["pin"]["wire"]], PIN_TK)
d47_count0 = descriptor([x44["bare"]], [os1["wire"]], SEED_TERM1)
off = owner_start(2, GID, ADM[0], pub_of(PIN_TK), ADM[1:4], PIN_TIME, x44["id"], 1, O0_NEW_SEED)
d47_prev = descriptor([x44["bare"]], [off["wire"]], PIN_TK)
# the old owner's line: the V2 rotation 1, rotation 2 on it, an owner start at count 1 by O_1
r1_time = struct.unpack(">Q", r1_v2[81:89])[0]
old_r2 = rotation(2, GEN, 2, GEN.s_[2], id_of(r1_v2), (9, 0), r1_time + 10)
TK_OLD = seed("K old line")
s1 = owner_start(2, OSID, ADM[0], pub_of(TK_OLD), ADM[1:4], T1_TIME + 300, id_of(r1_v2), 1, GEN.s_[1])
d47_old = descriptor([r1_v2, old_r2["wire"]], [s1["wire"]], TK_OLD)
# mixed steps: rotation 1, then the old owner hands over at count 2 on its count 1 start
x2 = transfer(2, GEN, 2, GEN.s_[2], (1, 2, 0), s1["id"], id_of(r1_v2), NEW, pin_term=3)
d47_mixed = descriptor([r1_v2, x2["bare"]], [x2["pin"]["wire"]], PIN_TK)
assert len(d47) == 8192
put("V47_descriptor_transfer", {
    "descriptor": hx(d47), "sha-256": hx(H(d47)),
    "refused, start at count 0": hx(d47_count0), "refused, start at count 0 error": "TermStart",
    "refused, pin prev": hx(d47_prev), "refused, pin prev error": "TermStart",
    "old line": hx(d47_old), "dispute count": 1,
    "mixed": hx(d47_mixed), "mixed sha-256": hx(H(d47_mixed)),
    "inputs": "descriptor: the V5 genesis, the V44 transfer with an empty trailer, the V44 pin as its owner start, "
              "the V23a door keys and profile under the pin's term key; refused: the same transfer with the V6 "
              "owner start at count 0, and with an owner start by O'_0 at count 1 whose prev is the genesis id; "
              "old line: the V2 rotation 1, rotation 2 on it (void position (1, 9, 0)) and an owner start by O_1 at "
              "count 1, term 2, on the V6 start: neither it nor the transfer descriptor is newer; mixed: the V2 "
              "rotation 1 and a transfer at count 2 to the V44 new owner on that count 1 start, with its pin at "
              "term 3",
}, SRC_CRY)


# V48: fork evidence kind 3
def evidence3(a, b):
    a, b = sorted([a, b], key=id_of)
    return u8(1) + u8(3) + CID + u32(len(a)) + a + u32(len(b)) + b


y48 = transfer(1, GEN, 1, GEN.s_[1], (0, 1, 0), OSID, GID, OTHER, pin_tk=seed("K other"))
e_two = evidence3(x44["wire"], y48["wire"])
e_rot = evidence3(x44["wire"], r1_v2)
r1b = rotation(1, GEN, 1, GEN.s_[1], GID, (1, 3), r1_time)
e_none = evidence3(r1_v2, r1b["wire"])
e_bare_rot = evidence3(x44["bare"], r1_v2)
e_bare_two = evidence3(x44["wire"], y48["bare"])
assert len(e_rot) == 1377 and len(e_two) == 1962
put("V48_evidence_kind3", {
    "two transfers": hx(e_two), "two transfers length": len(e_two),
    "transfer and rotation": hx(e_rot), "transfer and rotation length": len(e_rot),
    "not evidence": hx(e_none), "not evidence error": "Evidence",
    "transfer without its pin and rotation": hx(e_bare_rot),
    "transfer without its pin and rotation length": len(e_bare_rot),
    "two transfers, one without its pin": hx(e_bare_two), "two transfers, one without its pin length": len(e_bare_two),
    "inputs": "two transfers: the V44 transfer and one at count 1 to another new owner (made-up r'_j), each with "
              "its pin; transfer and rotation: the V44 transfer and the V2 rotation 1; not evidence: the V2 rotation "
              "1 and the same rotation with the void position (0, 1, 3); without its pin (m3): the V44 transfer with an "
              "empty trailer and the V2 rotation 1, and the V44 transfer with the second one with an empty trailer; "
              "items in entry id order",
}, SRC_CRY)


# V49: owner requests in a join packet's state, checked against the V47 descriptor
def request(action, body, signer_seed, made_at, rid, time):
    p = (u8(1) + u8(action) + CID + made_at + kid(pub_of(signer_seed)) + u64(time) + rid + u16(len(body)) + body)
    return p + sign(signer_seed, lbl("request") + p)


ban_body = u8(0) + u8(1) + H(b"line head of some member")
REQ_T = PIN_TIME + 60
q_below = request(4, ban_body, SEED_O0, pos_bytes((0, 1, 0)) + OSID, seq(0x10, 16), REQ_T)
q_void = request(4, ban_body, SEED_O0, pos_bytes((0, 1, 1)) + seq(0x30, 32), seq(0x11, 16), REQ_T)
q_new = request(4, ban_body, O0_NEW_SEED, pos_bytes((1, 2, 0)) + x44["pin"]["id"], seq(0x12, 16), REQ_T)
q_rev = request(4, ban_body, GEN.s_[1], pos_bytes((1, 2, 0)) + x44["pin"]["id"], seq(0x13, 16), REQ_T)
put("V49_join_after_transfer", {
    "O_0 request below the void": hx(q_below), "O_0 request at the void": hx(q_void),
    "O_0 request at the void error": "Position",
    "O'_0 request at count 1": hx(q_new),
    "request by the key the transfer reveals": hx(q_rev), "request by the key the transfer reveals error": "Signer",
    "inputs": "ban requests (7.1 action 4, the V10 body) checked against the V47 descriptor: by O_0 made at the V6 "
              "start (0, 1, 0), below the void (0, 1, 1); by O_0 made at (0, 1, 1); by O'_0 made at the pin "
              "(1, 2, 0); by O_1, the key the transfer reveals, made at the pin",
}, SRC_CRY)

with open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "vectors-0.9.json"), "w") as f:
    json.dump(OUT, f, indent=1)
print("V44 transfer", len(x44["bare"]), "B,", len(x44["wire"]), "B with its pin; V45", len(refuse), "refusals; V46",
      len(sets), "sets; V47", len(d47), "B; V48", len(e_rot), "and", len(e_two), "B")
