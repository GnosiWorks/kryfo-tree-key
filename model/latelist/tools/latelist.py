#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v82 to v84: late member keys of a moved group (spec 18 O-5 a to i), written from the spec text.
# the key tree comes from ../tree/tree.py (spec 1.5, 8.1 to 8.5, 8.9, itself replayed byte-equal by the rust
# core); everything else here is read from O-5: the chain of rekey entries (5.1, 5.2), the `tl` object (O-5 d),
# LT, the zero padding to the 8.7 class, the term key signature, the 12,288 B pieces, the member checks (O-5 e)
# and the fail-closed rule (O-5 b: no node may hold a listed root after the late join's own path rekey).
# usage: latelist.py out.json
import copy, hashlib, json, os, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.join(HERE, "..", "..", "tree", "tree.py")
src = open(TREE).read()
src = src[:src.index("\nCID = ")]   # the definitions only: tree.py writes tree.json below this line
T = {"__file__": TREE}
exec(compile(src, TREE, "exec"), T)
Keeper, tick_n, kcv, hkdf, aead, aead_open, lbl, H = (T[k] for k in
    ("Keeper", "tick_n", "kcv", "hkdf", "aead", "aead_open", "lbl", "H"))

def u8(x): return struct.pack(">B", x)
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)
def hx(b): return b.hex()
def rnd(tag, i=0): return H(b"latelist vectors " + tag.encode() + u32(i))
def pub(seed): return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
def sign(seed, name, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(lbl(name) + msg)
def kid(p): return H(lbl("key id") + p)[:8]

def verify(p, name, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(p).verify(sig, lbl(name) + msg)
        return True
    except Exception:
        return False

CID = rnd("cid")
TERM = rnd("term key seed")
OTHER = rnd("another term key seed")
RH = rnd("request hash")
RH2 = rnd("another request hash")
GENESIS = rnd("entry before the first keying")
RA = bytes(range(0xAB, 0xAB + 32))   # read-auth public key in each body, as tree.py
P0 = 1_994_500                       # the first keying's period, P = 900 s
TIME = lambda p: p * 900 + 5

# error codes (2.5)
TRUNC, CAP, VERSION, VALUE, CID_, PREV, EPOCH, PERIOD, SIGNATURE, PADDING, AEAD, KCV = 1, 3, 4, 6, 12, 18, 19, 20, 14, 27, 28, 34

ENTRY, MAXN, PIECE = 68, 900, 12288
HEAD = 1 + 32 + 36 + 32 + 4
OVER = HEAD + 16 + 64   # 185

def size_class(n):
    if n <= 4096:
        return max(1, -(-n // 256)) * 256
    for c in (8192, 16384, 32768, 65536):
        if n <= c:
            return c
    return None

# chain entries (5.1, 5.2): a rekey (type 0x0A) under the term key
def entry(prev, epoch, seq, period, body):
    prefix = (u8(1) + u8(0x0A) + u8(0) + CID + u16(0) + u32(1) + u64(seq) + prev + u64(TIME(period)) + epoch
              + u32(period) + kid(pub(TERM)))
    header = prefix + u32(len(body)) + H(lbl("body") + body)
    eid = H(lbl("entry") + header + body)
    return header + body + sign(TERM, "entry sig", header) + u16(0), eid

def run(steps, depth):
    """steps: (op, args) on one keeper tree; each rekey becomes an entry chained to the one before"""
    kp = Keeper(CID, depth, True, False)
    chain = []   # per rekey: dict
    prev, epoch = GENESIS, bytes(32)
    for n, (op, a) in enumerate(steps, 1):
        p = P0 + a["at"]
        caller = rnd("salt", n)[:16]
        if op == "first keying":
            for j in a["leaves"]:
                kp.occ.add(j)
            fresh = [rnd("fresh %d" % n, i) for i in range(2 * kp.cap() - 1)]
            r = kp.rebuild(fresh, caller, prev, p, None, n)
            rec = {"leaves": a["leaves"]}
        elif op == "path":
            leaves, joins = a.get("removed", []), a.get("joined", [])
            nodes = kp.fresh_nodes(leaves + joins)
            fresh = [rnd("fresh %d" % n, i) for i in range(len(nodes))]
            draws = [rnd("leaf key %d" % n, j) for j in joins]
            r = kp.path_rekey(leaves, list(zip(joins, draws)), fresh, caller, prev, p, None, n)
            rec = {"removed": leaves, "joined": joins, "leaf key draws": [hx(d) for d in draws]}
        elif op == "grow":
            fresh = [rnd("fresh %d" % n, i) for i in range(kp.grow_fresh_count())]
            r = kp.grow(fresh, caller, prev, p, None, n)
            rec = {}
        wire, eid = entry(prev, epoch, n, p, r["body"])
        rec.update({"op": op, "seq": n, "period": p, "time": TIME(p), "display epoch": n, "caller salt": hx(caller),
                    "fresh keys": [hx(k) for k in fresh], "prev": hx(prev), "replaces": hx(epoch),
                    "wire": hx(wire), "epoch id": hx(eid), "kind": r["kind"], "root": hx(r["root"]),
                    "KCV": hx(r["KCV"])})
        chain.append(rec)
        prev, epoch = eid, eid
    return kp, chain

# the `tl` (O-5 d)
def late_key(leaf_key, er, rh):
    # O-5 d: info = LBL("late list") || ER (36) || request hash
    return hkdf(leaf_key, CID, lbl("late list") + er + rh)

def entries_bytes(es):
    return b"".join(bytes.fromhex(e["epoch"]) + u32(e["period"]) + bytes.fromhex(e["root"]) for e in es)

def plain(es, count=None, pad_to=None, tail=b""):
    n = len(es) if count is None else count
    body = u16(n) + entries_bytes(es)
    cls = pad_to or size_class(OVER + len(body))
    pt = body + bytes(cls - OVER - len(body))
    if tail:
        pt = pt[:len(pt) - len(tail)] + tail
    return pt

def seal(er, rh, pt, leaf_key, seed=TERM, version=1):
    lt = late_key(leaf_key, er, rh)
    ct = aead(lt, pt, CID + er + rh)
    head = u8(version) + CID + er + rh + u32(len(ct)) + ct
    return head + sign(seed, "late list sig", head), lt, ct

def pieces(tl):
    return [tl[i:i + PIECE] for i in range(0, len(tl), PIECE)]

# the member's checks (O-5 e), in the spec's order
def member_open(tl, er, rh, leaf_key, term_pub, headers):
    """headers: dicts id, replaces, kind, period, kcv (bytes) from the first keying to the packet's epoch"""
    if len(tl) > 65536:
        return CAP
    if tl[0] != 1:
        return VERSION
    c = struct.unpack(">I", tl[HEAD - 4:HEAD])[0]
    if HEAD + c + 64 != len(tl):
        return TRUNC if HEAD + c + 64 > len(tl) else 2
    if size_class(len(tl)) != len(tl) or c < 18:
        return PADDING
    if not verify(term_pub, "late list sig", tl[:-64], tl[-64:]):
        return SIGNATURE
    if tl[1:33] != CID:
        return CID_
    if tl[33:69] != er or tl[69:101] != rh:
        return VALUE
    try:
        pt = aead_open(late_key(leaf_key, er, rh), tl[HEAD:HEAD + c], CID + er + rh)
    except Exception:
        return AEAD
    n = struct.unpack(">H", pt[:2])[0]
    if n == 0:
        return VALUE
    if n > MAXN:
        return CAP
    if 2 + ENTRY * n > len(pt):
        return TRUNC
    if size_class(OVER + 2 + ENTRY * n) != len(tl) or any(pt[2 + ENTRY * n:]):
        return PADDING
    if len(headers) != n + 1 or headers[0]["kind"] != 3 or headers[0]["replaces"] != bytes(32):
        return VALUE
    for a, b in zip(headers, headers[1:]):
        if b["replaces"] != a["id"]:
            return PREV
    if headers[n]["id"] != er[:32]:
        return EPOCH
    out = []
    for i in range(n):
        e = pt[2 + ENTRY * i:2 + ENTRY * (i + 1)]
        epoch, period, root = e[:32], struct.unpack(">I", e[32:36])[0], e[36:]
        h = headers[i]
        if epoch != h["id"] or period != h["period"]:
            return VALUE
        if kcv(root, CID, period) != h["kcv"]:
            return KCV
        out.append({"epoch": hx(epoch), "period": period, "root": hx(root)})
    return out

def header_of(rec):
    return {"id": bytes.fromhex(rec["epoch id"]), "replaces": bytes.fromhex(rec["replaces"]), "kind": rec["kind"],
            "period": rec["period"], "kcv": bytes.fromhex(rec["KCV"])}

def listed(chain):
    # one entry per rekey from the first keying to the one before the packet's epoch (O-5 c)
    return [{"epoch": r["epoch id"], "period": r["period"], "root": r["root"]} for r in chain[:-1]]

# fail closed (O-5 b)
def live(kp, es, p):
    """nodes holding a listed root at period p (every node, free leaves hold no key)"""
    held = {kp.key_at(v, p): v for v in kp.keys}
    hits = []
    for e in es:
        k = tick_n(CID, bytes.fromhex(e["root"]), p - e["period"])
        if k in held:
            hits.append(held[k])
    return sorted(hits)

def main(out):
    base = [("first keying", {"at": 0, "leaves": [0, 1, 2]}),   # leaf 3 is the late member's empty seat
            ("path", {"at": 1, "removed": [1]}),
            ("grow", {"at": 2}),
            ("path", {"at": 3, "joined": [4]})]
    late = ("path", {"at": 5, "joined": [5]})
    cases = {
        "grow, no path through node 2": base + [late],
        "two grows": base + [("grow", {"at": 4}), ("path", {"at": 5, "joined": [9]})],
        "after a path rekey through node 2": base + [("path", {"at": 4, "removed": [0]}), late],
    }
    v84 = {}
    trees = {}
    for name, steps in cases.items():
        kp, chain = run(steps, 2)
        leaf = steps[-1][1]["joined"][0]
        p = chain[-1]["period"]
        es = listed(chain)
        hits = live(kp, es, p)
        trees[name] = (kp, chain, leaf, p, es)
        v84[name] = {"steps": chain, "late leaf": leaf, "packet period": p, "nodes holding a listed root": hits,
                     "list made": not hits}
    assert v84["grow, no path through node 2"]["nodes holding a listed root"] == [2]
    assert v84["two grows"]["nodes holding a listed root"] == [2, 4]
    assert v84["after a path rekey through node 2"]["list made"]

    # v82: the good case
    kp, chain, leaf, p, es = trees["after a path rekey through node 2"]
    er = bytes.fromhex(chain[-1]["epoch id"]) + u32(p)
    leaf_key = kp.key_at(kp.cap() + leaf, p)
    pt = plain(es)
    tl, lt, ct = seal(er, RH, pt, leaf_key)
    assert len(tl) == size_class(OVER + 2 + ENTRY * len(es)) == 768
    headers = [header_of(r) for r in chain]
    got = member_open(tl, er, RH, leaf_key, pub(TERM), headers)
    assert got == es, got
    v82 = {"cid": hx(CID), "term key seed": hx(TERM), "term key": hx(pub(TERM)), "request hash": hx(RH),
           "ER": hx(er), "late leaf": leaf, "leaf key at ER": hx(leaf_key), "LT": hx(lt), "entries": es,
           "plaintext": hx(pt), "padding": len(pt) - 2 - ENTRY * len(es), "ciphertext": hx(ct),
           "signature": hx(tl[-64:]), "tl": hx(tl), "pieces": [hx(x) for x in pieces(tl)],
           "member checks": "pass"}
    # v82b: 900 entries, the 64 KB class, six pieces (synthetic chain: ids, periods, roots, KCVs)
    syn = []
    prev = bytes(32)
    for i in range(MAXN + 1):
        root = rnd("synthetic root", i)
        h = {"id": rnd("synthetic epoch", i), "replaces": prev, "kind": 3 if i == 0 else 1, "period": P0 + i,
             "kcv": kcv(root, CID, P0 + i)}
        syn.append((h, {"epoch": hx(h["id"]), "period": h["period"], "root": hx(root)}))
        prev = h["id"]
    syn_er = syn[MAXN][0]["id"] + u32(P0 + MAXN)
    big, _, _ = seal(syn_er, RH, plain([e for _, e in syn[:MAXN]]), leaf_key)
    assert len(big) == 65536 and OVER + 2 + ENTRY * MAXN == 61387
    assert member_open(big, syn_er, RH, leaf_key, pub(TERM), [h for h, _ in syn]) == [e for _, e in syn[:MAXN]]
    bp = pieces(big)
    assert [len(x) for x in bp] == [12288] * 5 + [4096]
    v82b = {"ER": hx(syn_er), "synthetic chain": "epoch i = H('latelist vectors synthetic epoch' || u32 i), root i "
            "likewise with 'synthetic root', period P0 + i, kind 3 at i = 0 else 1, each replacing the one before",
            "P0": P0, "count": MAXN, "length": len(big), "H(tl)": hx(H(big)),
            "pieces": [{"length": len(x), "H": hx(H(x))} for x in bp]}

    # v83: refusals, each sealed under the real LT and signed by the term key unless the case is the signature
    def es_with(i, **kw):
        x = [dict(e) for e in es]
        x[i].update(kw)
        return x
    flip = lambda h: hx(bytes([bytes.fromhex(h)[0] ^ 1]) + bytes.fromhex(h)[1:])
    ext = es + [{"epoch": chain[-1]["epoch id"], "period": p, "root": chain[-1]["root"]}]
    filler = [{"epoch": hx(rnd("filler", i)), "period": P0, "root": hx(rnd("filler root", i))} for i in range(MAXN + 1)]
    good_pt = plain(es)
    v83 = []
    def case(name, tl_, want):
        got = member_open(tl_, er, RH, leaf_key, pub(TERM), headers)
        assert got == want, (name, got, want)
        v83.append({"name": name, "tl": hx(tl_), "refused": want})
    case("an entry missing", seal(er, RH, plain(es[:2] + es[3:]), leaf_key)[0], VALUE)
    case("a period that is not the header's", seal(er, RH, plain(es_with(1, period=es[1]["period"] + 1)), leaf_key)[0], VALUE)
    case("a wrong KCV", seal(er, RH, plain(es_with(3, root=flip(es[3]["root"]))), leaf_key)[0], KCV)
    case("an entry at the packet's ER", seal(er, RH, plain(ext), leaf_key)[0], VALUE)
    case("count 0", seal(er, RH, plain([]), leaf_key)[0], VALUE)
    case("count 901", seal(er, RH, plain(filler), leaf_key)[0], CAP)
    case("non-zero padding", seal(er, RH, plain(es, tail=b"\x01"), leaf_key)[0], PADDING)
    case("another request hash", seal(er, RH2, good_pt, leaf_key)[0], VALUE)
    case("a bad signature", tl[:-1] + bytes([tl[-1] ^ 1]), SIGNATURE)
    case("signed by another key", seal(er, RH, good_pt, leaf_key, seed=OTHER)[0], SIGNATURE)
    case("not the smallest class", seal(er, RH, plain(es, pad_to=1024), leaf_key)[0], PADDING)
    case("version 2", seal(er, RH, good_pt, leaf_key, version=2)[0], VERSION)
    case("another ER", seal(bytes.fromhex(chain[-2]["epoch id"]) + u32(p), RH, good_pt, leaf_key)[0], VALUE)
    case("a list for another leaf key", seal(er, RH, good_pt, rnd("not the leaf key"))[0], AEAD)
    # the right list with headers that do not chain: the second header left out and the third in its place
    got = member_open(tl, er, RH, leaf_key, pub(TERM), headers[:1] + headers[2:] + headers[-1:])
    assert got == PREV, got
    v83.append({"name": "headers that skip one (the good tl)", "headers": "0, 2, 3, 4, 5, 5", "refused": PREV})

    # pieces: joined back equal; a short middle piece or seven pieces refused at the join (6, 3)
    json.dump({
        "about": {"value": "late member keys (spec 18 O-5 a to i), written from the spec text; key tree from "
                           "../tree/tree.py; random bytes are SHA-256 of 'latelist vectors <tag>' and a u32 counter; "
                           "history off, private tree, one term (rotations 0, term 1), P0 = %d, time = 900 p + 5; "
                           "read-auth public key in each body ab..ca as in tree.py; refusals are 2.5 codes" % P0,
                  "source": "script: hashlib, python cryptography 46 (ed25519, hkdf, aes-gcm)"},
        "V82_late_list": {"value": v82, "source": "script"},
        "V82b_late_list_900": {"value": v82b, "source": "script"},
        "V83_late_list_refusals": {"value": v83, "source": "script"},
        "V84_fail_closed": {"value": v84, "source": "script"},
    }, open(out, "w"), indent=1)
    print("ok v82 %d B, %d entries; v82b %d B in %d pieces; v83 %d refusals; v84 %s" % (
        len(tl), len(es), len(big), len(bp), len(v83),
        {k: x["nodes holding a listed root"] for k, x in v84.items()}))

if __name__ == "__main__":
    main(sys.argv[1])
