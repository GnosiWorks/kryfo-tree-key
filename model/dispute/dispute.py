#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# V79: two fully valid disputes (spec 0.2 10.7, entry type 0x07), real keys throughout: kind 1 (two claims for
# one live pseudonym) and kind 2 (a claim for a pseudonym the line rolled away from, claim A taken from the
# continuity entry that retired it). a branch off V30 at (0, 1, 100) to (0, 1, 103), sealed under LK of E1.
# x-wing keys from the openssl path of model/xwing (ml-kem-768 + x25519 through the openssl 3.5 cli), seeds
# published; ed25519 and aes-gcm from python cryptography. checks every rule of 10.7 here, written from the
# spec, plus the claim key check (ml-kem-768 modulus check, x25519 not low order).
# run: python3 -I dispute.py [out.json]
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.dirname(HERE)

_src = open(os.path.join(MODEL, "vectors-0.3.py")).read()
T = {"__file__": os.path.join(MODEL, "vectors-0.3.py"), "__name__": "v03"}
exec(compile(_src[:_src.index("# V28 missed-epoch")], "vectors-0.3.py", "exec"), T)
(lbl, H, u8, u16, u32, u64, hx, kid, pub_of, sign, text, sealed_entry) = (T[k] for k in (
    "lbl", "H", "u8", "u16", "u32", "u64", "hx", "kid", "pub_of", "sign", "text", "sealed_entry"))
CID, TK1, SEED_TERM1, REQ_TIME, CTID = T["CID"], T["TK1"], T["SEED_TERM1"], T["REQ_TIME"], T["CTID"]

_TMP = tempfile.TemporaryDirectory()
os.environ["XW_TMP"] = _TMP.name
X = {"__file__": os.path.join(MODEL, "xwing", "tools", "openssl_path.py"), "__name__": "xw"}
_xs = open(X["__file__"]).read()
exec(compile(_xs[:_xs.index("\ndef main(")], "openssl_path.py", "exec"), X)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SRC = ("script: python cryptography 46 (ed25519, hkdf, aes-gcm); x-wing keys: openssl 3.5 cli "
       "(model/xwing/tools/openssl_path.py keygen)")


def seed(name):
    return H(b"ktk V79 " + name.encode())


def xwing_public(s):
    pk_m, pk_x = X["keygen"](s)
    return pk_m + pk_x


# the openssl path still gives the cross-checked xw-1 key (model/xwing/xwing-vectors.json)
_xv = json.load(open(os.path.join(MODEL, "xwing", "xwing-vectors.json")))
assert xwing_public(bytes(range(32))).hex() == _xv["pk"]


def head(sq, eid):
    return u16(0) + u32(1) + u64(sq) + eid


def rollover(old, rk, new, rk_next, xw_seed, last, t, nonce):
    pre = (u8(1) + u8(2) + CID + pub_of(old) + pub_of(rk) + pub_of(new) + H(lbl("rollover") + pub_of(rk_next))
           + H(b"mention key " + pub_of(new)) + xwing_public(xw_seed) + H(b"reply secret " + nonce) + last
           + u64(t) + nonce)
    assert len(pre) == 1512
    m = lbl("rollover") + pre
    out = pre + sign(old, m) + sign(rk, m) + sign(new, m)
    assert len(out) == 1704
    return out


def certificate(mc, rk, name, issued, avatar):
    pre = (u8(1) + CID + pub_of(mc) + H(b"mention key " + pub_of(mc)) + H(lbl("rollover") + pub_of(rk)) + u8(1)
           + u32(1) + u64(issued) + kid(TK1) + text(name, 64) + avatar)
    assert len(pre) == 230
    return pre + sign(SEED_TERM1, lbl("certificate") + pre)


def dispute(kind, line, claimed, cert, cont, removed, a, b):
    removed = sorted(removed)
    out = (u8(1) + u8(kind) + line + claimed + cert + cont + u8(len(removed)) + b"".join(removed)
           + u16(len(a)) + a + u16(len(b)) + b)
    assert len(out) == 393 + 32 * len(removed) + 2 * 1706
    return out


# the 10.7 check, from the spec text
Q = 3329
LOW = set()
for u in (0, 1, 2**255 - 20, 325606250916557431795983626356110631294008115727848805560023387167927233504,
          39382357235489614581723060781553021112529911719440698176882885853963445705823, 2**255 - 19, 2**255 - 18):
    LOW.add(u.to_bytes(32, "little"))


def key_ok(xw):
    m, x = xw[:1184], bytearray(xw[1184:])
    x[31] &= 0x7f
    if bytes(x) in LOW:
        return False
    t = m[:1152]
    for i in range(0, 1152, 3):
        c0 = t[i] | ((t[i + 1] & 0x0f) << 8)
        c1 = (t[i + 1] >> 4) | (t[i + 2] << 4)
        if c0 >= Q or c1 >= Q:
            return False
    return True


def ed_ok(pub, sig, msg):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except Exception:
        return False


def check(pt, term_key, applied):
    assert pt[0] == 1 and pt[1] in (1, 2)
    kind, line, claimed, cert, cont, r = pt[1], pt[2:34], pt[34:66], pt[66:360], pt[360:392], pt[392]
    assert 1 <= r <= 4
    removed = [pt[393 + 32 * i:425 + 32 * i] for i in range(r)]
    assert removed == sorted(removed) and len(set(removed)) == r
    o = 393 + 32 * r
    assert int.from_bytes(pt[o:o + 2], "big") == 1704
    a = pt[o + 2:o + 1706]
    assert int.from_bytes(pt[o + 1706:o + 1708], "big") == 1704
    b = pt[o + 1708:o + 3412]
    assert len(pt) == o + 3412
    assert (cont == bytes(32)) == (kind == 1)
    # certificate: this cid, the claimed key, signed by the term key it names
    assert cert[0] == 1 and cert[1:33] == CID and cert[33:65] == claimed and cert[142:150] == kid(term_key)
    assert ed_ok(term_key, cert[230:], lbl("certificate") + cert[:230])
    assert a != b
    for c in (a, b):
        assert c[0] == 1 and c[1] == 2 and c[2:34] == CID and c[34:66] == claimed
        assert H(lbl("rollover") + c[66:98]) == cert[97:129]
        m = lbl("rollover") + c[:1512]
        for i, k in enumerate((c[34:66], c[66:98], c[98:130])):
            assert ed_ok(k, c[1512 + 64 * i:1576 + 64 * i], m)
        assert key_ok(c[194:1410])
    if kind == 2:
        assert applied == a
    else:
        assert applied is None
    return kind, line, claimed, removed


# kind 1: a line that never rolled over, two claims for its first key
S = {n: seed(n) for n in ("k1 mc", "k1 rk", "k1 new a", "k1 new b", "k1 rk a", "k1 rk b", "k1 xw a", "k1 xw b",
                          "k2 head", "k2 rk0", "k2 mc", "k2 rk1", "k2 new a", "k2 new b", "k2 rk a", "k2 rk b",
                          "k2 xw0", "k2 xw a", "k2 xw b")}
LAST = head(5, CTID)
B = 100  # first position of this branch: apart from the 0.3 to 0.9 chain (V36 and V37 hold 6 to 8)
k1_a = rollover(S["k1 mc"], S["k1 rk"], S["k1 new a"], S["k1 rk a"], S["k1 xw a"], LAST, REQ_TIME + 6000,
                bytes([0xA1]) * 16)
k1_b = rollover(S["k1 mc"], S["k1 rk"], S["k1 new b"], S["k1 rk b"], S["k1 xw b"], LAST, REQ_TIME + 6005,
                bytes([0xB1]) * 16)
k1_cert = certificate(S["k1 mc"], S["k1 rk"], "Ana", 1795000000, bytes([0x5A]) * 16)
MC1 = pub_of(S["k1 mc"])
k1_pt = dispute(1, MC1, MC1, k1_cert, bytes(32), [MC1], k1_a, k1_b)
k1, K1ID = sealed_entry(0x07, B, CTID, REQ_TIME + 6010, k1_pt, bytes([0x61]) * 16)
assert check(k1_pt, TK1, None) == (1, MC1, MC1, [MC1])

# kind 2: head -> mc (continuity C1), mc -> new a (claim A, continuity C2), then claim B for mc
r0 = rollover(S["k2 head"], S["k2 rk0"], S["k2 mc"], S["k2 rk1"], S["k2 xw0"], head(B, K1ID), REQ_TIME + 6100,
              bytes([0xC0]) * 16)
c1, C1ID = sealed_entry(0x06, B + 1, K1ID, REQ_TIME + 6110, u8(1) + r0, bytes([0x62]) * 16)
k2_a = rollover(S["k2 mc"], S["k2 rk1"], S["k2 new a"], S["k2 rk a"], S["k2 xw a"], head(B + 1, C1ID), REQ_TIME + 6200,
                bytes([0xA2]) * 16)
c2, C2ID = sealed_entry(0x06, B + 2, C1ID, REQ_TIME + 6210, u8(1) + k2_a, bytes([0x63]) * 16)
k2_b = rollover(S["k2 mc"], S["k2 rk1"], S["k2 new b"], S["k2 rk b"], S["k2 xw b"], head(B + 1, C1ID), REQ_TIME + 6300,
                bytes([0xB2]) * 16)
k2_cert = certificate(S["k2 mc"], S["k2 rk1"], "Ben", 1795000000 + 6110, bytes([0x5B]) * 16)
HEAD2, MC2, LIVE2 = pub_of(S["k2 head"]), pub_of(S["k2 mc"]), pub_of(S["k2 new a"])
# the certificate the line head had: its rollover commitment is the one r0 opens
assert H(lbl("rollover") + pub_of(S["k2 rk0"])) == certificate(S["k2 head"], S["k2 rk0"], "Ben", 1795000000,
                                                               bytes([0x5B]) * 16)[97:129]
k2_pt = dispute(2, HEAD2, MC2, k2_cert, C2ID, [LIVE2], k2_a, k2_b)
k2, K2ID = sealed_entry(0x07, B + 3, C2ID, REQ_TIME + 6310, k2_pt, bytes([0x64]) * 16)
# claim A is the applied rollover the continuity entry C2 carries, and C2 names the claimed key as its old key
assert bytes.fromhex(c2["plaintext"])[1:] == k2_a
assert bytes.fromhex(c2["plaintext"])[1:][34:66] == MC2
assert check(k2_pt, TK1, bytes.fromhex(c2["plaintext"])[1:]) == (2, HEAD2, MC2, [LIVE2])
# refusals the same check gives
for bad in (lambda: check(k2_pt, TK1, None), lambda: check(k2_pt, TK1, k2_b),
            lambda: check(k1_pt, pub_of(S["k1 mc"]), None)):
    try:
        bad()
        raise SystemExit("a bad dispute passed")
    except AssertionError:
        pass

keys = {n: hx(s) for n, s in S.items()}
pubs = {n: hx(pub_of(s)) for n, s in S.items() if "xw" not in n}
xws = {n: hx(xwing_public(s)) for n, s in S.items() if "xw" in n}
OUT = {
    "about": {"value": "V79 (spec 0.2 10.7): two fully valid disputes with real keys, kind 1 and kind 2; the chain "
                       "branches off V30 at (0, 1, 5) at positions (0, 1, 100) to (0, 1, 103), sealed under LK of E1, term key 1. "
                       "Ed25519 seeds and X-Wing seeds (32 B, SHAKE256 to the ML-KEM-768 d || z and the X25519 "
                       "private key) are published; every claim's X-Wing key is valid. Supersedes V27 for the "
                       "claim key check", "source": "model/dispute/dispute.py"},
    "V79_inputs": {"value": {"cid": hx(CID), "term key 1": hx(TK1), "prev (V30 continuity at (0, 1, 5))": hx(CTID),
                             "ed25519 seeds": {n: s for n, s in keys.items() if "xw" not in n},
                             "ed25519 public keys": pubs,
                             "x-wing seeds": {n: s for n, s in keys.items() if "xw" in n},
                             "x-wing public keys": xws}, "source": SRC},
    "V79_kind1": {"value": dict(k1, **{
        "claim A": hx(k1_a), "claim B": hx(k1_b), "certificate": hx(k1_cert),
        "line head": hx(MC1), "claimed key": hx(MC1), "removed keys": [hx(MC1)], "kind": 1,
        "note": "kind 1 at (0, 1, 100): two valid claims for one live pseudonym that never rolled over (line head = "
                "claimed key = Mc of k1 mc); claims open the certificate's rollover commitment, real X-Wing keys; "
                "valid: verify under term key 1 passes with no applied rollover"}), "source": SRC},
    "V79_kind2": {"value": dict(k2, **{
        "continuity C1": c1, "continuity C2": c2,
        "claim A": hx(k2_a), "claim B": hx(k2_b), "certificate": hx(k2_cert),
        "line head": hx(HEAD2), "claimed key": hx(MC2), "removed keys": [hx(LIVE2)], "kind": 2,
        "note": "kind 2 at (0, 1, 103): the line rolled head -> mc (C1 at (0, 1, 101)) and mc -> new a (claim A, C2 at "
                "(0, 1, 102)); claim B for mc arrives later. continuity field = C2's entry id; claim A = C2's "
                "plaintext after its version byte; removed keys = the line's live key (new a). valid with C2's "
                "rollover as the applied one; refused without it (not held) or with claim B as it"}), "source": SRC},
}
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "dispute.json")
with open(out, "w") as f:
    json.dump(OUT, f, indent=1)
print("kind 1 dispute", hx(K1ID), k1["wire length"], "kind 2 dispute", hx(K2ID), k2["wire length"])
