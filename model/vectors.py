#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# test vector generator for the Kryfo Tree Key spec 0.2: test vectors and size sums.
# hashlib/hmac (stdlib) and python cryptography (hkdf, aes-gcm, ed25519 signing) only.
# ed25519 accept/refuse answers here follow the spec rule, computed by the small curve code below,
# never by a library's verify.
# run: python3 -I vectors.py out.json
import hashlib
import hmac
import json
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

OUT = {}


def put(name, value, source):
    OUT[name] = {"value": value, "source": source}


SRC_STD = "script: hashlib, hmac"
SRC_CRY = "script: python cryptography 46 (hkdf, aes-gcm, ed25519 rfc 8032 signing)"
SRC_CURVE = "script: own ed25519 curve code, checked against cryptography's signing"


def lbl(x):
    return b"ktk/1 " + x.encode() + b"\x00"


def H(b):
    return hashlib.sha256(b).digest()


def hkdf(ikm, salt, info, n=32):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)


def u8(x): return struct.pack(">B", x)
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)


def seq(start, n):
    return bytes((start + i) & 0xFF for i in range(n))


def hx(b):
    return b.hex()


def kid(pub):
    return H(lbl("key id") + pub)[:8]


# ed25519 curve code
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)  # sqrt(-1)


def inv(x): return pow(x, P - 2, P)


def xrecover(y):
    xx = (y * y - 1) * inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * I % P
    if (x * x - xx) % P != 0:
        return None
    return x


def add(p1, p2):
    (x1, y1), (x2, y2) = p1, p2
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * inv(1 + t) % P
    y3 = (y1 * y2 + x1 * x2) * inv(1 - t) % P
    return (x3, y3)


ID = (0, 1)


def mul(k, pt):
    r, q = ID, pt
    while k > 0:
        if k & 1:
            r = add(r, q)
        q = add(q, q)
        k >>= 1
    return r


By = 4 * inv(5) % P
Bx = xrecover(By)
if Bx & 1:
    Bx = P - Bx
BASE = (Bx, By)


def enc(pt):
    x, y = pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def dec_raw(b):
    # returns (point, canonical) or (None, False); rfc 8032 5.1.3 plus the y < p check
    v = int.from_bytes(b, "little")
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    canonical = y < P
    y %= P
    x = xrecover(y)
    if x is None:
        return None, False
    if x == 0 and sign == 1:
        return (0, y), False
    if (x & 1) != sign:
        x = P - x
    return (x, y), canonical


def small_order(pt):
    return mul(8, pt) == ID


def ktk_verify(pub, msg, sig):
    # the 2.1 rule: canonical A and R, neither small order, S < L, cofactorless equation
    A, ca = dec_raw(pub)
    R, cr = dec_raw(sig[:32])
    if A is None or R is None or not ca or not cr:
        return False, "non-canonical or not a point"
    if small_order(A) or small_order(R):
        return False, "small order"
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False, "S not below L"
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    ok = mul(S, BASE) == add(R, mul(k, A))
    return ok, "equation" if ok else "equation fails"


def cofactored(pub, msg, sig):
    A, _ = dec_raw(pub)
    R, _ = dec_raw(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    return mul(8, mul(S, BASE)) == mul(8, add(R, mul(k, A)))


def expand(seed):
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little"), h[32:]


def sign_with_nonce(seed, msg, r):
    a, _ = expand(seed)
    A = enc(mul(a, BASE))
    R = enc(mul(r % L, BASE))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % L
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


def sign_det(seed, msg):
    a, prefix = expand(seed)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little")
    return sign_with_nonce(seed, msg, r)


def pub_of(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(seed, msg):
    s = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    assert s == sign_det(seed, msg), "curve code disagrees with cryptography"
    assert enc(mul(expand(seed)[0], BASE)) == pub_of(seed)
    ok, why = ktk_verify(pub_of(seed), msg, s)
    assert ok, why
    return s


# self checks of the constants
assert mul(L, BASE) == ID and BASE != ID
assert enc(BASE).hex() == "5866666666666666666666666666666666666666666666666666666666666666"

# torsion: find an order-8 point
torsion = None
for y in range(2, 200):
    x = xrecover(y)
    if x is None:
        continue
    T = mul(L, (x, y))
    if mul(4, T) != ID:
        torsion = T
        break
assert torsion is not None and mul(8, torsion) == ID
small = [mul(i, torsion) for i in range(8)]
assert len({enc(s) for s in small}) == 8
small_enc = sorted(hx(enc(s)) for s in small)
# non-canonical encodings of small-order points: y + p below 2^255, and x = 0 with the sign bit set
noncanon = []
for s in small:
    x, y = s
    if y + P < 2**255:
        for sb in (0, 1):
            v = (y + P) | (sb << 255)
            noncanon.append(hx(v.to_bytes(32, "little")))
    if x == 0:
        v = y | (1 << 255)
        noncanon.append(hx(v.to_bytes(32, "little")))
noncanon = sorted(set(noncanon))
for e in noncanon:
    pt, c = dec_raw(bytes.fromhex(e))
    assert not c
put("ed25519_small_order_canonical", small_enc, SRC_CURVE + "; [8]T = identity checked")
put("ed25519_small_order_noncanonical", noncanon, SRC_CURVE)
put("ed25519_L", hex(L), "RFC 8032 5.1")

# fixed keys
SEED_O0 = seq(0x01, 32)
SEED_TERM1 = seq(0x21, 32)
SEED_ADMIN = [seq(0x41 + 0x10 * i, 32) for i in range(4)]   # admin keys: keeper K, voters A, B, C
SEED_TERM2 = seq(0x81, 32)
O0 = pub_of(SEED_O0)
ADM = [pub_of(s) for s in SEED_ADMIN]
TK1 = pub_of(SEED_TERM1)
TK2 = pub_of(SEED_TERM2)
put("keys", {
    "O_0 seed": hx(SEED_O0), "O_0": hx(O0), "kid(O_0)": hx(kid(O0)),
    "term key 1 seed": hx(SEED_TERM1), "term key 1": hx(TK1),
    "term key 2 seed": hx(SEED_TERM2), "term key 2": hx(TK2),
    "admin seeds K,A,B,C": [hx(s) for s in SEED_ADMIN], "admin keys K,A,B,C": [hx(a) for a in ADM],
}, SRC_CRY)

# owner chain
GSALT = seq(0xA0, 16)
S_CHAIN = seq(0xC0, 32)


# ml-dsa-65 public keys for q_1..q_64, cross-checked by openssl, go and rustcrypto (mldsa/tools/run.sh)
MLDSA = json.load(open(__import__("os").path.join(__import__("os").path.dirname(__file__), "mldsa", "mldsa-cross.json")))
assert MLDSA["ok"] and len(MLDSA["keys"]) == 64


def owner_chain():
    s, O, q, pq, r = {}, {}, {}, {}, {}
    for k in range(1, 65):
        s[k] = hkdf(S_CHAIN, GSALT + O0, lbl("owner key") + u32(k))
        O[k] = pub_of(s[k])
        q[k] = hkdf(s[k], b"", lbl("owner pq key"))
        row = MLDSA["keys"][k - 1]
        assert row["k"] == k and row["q_k"] == hx(q[k]) and row["agree"]
        pq[k] = bytes.fromhex(row["pk"])
        assert len(pq[k]) == 1952
        r[k] = H(lbl("owner pq") + pq[k])
    c = {65: bytes(32)}
    for k in range(64, 0, -1):
        c[k] = H(lbl("owner chain") + O[k] + r[k] + c[k + 1])
    return s, O, q, pq, r, c


s_k, O_k, q_k, pq_k, r_k, c_k = owner_chain()
put("owner_chain", {
    "S": hx(S_CHAIN), "genesis salt": hx(GSALT), "O_0": hx(O0),
    "s_1": hx(s_k[1]), "O_1": hx(O_k[1]), "q_1": hx(q_k[1]), "r_1": hx(r_k[1]),
    "s_2": hx(s_k[2]), "O_2": hx(O_k[2]), "q_2": hx(q_k[2]), "r_2": hx(r_k[2]),
    "s_64": hx(s_k[64]), "O_64": hx(O_k[64]), "q_64": hx(q_k[64]), "r_64": hx(r_k[64]),
    "c_64": hx(c_k[64]), "c_2": hx(c_k[2]), "c_1": hx(c_k[1]),
    "ML-DSA-65 public keys": "model/mldsa/mldsa-cross.json (all 64, with q_k)",
}, SRC_CRY + "; ml-dsa-65 keys from mldsa-cross.json")
put("mldsa65_keys_from_q", {"q_1": hx(q_k[1]), "pk_1 sha256": H(pq_k[1]).hex(), "pk_1 first 32 B (rho)": hx(pq_k[1][:32]),
                            "q_64": hx(q_k[64]), "pk_64 sha256": H(pq_k[64]).hex(), "paths": MLDSA["paths"]},
    "cross-checked: " + "; ".join(MLDSA["paths"]))
# another O_0 gives another s_k, so another chain (its r_k would need its own ml-dsa keys, not made here)
O0b = pub_of(seq(0x02, 32))
s1b = hkdf(S_CHAIN, GSALT + O0b, lbl("owner key") + u32(1))
assert s1b != s_k[1]
put("owner_chain_other_O0", {"O_0": hx(O0b), "s_1": hx(s1b), "O_1": hx(pub_of(s1b))}, SRC_CRY)

# envelope
HDR_PREFIX = 133
HDR = 169


def header(typ, cid, rot, term, sq, prev, time, eid, period, signer, body, flags=0):
    h = (u8(1) + u8(typ) + u8(flags) + cid + u16(rot) + u32(term) + u64(sq) + prev + u64(time)
         + eid + u32(period) + signer)
    assert len(h) == HDR_PREFIX
    h += u32(len(body)) + H(lbl("body") + body)
    assert len(h) == HDR
    return h


def entry_id(h, body):
    return H(lbl("entry") + h + body)


def entry_sig(seed, h):
    return sign(seed, lbl("entry sig") + h)


def wire(h, body, sig, trailer=b""):
    return h + body + sig + u16(len(trailer)) + trailer


# genesis (the slot holds c_1 of the pinned chain with the reserve)
TYPE_PRIVATE, HIST_ON = 1, 1
# clock period P u16 at offset 83: 0 with history on (no clock); 30 reserved bytes
gbody = O0 + c_k[1] + GSALT + u8(TYPE_PRIVATE) + u8(1) + u8(HIST_ON) + u16(0) + bytes(30)
assert len(gbody) == 115
CID = H(lbl("genesis") + gbody)
gh = header(0x01, bytes(32), 0, 0, 0, bytes(32), 0, bytes(32), 0, kid(O0), gbody)
gid = entry_id(gh, gbody)
gsig = entry_sig(SEED_O0, gh)
put("genesis", {"body": hx(gbody), "cid": hx(CID), "header": hx(gh), "entry id": hx(gid),
                   "signature": hx(gsig)}, SRC_CRY)

# owner rotation 1 (not used by the entries below, which stay at rotations 0)
VOID_TERM, VOID_SEQ = 1, 2
rot_body = O_k[1] + r_k[1] + c_k[2] + u32(VOID_TERM) + u64(VOID_SEQ) + gid
assert len(rot_body) == 140
assert H(lbl("owner chain") + rot_body[:32] + rot_body[32:64] + rot_body[64:96]) == c_k[1]
ROT_TIME = 1795500000
roth = header(0x02, CID, 1, 0, 0, gid, ROT_TIME, bytes(32), 0, kid(O_k[1]), rot_body)
rotid = entry_id(roth, rot_body)
rotsig = entry_sig(s_k[1], roth)
put("owner_rotation_1", {"body": hx(rot_body), "header": hx(roth), "entry id": hx(rotid), "signature": hx(rotsig),
                         "wire": hx(wire(roth, rot_body, rotsig)), "wire length": len(wire(roth, rot_body, rotsig))},
    SRC_CRY)

# owner term start, term 1, voters A, B, C
T_MIN, STEP_MIN, WAIT_S = 360, 20, 120
WRITE_KEY = seq(0xE0, 32)  # profile field, any 32 bytes in a vector
# owner start pins the newest rotation by entry id; with no rotation yet, the genesis entry id
os_body = (u8(1) + u8(0) + ADM[0] + TK1 + WRITE_KEY + gid + u16(T_MIN) + u16(STEP_MIN) + u16(WAIT_S)
           + u8(3) + ADM[1] + ADM[2] + ADM[3])
assert len(os_body) == 137 + 96
T1_TIME = 1795000000
osh = header(0x03, CID, 0, 1, 0, gid, T1_TIME, bytes(32), 0, kid(O0), os_body)
osid = entry_id(osh, os_body)
ossig = entry_sig(SEED_O0, osh)
put("owner_term_start", {"body": hx(os_body), "header": hx(osh), "entry id": hx(osid),
                         "signature": hx(ossig), "wire": hx(wire(osh, os_body, ossig))}, SRC_CRY)

# second valid signature for the same unsigned entry (another nonce): same entry id
sig_b = sign_with_nonce(SEED_O0, lbl("entry sig") + osh, 0x1234567890ABCDEF)
okb, _ = ktk_verify(O0, lbl("entry sig") + osh, sig_b)
assert okb and sig_b != ossig
Ed25519PublicKey.from_public_bytes(O0).verify(sig_b, lbl("entry sig") + osh)
put("same_entry_two_signatures", {"signature 1": hx(ossig), "signature 2": hx(sig_b),
                                  "entry id (both)": hx(osid), "expected": "one entry, no evidence"}, SRC_CURVE)

# a term-1 entry, then a quorum start for term 2 on base = that entry
REQ_TIME = T1_TIME + 600


def request(action, body, signer_seed, made_at, rid, time):
    pre = (u8(1) + u8(action) + CID + made_at + kid(pub_of(signer_seed)) + u64(time) + rid
           + u16(len(body)) + body)
    assert len(pre) == 114 + len(body)
    return pre + sign(signer_seed, lbl("request") + pre)


head_os = u16(0) + u32(1) + u64(0) + osid
ban_body = u8(0) + u8(1) + H(b"line head of some member")
req = request(4, ban_body, SEED_ADMIN[1], head_os, seq(0x10, 16), REQ_TIME)
put("request_ban", {"bytes": hx(req), "length": len(req)}, SRC_CRY)

# epoch root and keys for sealing: rekey at (0,1,1) makes epoch E1
R1 = seq(0x55, 32)
S1 = seq(0x66, 16)
p0 = 0


def kcv(root, period):
    return hmac.new(root, lbl("root check") + CID + u32(period), hashlib.sha256).digest()[:16]


def ra_seed(root, salt):
    return hkdf(root, salt, lbl("read-auth") + CID)


def wrap_key(u, salt, kind, context, child):
    return hkdf(u, salt, lbl("wrap") + CID + u8(kind) + context + u32(child))


def aead(key, pt, aad):
    return AESGCM(key).encrypt(bytes(12), pt, aad)


# rekey header body (kind 1, history on with link)
prev_ck = seq(0x77, 32)
prev_hs = seq(0x55, 32)
# the history key is the epoch's history secret; the link carries the previous CK and history secret
hist_key = hkdf(R1, S1, lbl("history") + CID + osid)
link = aead(hist_key, prev_ck + prev_hs, CID + osid)
assert len(link) == 80
child_key = seq(0x88, 32)
node_key = seq(0x99, 32)
wk = wrap_key(child_key, S1, 1, osid, 3)
wrap_item = u32(3) + aead(wk, node_key, CID + u8(1) + osid + u32(3))
assert len(wrap_item) == 52


def mth(leaves):
    # rfc 6962 merkle tree hash
    if len(leaves) == 0:
        return H(b"")
    if len(leaves) == 1:
        return H(b"\x00" + leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return H(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


part_bodies = [wrap_item, u32(5) + aead(wrap_key(child_key, S1, 1, osid, 5), node_key, CID + u8(1) + osid + u32(5))]
root = mth(part_bodies)
ra_pub = seq(0xAB, 32)  # profile: the read-auth public key derived from ra_seed; any 32 bytes here
# first keying of the tree: kind 3, no previous epoch, so no history link (the link above is a standalone vector)
rk_body = (S1 + u8(3) + u32(1) + u8(17) + u32(2) + u16(2) + root + ra_pub + kcv(R1, p0)
           + u8(0))
assert len(rk_body) == 109
rkh = header(0x0A, CID, 0, 1, 1, osid, T1_TIME + 60, bytes(32), p0, kid(TK1), rk_body)
E1 = entry_id(rkh, rk_body)
rksig = entry_sig(SEED_TERM1, rkh)
put("rekey", {"root R": hx(R1), "salt S": hx(S1), "KCV": hx(kcv(R1, p0)), "read-auth seed": hx(ra_seed(R1, S1)),
              "history secret (standalone)": hx(hist_key), "history link (standalone)": hx(link), "wrap key (child 3)": hx(wk),
              "wrap item": hx(wrap_item), "parts root (2 bodies)": hx(root), "body": hx(rk_body),
              "header": hx(rkh), "epoch id E1 = entry id": hx(E1), "signature": hx(rksig)}, SRC_CRY)

ER1 = E1 + u32(p0)
sched = {}
for name in ("content", "log", "mention"):
    sched[name] = hkdf(R1, CID, lbl(name) + ER1)
sched["room 00..0f"] = hkdf(R1, CID, lbl("room") + seq(0, 16) + ER1)
put("key_schedule_E1", {k: hx(v) for k, v in sched.items()}, SRC_CRY)

# requests entry at (0,1,2), sealed under LK_E1
LK = sched["log"]
pt = u16(1) + u16(len(req)) + req
salt2 = seq(0x31, 16)
pos2 = u16(0) + u32(1) + u64(2)
ek = hkdf(LK, salt2, lbl("log entry") + CID + pos2)
# the aad is the header prefix, which does not depend on the body
pre2 = (u8(1) + u8(0x04) + u8(0) + CID + u16(0) + u32(1) + u64(2) + E1 + u64(REQ_TIME + 5) + E1 + u32(0)
        + kid(TK1))
assert len(pre2) == HDR_PREFIX
sealed = salt2 + aead(ek, pt, pre2)
rqh = header(0x04, CID, 0, 1, 2, E1, REQ_TIME + 5, E1, 0, kid(TK1), sealed)
assert rqh[:HDR_PREFIX] == pre2
rqid = entry_id(rqh, sealed)
rqsig = entry_sig(SEED_TERM1, rqh)
put("requests_entry", {"plaintext": hx(pt), "entry key": hx(ek), "body (salt || ct)": hx(sealed),
                       "header": hx(rqh), "entry id": hx(rqid), "signature": hx(rqsig)}, SRC_CRY)

# fork evidence kind 1: the term key signs a second, different entry at (0,1,2)
pre2b = pre2[:81] + u64(REQ_TIME + 6) + pre2[89:]
sealed_b = salt2[::-1] + aead(hkdf(LK, salt2[::-1], lbl("log entry") + CID + pos2), pt, pre2b)
rqh_b = header(0x04, CID, 0, 1, 2, E1, REQ_TIME + 6, E1, 0, kid(TK1), sealed_b)
rqsig_b = entry_sig(SEED_TERM1, rqh_b)
ev1 = u8(1) + u8(1) + CID + u32(HDR + 64) + rqh + rqsig + u32(HDR + 64) + rqh_b + rqsig_b
put("fork_evidence_entries", {"bytes": hx(ev1), "length": len(ev1)}, SRC_CRY)

# quorum start for term 2 on base = the requests entry, candidate A, votes from B (index 1) and C (index 2)
reason = 1


def vote_msg(term, cand, tkey, base, rsn):
    return lbl("vote") + CID + u16(0) + u32(term) + cand + tkey + base + u8(rsn)


vm = vote_msg(2, ADM[1], TK2, rqid, reason)
vB = sign(SEED_ADMIN[2], vm)
vC = sign(SEED_ADMIN[3], vm)
q_body = u8(2) + u8(reason) + ADM[1] + TK2 + WRITE_KEY
assert len(q_body) == 98
qh = header(0x03, CID, 0, 2, 0, rqid, REQ_TIME + 7 * 3600, E1, 0, kid(ADM[1]), q_body)
qid = entry_id(qh, q_body)
qsig = entry_sig(SEED_ADMIN[1], qh)
votes_bc = u8(2) + u8(1) + vB + u8(2) + vC
trailer_bc = u8(2) + u16(len(votes_bc)) + votes_bc
put("quorum_term_start", {"vote message": hx(vm), "vote B": hx(vB), "vote C": hx(vC), "body": hx(q_body),
                          "header": hx(qh), "entry id": hx(qid), "candidate signature": hx(qsig),
                          "trailer": hx(trailer_bc), "wire": hx(wire(qh, q_body, qsig, trailer_bc)),
                          "wire length": len(wire(qh, q_body, qsig, trailer_bc))}, SRC_CRY)

# standalone vote and double-vote evidence
standalone = lambda msg, voter_pub, sg: u8(1) + msg[len(lbl("vote")):] + kid(voter_pub) + sg
vB_sa = standalone(vm, ADM[2], vB)
assert len(vB_sa) == 208
vm2 = vote_msg(2, ADM[3], TK2, rqid, reason)  # B also votes for candidate C at term 2
vB2 = sign(SEED_ADMIN[2], vm2)
vB2_sa = standalone(vm2, ADM[2], vB2)
ev2 = u8(1) + u8(2) + CID + u32(208) + vB_sa + u32(208) + vB2_sa
put("fork_evidence_votes", {"vote 1": hx(vB_sa), "vote 2": hx(vB2_sa), "bytes": hx(ev2), "length": len(ev2)}, SRC_CRY)

# heartbeat
hb_pre = u8(1) + CID + pos2 + rqid + ER1 + u64(REQ_TIME + 3600) + kcv(R1, p0) + kid(TK1)
assert len(hb_pre) == 147
hb = hb_pre + sign(SEED_TERM1, lbl("heartbeat") + hb_pre)
put("heartbeat", {"bytes": hx(hb), "length": len(hb)}, SRC_CRY)

# post key
post_id = seq(0x0F, 16)
stream = seq(0x50, 16)
kpost = hkdf(sched["content"], b"", lbl("post") + CID + stream + ER1 + post_id)
commit = hmac.new(kpost, lbl("commit"), hashlib.sha256).digest()
put("post_key", {"stream id": hx(stream), "post id": hx(post_id), "K_post": hx(kpost), "commitment": hx(commit),
                 "head prefix (first 16 B of the head entry id)": hx(rqid[:16])}, SRC_CRY)

# certificate
name = "Ada".encode() + bytes(61)
cert_pre = (u8(1) + CID + ADM[0] + H(b"mention key") + H(lbl("rollover") + seq(0x70, 32)) + u8(5) + u32(1)
            + u64(T1_TIME) + kid(TK1) + name + seq(0x90, 16))
assert len(cert_pre) == 230
cert = cert_pre + sign(SEED_TERM1, lbl("certificate") + cert_pre)
put("certificate", {"bytes": hx(cert), "length": len(cert)}, SRC_CRY)

# ed25519 edge vectors
msg = lbl("entry sig") + osh
s_plus_L = ossig[:32] + (int.from_bytes(ossig[32:], "little") + L).to_bytes(32, "little")
put("ed25519_S_plus_L", {"pub": hx(O0), "msg": hx(msg), "sig": hx(s_plus_L),
                         "rule": ktk_verify(O0, msg, s_plus_L)[1]}, SRC_CURVE)
# mixed-order public key: A = [a]B + T8; cofactorless refuses unless k = 0 mod 8
a, _ = expand(SEED_O0)
A_mixed = enc(add(mul(a, BASE), torsion))
found = {}
for n in range(4000):
    m = b"ktk/1 mixed order test" + u32(n)
    r = n + 99991
    R = enc(mul(r, BASE))
    k = int.from_bytes(hashlib.sha512(R + A_mixed + m).digest(), "little") % L
    S = (r + k * a) % L
    sg = R + S.to_bytes(32, "little")
    key = "k mod 8 = 0" if k % 8 == 0 else "k mod 8 != 0"
    if key not in found:
        found[key] = {"msg": hx(m), "sig": hx(sg), "rule": ktk_verify(A_mixed, m, sg),
                      "cofactored would accept": cofactored(A_mixed, m, sg)}
    if len(found) == 2:
        break
assert found["k mod 8 != 0"]["rule"][0] is False and found["k mod 8 != 0"]["cofactored would accept"]
assert found["k mod 8 = 0"]["rule"][0] is True
put("ed25519_mixed_order_A", {"pub": hx(A_mixed), "cases": found}, SRC_CURVE)
put("ed25519_small_order_A_refused", {"pub": small_enc[0], "rule": "small order, refused at issue and at verify"},
    SRC_CURVE)
# non-canonical R: the same signature with R's y raised by p is only possible when y < 19; refuse by encoding
put("ed25519_noncanonical_R_example", {"R": noncanon[0], "rule": "non-canonical, refused"}, SRC_CURVE)

# padding classes
def pad_class(n):
    if n <= 4096:
        return ((n + 255) // 256) * 256
    for c in (8192, 16384, 32768, 65536):
        if n <= c:
            return c
    return None


put("padding", {str(n): pad_class(n) for n in (1, 256, 257, 3584, 4096, 4097, 8193, 65536, 65537)}, SRC_STD)

# sizes
XW_PK, XW_ENC, TAG = 1216, 1120, 16
ENTRY_OVER = HDR + 64 + 2
sizes = {}
sizes["entry overhead (header 169, signature 64, trailer length 2)"] = ENTRY_OVER
sizes["genesis entry"] = ENTRY_OVER + 115
sizes["rotation entry"] = ENTRY_OVER + 140
sizes["64 rotations"] = 64 * (ENTRY_OVER + 140)
sizes["owner start, 3 voters"] = ENTRY_OVER + len(os_body)
sizes["quorum start, 2 votes"] = len(wire(qh, q_body, qsig, trailer_bc))
sizes["quorum start, 3 votes"] = ENTRY_OVER + 98 + 3 + 1 + 3 * 65
sizes["quorum start, 3 votes, hand-off proof"] = sizes["quorum start, 3 votes"] + 3 + 1 + 64
sizes["standalone vote"] = 208
sizes["keeper lost report"] = 1 + 32 + 2 + 4 + 8 + 8 + 64
sizes["fork evidence, two entries"] = len(ev1)
sizes["fork evidence, two votes"] = len(ev2)
sizes["request fixed part (no action body)"] = 114 + 64
sizes["request: ban of one"] = 178 + 34
sizes["request: remove 200"] = 178 + 1 + 200 * 32
sizes["rekey header entry, history off"] = ENTRY_OVER + 109
sizes["rekey header entry, history on"] = ENTRY_OVER + 109 + 80
sizes["part header"] = 81
sizes["digest header with signature"] = 364 + 64
sizes["heartbeat"] = len(hb)
sizes["certificate"] = len(cert)
join_req = 2 + 32 * 5 + XW_PK + 32 + 64 + 16 + 8 + 16 + 2 + 64
rollover_req = 2 + 32 * 7 + XW_PK + 46 + 8 + 16 + 3 * 64
sizes["join request plaintext, no note"] = join_req
sizes["join request plaintext, 256 B note"] = join_req + 256
sizes["rollover plaintext"] = rollover_req
outer_tok = 1 + 8 + 4 + 1 + 354
outer_pow = 1 + 8 + 4 + 1 + 17
sizes["door event content, join 256 note + token, before padding"] = outer_tok + XW_ENC + join_req + 256 + TAG
sizes["door event content, rollover + token, before padding"] = outer_tok + XW_ENC + rollover_req + TAG
depth = 17
jp_fixed = 1 + 32 + 4 + 36 + 4 + 1 + 294 + 46 + 32 + 32 + 32 + 4 + 2 + 64
sizes["join packet fixed part"] = jp_fixed
sizes["join packet at 100k, history on, 1 KB state, sealed"] = jp_fixed + (depth + 1) * 32 + 1024 + XW_ENC + TAG
sizes["join packet at 100k, history off, 1 KB state, 50 keys, sealed"] = (jp_fixed + (depth + 1) * 32 + 1024
                                                                        + 50 * 49 + XW_ENC + TAG)
seal_item = 4 + XW_ENC + 32 + 294 + TAG
sizes["rebuild seal item"] = seal_item
cap = 131072
n_mem = 100000
# type 6 parts: one seal per part, real members plus dummy seals up to the band top (10.6, 11.2)
def band_top(n):
    step = 10 ** max(0, len(str(n)) - 2)
    return (n // step) * step + step - 1


part1 = pad_class(81 + seal_item + 64)
assert part1 == 1792
n_parts = min(band_top(n_mem), cap)
sizes["rebuild seal part, one item (B, padded)"] = part1
sizes["rebuild at 100k: band top (two significant digits)"] = band_top(n_mem)
sizes["rebuild at 100k: seal parts (members plus dummies)"] = n_parts
sizes["rebuild at 100k: dummy seals"] = n_parts - n_mem
sizes["rebuild at 100k: seal items, members only (MB)"] = round(n_mem * seal_item / 1e6, 1)
sizes["rebuild at 100k: seal parts on the wire (MB)"] = round(n_parts * part1 / 1e6, 1)
wraps = 2 * (cap - 1) * 52
sizes["rebuild at 100k: inner wraps (MB)"] = round(wraps / 1e6, 1)
wrap_parts = -(-wraps // (65536 - 81 - 64))
sizes["rebuild at 100k: inner wrap parts, 64 KB (count, at least)"] = wrap_parts
sizes["rebuild at 100k: all parts on the wire (MB, about)"] = round(
    (n_parts * part1 + wrap_parts * 65536) / 1e6, 1)
sizes["roster rebuild keys at 100k (MB)"] = round(n_mem * XW_PK / 1e6, 1)
sizes["rejected door rebuild at 100k: requests in (MB)"] = round(n_mem * 3584 / 1e6, 1)
desc0 = 1 + 32 + 8 + (ENTRY_OVER + 115) + 600 + 3 * 1294 + 64 + 4 + 2 + 2 + 1 + 512 + 64
sizes["descriptor, no rotation, 600 B term start, 512 B entitlement"] = desc0
sizes["descriptor, 64 rotations"] = desc0 + 64 * (ENTRY_OVER + 140)
put("sizes", sizes, "script arithmetic")

with open(sys.argv[1] if len(sys.argv) > 1 else "vectors-0.2.json", "w") as f:
    json.dump(OUT, f, indent=1)
for k, v in sizes.items():
    print(f"{k}: {v}")
print("cid", hx(CID))
print("genesis id", hx(gid))
print("owner start id", hx(osid))
print("E1", hx(E1))
print("quorum start id", hx(qid))
print("small order", small_enc)
print("noncanon", noncanon)
print("mixed", json.dumps(found, indent=0)[:600])
