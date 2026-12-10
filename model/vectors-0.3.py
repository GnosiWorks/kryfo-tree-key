#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# test vector generator for the Kryfo Tree Key spec 0.2: state sets, checkpoint, setting ids, dispute, missed-epoch list, continuity entry, rebuild seal part, and size sums.
# reads vectors-0.2.json for the shared inputs (cid, term key, epoch E1), writes vectors-0.3.json.
# hashlib/hmac (stdlib) and python cryptography (hkdf, aes-gcm, ed25519 rfc 8032 signing) only.
# run: python3 -I vectors-0.3.py
import hashlib
import hmac
import json
import math
import os
import random
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

HERE = os.path.dirname(os.path.abspath(__file__))
V2 = json.load(open(os.path.join(HERE, "vectors-0.2.json")))
OUT = {}
SRC_STD = "script: hashlib, hmac"
SRC_CRY = "script: python cryptography 46 (hkdf, aes-gcm, ed25519 rfc 8032 signing)"
SRC_SUM = "script arithmetic"
SRC_SIM = "script: seeded random simulation (python random, seed given)"


def put(name, value, source):
    OUT[name] = {"value": value, "source": source}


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


def ub(h):
    return bytes.fromhex(h)


def kid(pub):
    return H(lbl("key id") + pub)[:8]


def pub_of(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(seed, msg):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def aead(key, pt, aad):
    return AESGCM(key).encrypt(bytes(12), pt, aad)


def text(s, n):
    b = s.encode()
    assert len(b) <= n and b"\x00" not in b
    return b + bytes(n - len(b))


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


def entry_id(h, body):
    return H(lbl("entry") + h + body)


def entry_sig(seed, h):
    return sign(seed, lbl("entry sig") + h)


def wire(h, body, sig, trailer=b""):
    return h + body + sig + u16(len(trailer)) + trailer


# inputs from 0.2
v = lambda k: V2[k]["value"]
CID = ub(v("genesis")["cid"])
GID = ub(v("genesis")["entry id"])
OSID = ub(v("owner_term_start")["entry id"])
E1 = ub(v("rekey")["epoch id E1 = entry id"])
R1 = ub(v("rekey")["root R"])
LK = ub(v("key_schedule_E1")["log"])
RQID = ub(v("requests_entry")["entry id"])
SEED_TERM1 = ub(v("keys")["term key 1 seed"])
TK1 = ub(v("keys")["term key 1"])
SEED_ADMIN = [ub(s) for s in v("keys")["admin seeds K,A,B,C"]]
ADM = [ub(s) for s in v("keys")["admin keys K,A,B,C"]]
C1 = ub(v("owner_chain")["c_1"])
GSALT = ub(v("owner_chain")["genesis salt"])
O0 = ub(v("keys")["O_0"])
REQ_TIME = 1795000000 + 600
# consistency with 0.2: the log key of E1 rederived from R1
assert hkdf(R1, CID, lbl("log") + E1 + u32(0)) == LK
assert pub_of(SEED_TERM1) == TK1 and ub(v("requests_entry")["header"])[125:133] == kid(TK1)


def request(action, body, signer_seed, made_at, rid, time):
    pre = (u8(1) + u8(action) + CID + made_at + kid(pub_of(signer_seed)) + u64(time) + rid
           + u16(len(body)) + body)
    assert len(pre) == 114 + len(body)
    return pre + sign(signer_seed, lbl("request") + pre)


def sealed_entry(typ, sq, prev, time, pt, salt):
    pos = u16(0) + u32(1) + u64(sq)
    ek = hkdf(LK, salt, lbl("log entry") + CID + pos)
    pre = (u8(1) + u8(typ) + u8(0) + CID + pos + prev + u64(time) + E1 + u32(0) + kid(TK1))
    assert len(pre) == HDR_PREFIX
    body = salt + aead(ek, pt, pre)
    h = header(typ, CID, 0, 1, sq, prev, time, E1, 0, kid(TK1), body)
    assert h[:HDR_PREFIX] == pre
    eid = entry_id(h, body)
    sg = entry_sig(SEED_TERM1, h)
    return {"plaintext": hx(pt), "entry key": hx(ek), "body (salt || ct)": hx(body), "header": hx(h),
            "entry id": hx(eid), "signature": hx(sg), "wire": hx(wire(h, body, sg)),
            "wire length": len(wire(h, body, sg))}, eid


put("inputs_from_0.2", {"cid": hx(CID), "genesis entry id": hx(GID), "owner start entry id": hx(OSID),
                        "epoch id E1": hx(E1), "requests entry id (V10)": hx(RQID)},
    "model/vectors-0.2.json; rerun this script when it changes")

# V24 set roots
SET_ROLES, SET_SETTINGS, SET_BANS, SET_REMOVED, SET_TIMEOUTS = 1, 2, 3, 4, 5


def set_root(kind, items):
    items = sorted(items)
    assert len(set(items)) == len(items)
    return H(lbl("set root") + u8(kind) + u32(len(items)) + mth(items))


def role_item(key, role, card):
    it = key + u8(role) + card
    assert len(it) == 65
    return it


def setting_item(fid, val):
    assert 1 <= len(val) <= 512
    return u16(fid) + u16(len(val)) + val


def ban_item(line_head, kind):
    return line_head + u8(kind)


MOD_KEY = pub_of(seq(0xD1, 32))
roles = [role_item(ADM[i], 5, H(b"admin channel card " + bytes([i]))) for i in range(4)]
roles.append(role_item(MOD_KEY, 3, bytes(32)))
ROOM0 = (seq(0x50, 16) + u8(1) + u8(0) + u8(2) + u8(0xFF) + u16(0) + u32(0) + text("Announcements", 64))
assert len(ROOM0) == 90
settings = [
    setting_item(0x0001, u8(1)),                       # minimum protocol version
    setting_item(0x0100, text("Fokia readers", 64)),   # community name
    setting_item(0x0103, u8(1)),                       # ask to join on
    setting_item(0x0400, ROOM0),                       # room slot 0
]
LINE = H(b"line head of some member")  # the line head banned in 0.2's V10
bans = [ban_item(LINE, 1)]
removed = [pub_of(seq(0xE1, 32)), pub_of(seq(0xE2, 32))]
roots = {
    "roles root": set_root(SET_ROLES, roles),
    "settings hash": set_root(SET_SETTINGS, settings),
    "ban set root": set_root(SET_BANS, bans),
    "removed set root": set_root(SET_REMOVED, removed),
    "empty set root (kind 5)": set_root(SET_TIMEOUTS, []),
}
put("V24_set_roots", {"role items (sorted)": [hx(x) for x in sorted(roles)],
                      "setting items (sorted)": [hx(x) for x in sorted(settings)],
                      "ban items": [hx(x) for x in bans], "removed items (sorted)": [hx(x) for x in sorted(removed)],
                      **{k: hx(r) for k, r in roots.items()}}, SRC_CRY)

# V25 checkpoint
DEPTH = 17
delta = (u16(0)                                    # role changes
         + u16(1) + setting_item(0x0103, u8(1))    # setting changes: ask to join turned on
         + u16(1) + bans[0]                        # ban changes: the V10 ban
         + u16(0))                                 # timeout changes
cp_fixed = (u8(1) + bytes(32) + roots["roles root"] + roots["settings hash"] + roots["ban set root"]
            + roots["removed set root"] + roots["empty set root (kind 5)"] + u8(DEPTH) + u8(1) + u16(len(delta)))
assert len(cp_fixed) == 197
cp_pt = cp_fixed + delta
cp, CPID = sealed_entry(0x05, 3, RQID, REQ_TIME + 3000, cp_pt, seq(0x32, 16))
cp["note"] = "checkpoint at (0, 1, 3), prev = the 0.2 V10 requests entry, sealed under LK of E1"
put("V25_checkpoint", cp, SRC_CRY)

# V26 setting requests
head_os = u16(0) + u32(1) + u64(0) + OSID
r_name = request(3, u16(0x0100) + u16(64) + text("Fokia readers", 64), SEED_ADMIN[1], head_os,
                 seq(0x20, 16), REQ_TIME + 10)
r_unset = request(3, u16(0x0104) + u16(0), SEED_ADMIN[1], head_os, seq(0x21, 16), REQ_TIME + 11)
r_room = request(3, u16(0x0400) + u16(len(ROOM0)) + ROOM0, SEED_ADMIN[1], head_os, seq(0x22, 16), REQ_TIME + 12)
put("V26_setting_requests", {"name": hx(r_name), "name length": len(r_name),
                             "unset anti-spam level (value length 0)": hx(r_unset),
                             "room slot 0": hx(r_room), "room slot 0 length": len(r_room)}, SRC_CRY)

# V27 dispute
SEED_MC, SEED_RK = seq(0x61, 32), seq(0x71, 32)
SEED_MC2A, SEED_MC2B = seq(0x81, 32), seq(0x91, 32)
MC, RK = pub_of(SEED_MC), pub_of(SEED_RK)
XW_FIXED = H(b"fixed x-wing key, not a real key") * 38  # 1,216 B placeholder: a signed field only
assert len(XW_FIXED) == 1216
head_rq = u16(0) + u32(1) + u64(2) + RQID


def rollover(seed_new, nonce, t, seed_mc=None, seed_rk=None):
    seed_mc = seed_mc or SEED_MC
    seed_rk = seed_rk or SEED_RK
    new = pub_of(seed_new)
    pre = (u8(1) + u8(2) + CID + pub_of(seed_mc) + pub_of(seed_rk) + new + H(lbl("rollover") + seq(0xA1, 32)) + H(b"mention key 2")
           + XW_FIXED + seq(0xB1, 32) + head_rq + u64(t) + nonce)
    assert len(pre) == 1512
    m = lbl("rollover") + pre
    out = pre + sign(seed_mc, m) + sign(seed_rk, m) + sign(seed_new, m)
    assert len(out) == 1704
    return out


claim_a = rollover(SEED_MC2A, seq(0x01, 16), REQ_TIME + 4000)
claim_b = rollover(SEED_MC2B, seq(0x02, 16), REQ_TIME + 4010)
cert_pre = (u8(1) + CID + MC + H(b"mention key") + H(lbl("rollover") + RK) + u8(1) + u32(1)
            + u64(1795000000) + kid(TK1) + text("Mel", 64) + seq(0x90, 16))
assert len(cert_pre) == 230
cert_mc = cert_pre + sign(SEED_TERM1, lbl("certificate") + cert_pre)
removed_keys = sorted([MC])
dsp = (u8(1) + u8(1) + MC + MC + cert_mc + bytes(32) + u8(len(removed_keys)) + b"".join(removed_keys)
       + u16(len(claim_a)) + claim_a + u16(len(claim_b)) + claim_b)
assert len(dsp) == 393 + 32 * len(removed_keys) + 2 * 1706
ds, DSID = sealed_entry(0x07, 4, CPID, REQ_TIME + 4020, dsp, seq(0x33, 16))
ds["note"] = ("kind 1, two valid claims for one live pseudonym; line head = Mc (its first key); "
              "the X-Wing key in both claims is a fixed 1,216 B placeholder, signed but never used; "
              "superseded by V79 (vectors/dispute/dispute.json) for the strict key check: the library refuses "
              "these claims (KeyAtIssue), V79 is the fully valid dispute")
put("V27_dispute", ds, SRC_CRY)

# V30 continuity entry: the whole rollover plaintext (F1)
SEED_MC3, SEED_RK3, SEED_MC3N = seq(0xA2, 32), seq(0xB2, 32), seq(0xC2, 32)
ro3 = rollover(SEED_MC3N, seq(0x03, 16), REQ_TIME + 5000, SEED_MC3, SEED_RK3)
ct_pt = u8(1) + ro3
assert len(ct_pt) == 1705
ct, CTID = sealed_entry(0x06, 5, DSID, REQ_TIME + 5010, ct_pt, seq(0x34, 16))
ct["old Mc"] = hx(pub_of(SEED_MC3))
ct["new Mc'"] = hx(pub_of(SEED_MC3N))
ct["note"] = ("continuity at (0, 1, 5) after the V27 dispute; plaintext = version || the 1,704 B rollover; "
              "the X-Wing key inside is the V27 placeholder")
put("V30_continuity", ct, SRC_CRY)

# V28 missed-epoch list and cover wraps (history off)
P_OFF = 900  # clock period P in seconds, u16 at genesis offset 83 (history off)
gbody_off = O0 + C1 + GSALT + u8(1) + u8(1) + u8(0) + u16(P_OFF) + bytes(30)
assert len(gbody_off) == 115
CID_OFF = H(lbl("genesis") + gbody_off)


def tick(cid, k):
    return H(lbl("tick") + cid + k)


ER_START = seq(0x10, 32) + u32(1994400)      # fixed inputs, not real entries
R_START = seq(0x11, 32)
ER_END = seq(0x13, 32) + u32(1994495)
END_HEAD = seq(0x44, 32)
S_DG = seq(0x33, 16)
X_W = seq(0x22, 32)
DIGEST_ID = seq(0x77, 32)                    # placeholder: the digest header needs a real tree (V22)
list_entries = [seq(0x12, 32) + u32(1994410) + seq(0x5A, 32), ER_END + seq(0x6B, 32)]
assert all(len(e) == 68 for e in list_entries)
idx = 0
ml = hkdf(R_START + X_W, S_DG, lbl("missed") + CID_OFF + ER_START + ER_END + END_HEAD + u16(idx))
l_pt = u16(len(list_entries)) + b"".join(list_entries)
l_aad = CID_OFF + ER_END + u16(idx)
l_ct = aead(ml, l_pt, l_aad)


def part(ptype, obj, wend, bucket, index, count, items_bytes, n_items, prefix=b""):
    pre = (u8(1) + u8(ptype) + CID_OFF + obj + u64(wend) + u8(bucket) + u8(index) + u8(count)
           + u16(n_items) + u16(len(prefix)) + prefix + items_bytes)
    total = pad_class(len(pre) + 64)
    pre += bytes(total - len(pre) - 64)
    return pre + sign(SEED_TERM1, lbl("part") + pre)


WEND = 1795046400
list_part = part(4, DIGEST_ID, WEND, 0xFD, 0, 1, l_ct, 1)
# cover wrap: cover node 5 (in the top 6 levels, so the top part), U = node 5's key at the window end
U5 = seq(0x99, 32)
wk3 = hkdf(U5, S_DG, lbl("wrap") + CID_OFF + u8(3) + END_HEAD + u32(5))
cw_item = u32(5) + aead(wk3, X_W, CID_OFF + u8(3) + END_HEAD + u32(5))
assert len(cw_item) == 52
cover_part = part(5, DIGEST_ID, WEND, 0xFF, 0, 1, cw_item, 1)
proot = mth([cw_item, l_ct])
r_tick = tick(CID_OFF, seq(0x6B, 32))
put("V28_missed_epoch_list", {
    "history-off genesis body": hx(gbody_off), "cid (history off)": hx(CID_OFF),
    "fixed inputs": {"start ER": hx(ER_START), "root at start": hx(R_START), "end ER": hx(ER_END),
                     "end head entry id": hx(END_HEAD), "digest salt S": hx(S_DG), "X_W": hx(X_W),
                     "digest id (placeholder)": hx(DIGEST_ID), "window end time": WEND,
                     "cover node": 5, "cover node key at the end": hx(U5)},
    "list entries": [hx(e) for e in list_entries],
    "list key ML_0": hx(ml), "list plaintext": hx(l_pt), "list aad": hx(l_aad), "list ciphertext": hx(l_ct),
    "list part (type 4)": hx(list_part), "list part length": len(list_part),
    "cover wrap key (kind 3)": hx(wk3), "cover wrap item": hx(cw_item),
    "cover part (type 5)": hx(cover_part), "cover part length": len(cover_part),
    "parts root over [cover part items, list part items]": hx(proot),
    "tick of the second entry's root to the next period": hx(r_tick),
}, SRC_CRY)

# sizes
sizes = {}
sizes["checkpoint plaintext fixed part"] = len(cp_fixed)
sizes["checkpoint entry, empty delta (wire)"] = HDR + 16 + len(cp_fixed) + 8 + 16 + 64 + 2
sizes["checkpoint entry in V25 (wire)"] = cp["wire length"]
sizes["dispute plaintext, one key removed, two claims"] = len(dsp)
sizes["dispute entry in V27 (wire)"] = ds["wire length"]
sizes["setting request, name"] = len(r_name)
sizes["setting request, room slot"] = len(r_room)
LIST_PER_PART = (65536 - 81 - 64 - 16 - 2) // 68
sizes["list entries per type 4 part"] = LIST_PER_PART
sizes["list part with 300 entries (padded)"] = pad_class(81 + 2 + 300 * 68 + 16 + 64)
sizes["list part with 960 entries (padded)"] = pad_class(81 + 2 + 960 * 68 + 16 + 64)
assert LIST_PER_PART == 961

# cover cost (missed-epoch list), simulated
def cover_sim(n, cap, joins, rng):
    occ = rng.sample(range(cap), n)
    joined = rng.sample(occ, joins)
    anc = set()
    for j in joined:
        x = cap + j
        while x >= 1:
            anc.add(x)
            x //= 2
    cover = []
    for a in anc:
        if a >= cap:
            continue
        for c in (2 * a, 2 * a + 1):
            if c not in anc:
                cover.append(c)
    top = [c for c in cover if c.bit_length() - 1 < 6]
    buckets = [0] * 64
    for c in cover:
        lv = c.bit_length() - 1
        if lv >= 6:
            buckets[(c >> (lv - 6)) - 64] += 1
    # a member fetches the top part and its own bucket's parts; parts at most 64 KB
    def part_bytes(k):
        if k == 0:
            return 0
        per = (65536 - 81 - 64) // 52
        full, rest = divmod(k, per)
        return full * 65536 + (pad_class(81 + rest * 52 + 64) if rest else 0)
    fetch = sorted(part_bytes(len(top)) + part_bytes(b) for b in buckets)
    return {"members": n, "capacity": cap, "joined leaves": joins, "cover wraps": len(cover),
            "cover wraps (KB raw)": round(len(cover) * 52 / 1e3, 1),
            "keeper: cover parts on the wire (KB)": round((part_bytes(len(top)) + sum(part_bytes(b) for b in buckets)) / 1e3, 1),
            "member: cover parts fetched, median (KB)": round(fetch[32] / 1e3, 1),
            "member: cover parts fetched, worst bucket (KB)": round(fetch[-1] / 1e3, 1)}


rng = random.Random(20261127)
cover = [cover_sim(1000, 1024, 10, rng), cover_sim(10000, 16384, 100, rng), cover_sim(100000, 131072, 1000, rng)]
put("cover_cost_1pct_joins", cover, SRC_SIM + ", seed 20261127")

# rebuild seal parts: exact, band, full
SEAL_ITEM = 4 + 1120 + 32 + 294 + 16
P2 = pad_class(81 + 2 * SEAL_ITEM + 64)
P1 = pad_class(81 + SEAL_ITEM + 64)
assert (SEAL_ITEM, P2, P1) == (1466, 3328, 1792)


def cap_of(n):
    return 1 << max(1, (n - 1).bit_length())


def wrap_bytes(cap):
    wr = 2 * (cap - 1) * 52
    return -(-wr // (65536 - 81 - 64)) * 65536


def occ_pairs(n, cap):
    # pairs with at least one member, n members on random distinct leaves; mean and sd (exact, no replacement)
    m = cap // 2
    p1 = (cap - n) * (cap - n - 1) / (cap * (cap - 1))
    p2 = ((cap - n) * (cap - n - 1) * (cap - n - 2) * (cap - n - 3)) / (cap * (cap - 1) * (cap - 2) * (cap - 3))
    empty_mean = m * p1
    var = m * p1 + m * (m - 1) * p2 - empty_mean ** 2
    return m - empty_mean, math.sqrt(max(var, 0))


def exact_mb(n, cap):
    m = cap // 2
    both = m * n * (n - 1) / (cap * (cap - 1))
    one = m * 2 * n * (cap - n) / (cap * (cap - 1))
    return (both * P2 + one * P1 + wrap_bytes(cap)) / 1e6, both + one


def band_parts(top, cap, k=6):
    mean, sd = occ_pairs(min(top, cap), cap)
    return min(cap // 2, math.ceil(mean + k * sd))


def band_mb(top, cap):
    p = band_parts(top, cap)
    return (p * P2 + wrap_bytes(cap)) / 1e6, p


def full_mb(cap):
    return ((cap // 2) * P2 + wrap_bytes(cap)) / 1e6


# one seal per part padded to the band top is the layout; pairs stay as comparison rows
e100, _ = exact_mb(100000, 131072)


def band_two_digits(n):
    # descriptor rounding to two significant digits, rounded down: band [d, d + step)
    step = 10 ** max(0, len(str(n)) - 2)
    lo = (n // step) * step
    return lo, lo + step - 1


def band_125(n):
    e = 10 ** (len(str(n)) - 1)
    for f in (1, 2, 5, 10):
        if n < f * e:
            break
    prev = {1: None, 2: 1, 5: 2, 10: 5}[f]
    return prev * e, f * e - 1


def band_eighths(n, cap):
    # four bands in (cap/2, cap]: the depth already shows the doubling
    step = cap // 8
    i = -(-(n - cap // 2) // step)
    return cap // 2 + (i - 1) * step + 1, cap // 2 + i * step


rows = []
for n in (1000, 10000, 100000):
    cap = cap_of(n)
    ex, ex_parts = exact_mb(n, cap)
    mean, sd = occ_pairs(n, cap)
    row = {"members": n, "capacity": cap, "occupied pairs (mean, sd)": [round(mean), round(sd, 1)],
           "exact as written (MB)": round(ex, 2), "exact: parts (mean)": round(ex_parts),
           "full hiding (MB)": round(full_mb(cap), 2), "full: parts": cap // 2}
    for name, band in (("two significant digits", band_two_digits(n)), ("1-2-5", band_125(n)),
                       ("quarter of the doubling", band_eighths(n, cap))):
        lo, hi = band
        mb, p = band_mb(hi, cap)
        row["band " + name] = {"band": [lo, hi], "padded to": min(hi, cap), "parts": p, "MB": round(mb, 2),
                               "one seal per part, padded to the band top (MB)": round(
                                   (min(hi, cap) * P1 + wrap_bytes(cap)) / 1e6, 2)}
    lo2, hi2 = band_two_digits(n)
    row["layout: one seal per part, two-digit band top"] = {
        "parts": min(hi2, cap), "dummies": min(hi2, cap) - n,
        "seal parts (MB)": round(min(hi2, cap) * P1 / 1e6, 2),
        "all, with inner wraps (MB)": round((min(hi2, cap) * P1 + wrap_bytes(cap)) / 1e6, 2)}
    row["one seal per part, exact (MB)"] = round((n * P1 + wrap_bytes(cap)) / 1e6, 2)
    row["one seal per part, every leaf (MB)"] = round((cap * P1 + wrap_bytes(cap)) / 1e6, 2)
    row["inner wraps (MB)"] = round(wrap_bytes(cap) / 1e6, 2)
    rows.append(row)
put("rebuild_band_padding", rows, SRC_SUM + "; occupancy mean and sd exact for random distinct leaves, padding = mean + 6 sd at the band top")

# random strings as dummy enc: how many would pass as an X25519 public value
p25519 = 2 ** 255 - 19


def on_curve(u):
    f = (u * u * u + 486662 * u * u + u) % p25519
    return f == 0 or pow(f, (p25519 - 1) // 2, p25519) == 1


cnt_top, cnt_curve, N_TRY = 0, 0, 20000
for i in range(N_TRY):
    b = H(b"dummy test" + u32(i))
    raw = int.from_bytes(b, "little")
    if raw >> 255:
        cnt_top += 1
    if on_curve(raw & ((1 << 255) - 1)):
        cnt_curve += 1
put("dummy_seal_check", {"tries": N_TRY, "top bit set (a real key never has it)": cnt_top,
                         "u on the curve (not the twist), top bit cleared": cnt_curve}, SRC_STD)
sizes["rebuild seal item"] = SEAL_ITEM
sizes["rebuild seal part, one item (padded)"] = P1

# V31 one rebuild seal part (type 6) around the V21 item
V21 = json.load(open(os.path.join(HERE, "rebuild", "v21.json")))
item21 = ub(V21["item (leaf u32 || enc || ct)"])
leaf21 = int(V21["leaf"])
assert len(item21) == SEAL_ITEM and item21[:4] == u32(leaf21)
SEED_TERM2 = ub(v("keys")["term key 2 seed"])
REBUILD_ID = seq(0x55, 32)  # placeholder: the rebuild rekey entry id needs a real tree (V22)
pre6 = (u8(1) + u8(6) + CID + REBUILD_ID + u64(leaf21) + u8(0xFE) + u8(0) + u8(1) + u16(1) + u16(0) + item21)
pre6 += bytes(P1 - len(pre6) - 64)
part6 = pre6 + sign(SEED_TERM2, lbl("part") + pre6)
assert len(part6) == P1
put("V31_rebuild_seal_part", {"object id (placeholder)": hx(REBUILD_ID), "leaf (window end field)": leaf21,
                              "item sha256": hx(H(item21)), "part": hx(part6), "part length": len(part6),
                              "part sha256": hx(H(part6))}, SRC_CRY + "; item from model/rebuild/v21.json")
put("sizes", sizes, SRC_SUM)

with open(os.path.join(HERE, "vectors-0.3.json"), "w") as f:
    json.dump(OUT, f, indent=1)
for k, val in sizes.items():
    print(f"{k}: {val}")
print(json.dumps(cover, indent=0))
print(json.dumps(rows, indent=1))
print(OUT["dummy_seal_check"])
print("checkpoint id", hx(CPID), "dispute id", hx(DSID))
for k, r in roots.items():
    print(k, hx(r))
print("ML_0", hx(ml), "cover item", hx(cw_item)[:32], "parts root", hx(proot))
