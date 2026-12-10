#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# test vector generator for the Kryfo Tree Key spec 0.2: mention wraps, notice key, period correction,
# descriptor layout, rotating tags (option), and the sums for lifting a ban and the grow rekey.
# reads vectors-0.2.json and xwing/xwing-vectors.json for shared inputs, writes vectors-0.4.json.
# hashlib/hmac (stdlib) and python cryptography (hkdf, ed25519 rfc 8032 signing) only.
# the mention wrap seal itself is in mention/ (go crypto/hpke and the openssl composed path).
# run: python3 -I vectors-0.4.py
import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

HERE = os.path.dirname(os.path.abspath(__file__))
V2 = json.load(open(os.path.join(HERE, "vectors-0.2.json")))
V3 = json.load(open(os.path.join(HERE, "vectors-0.3.json")))
XW = json.load(open(os.path.join(HERE, "xwing", "xwing-vectors.json")))
OUT = {}
SRC_STD = "script: hashlib"
SRC_CRY = "script: python cryptography 46 (hkdf, ed25519 rfc 8032 signing)"
SRC_SUM = "script arithmetic"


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
def hx(b): return b.hex()
def ub(h): return bytes.fromhex(h)


def seq(start, n):
    return bytes((start + i) & 0xFF for i in range(n))


def kid(pub):
    return H(lbl("key id") + pub)[:8]


def pub_of(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(seed, msg):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def pad_class(n):
    if n <= 4096:
        return ((n + 255) // 256) * 256
    for c in (8192, 16384, 32768, 65536):
        if n <= c:
            return c
    return None


v = lambda k: V2[k]["value"]
CID = ub(v("genesis")["cid"])
E1 = ub(v("rekey")["epoch id E1 = entry id"])
R1 = ub(v("rekey")["root R"])
MENTION_E1 = ub(v("key_schedule_E1")["mention"])
SEED_O0 = ub(v("keys")["O_0 seed"])
O0 = ub(v("keys")["O_0"])
SEED_TERM1 = ub(v("keys")["term key 1 seed"])
TK1 = ub(v("keys")["term key 1"])
GEN_WIRE = ub(v("genesis")["header"]) + ub(v("genesis")["body"]) + ub(v("genesis")["signature"]) + u16(0)
OS_WIRE = ub(v("owner_term_start")["wire"])
XW_PK = ub(XW["pk"])
assert len(GEN_WIRE) == 350 and len(OS_WIRE) == 468 and len(XW_PK) == 1216
assert pub_of(SEED_O0) == O0 and pub_of(SEED_TERM1) == TK1
# consistency with 0.2: the mention seed of E1 rederived from R1 (8.5, ER = E1, period 0)
assert hkdf(R1, CID, lbl("mention") + E1 + u32(0)) == MENTION_E1

ENTRY_OVER, XW_ENC, TAG = 235, 1120, 16
DAY = 20775  # 2026-11-18, a fixed input
put("inputs", {"cid": hx(CID), "epoch id E1": hx(E1), "day": DAY,
               "x-wing public key (V18), sha-256": hashlib.sha256(XW_PK).hexdigest()},
    "model/vectors-0.2.json, model/xwing/xwing-vectors.json")

# V32 mention wrap (8.8)
MC = pub_of(seq(0x61, 32))
commit = H(lbl("mention key") + XW_PK)
M_d = MENTION_E1  # the day seed: the mention seed of the ER in force at the start of the day; E1 here
addr = H(lbl("mention address") + CID + M_d + MC)[:16]
info = lbl("mention wrap") + CID + addr + u32(DAY)
stream_id = H(lbl("stream") + CID + b"announcements")[:16]
post_id = seq(0x71, 16)
k_post = seq(0x91, 32)
ER = E1 + u32(0)
pt = u8(1) + stream_id + ER + post_id + k_post
assert len(pt) == 101
WRAP_FIXED = 1 + 16 + 4 + XW_ENC
wrap_len = pad_class(WRAP_FIXED + len(pt) + TAG)
pt_padded = pt + bytes(wrap_len - WRAP_FIXED - TAG - len(pt))
put("V32_mention", {"mention public key (V18 key)": "see xwing-vectors.json pk",
                    "mention key commitment": hx(commit), "pseudonym Mc": hx(MC),
                    "day seed M_d (= mention seed of E1)": hx(M_d), "day": DAY, "address": hx(addr),
                    "hpke info": hx(info), "plaintext (unpadded)": hx(pt),
                    "plaintext length padded": len(pt_padded), "wrap length (padded)": wrap_len,
                    "seal": "mention/v32seal.json (go crypto/hpke and the openssl composed path, byte-equal)"}, SRC_CRY)

# V33 notice key certificate (5.5)
NOTICE_SEED = seq(0xA1, 32)
NK = pub_of(NOTICE_SEED)
nk_body = (u8(1) + CID + u16(0) + u32(1) + NK + u64(1795000000) + u64(1795000000 + 365 * 86400)
           + kid(O0))
assert len(nk_body) == 95
nk_sig = sign(SEED_O0, lbl("notice key") + nk_body[1:])
nk = nk_body + nk_sig
assert len(nk) == 159
put("V33_notice_key", {"note": "layout only: the V5 cid is a private tree (type 1), not an official community",
                       "notice key": hx(NK), "certificate": hx(nk), "length": len(nk),
                       "certificate sha-256": hx(H(nk))}, SRC_CRY)

# V34 period correction object (5.5, reserved)
# history-off community of V28 (P = 900 s); floor(1,795,600,000 / 900) = 1,995,111, so the floor bound is 1,995,110
CID_OFF = ub(V3["V28_missed_epoch_list"]["value"]["cid (history off)"])
PC_TIME, P_OFF = 1795600000, 900
PC_FLOOR, PC_HIGH = PC_TIME // P_OFF, 2000000
assert PC_FLOOR >= PC_TIME // P_OFF - 1 and PC_FLOOR < PC_HIGH
pc_body = (u8(1) + CID_OFF + u16(0) + u32(2) + u32(PC_HIGH) + u32(PC_FLOOR) + u8(1) + u64(PC_TIME)
           + kid(O0))
assert len(pc_body) == 64
pc = pc_body + sign(SEED_O0, lbl("period correction") + pc_body[1:])
assert len(pc) == 128
put("V34_period_correction", {"cid (V28, history off)": hx(CID_OFF), "highest period seen": PC_HIGH,
                               "new period floor": PC_FLOOR, "time": PC_TIME, "object": hx(pc),
                               "length": len(pc), "note": "layout only: type 0x0E is refused in version 1"},
    SRC_CRY)

# V23a descriptor (11.2)


def door_key(day):
    m = CID + u32(day) + u16(0x647A) + XW_PK
    return kid(XW_PK) + u32(day) + u16(0x647A) + XW_PK + sign(SEED_TERM1, lbl("door key") + m)


dk = b"".join(door_key(DAY + i) for i in (-1, 0, 1))
assert len(dk) == 3 * 1294
RA = seq(0x31, 32) + seq(0x51, 32)


def descriptor(rot_entries, starts, ent, seqno=1):
    b = u8(1) + CID + u64(seqno) + GEN_WIRE + u8(len(rot_entries)) + b"".join(rot_entries)
    b += u8(len(starts)) + b"".join(u16(len(s)) + s for s in starts)
    b += dk + RA + u32(230) + u8(20) + u8(8) + u16(60) + u8(1) + u16(len(ent)) + ent + kid(TK1)
    fields = len(b)
    total = pad_class(fields + 64)
    b += bytes(total - fields - 64)
    return b + sign(SEED_TERM1, lbl("descriptor") + b), fields + 64


d1, d1_unpadded = descriptor([], [OS_WIRE], b"")
put("V23a_descriptor", {"descriptor": hx(d1), "length (padded)": len(d1), "length before padding": d1_unpadded,
                        "sha-256": hx(H(d1)),
                        "inputs": "V5 genesis, V6 owner start, three door keys with the V18 public key, "
                                  "term key 1, read-auth keys 31.. and 51.., count 230, no entitlement"},
    SRC_CRY)

# sizes: fixed part, typical, largest
DESC_FIXED = 1 + 32 + 8 + 350 + 1 + 1 + 3 * 1294 + 64 + 4 + 1 + 1 + 2 + 1 + 2 + 8 + 64
OWNER_START_MAX = 169 + 137 + 4 * 32 + 64 + 2          # four voters, empty trailer
Q_TRAILER_MAX = (3 + 1 + 4 * 65) + (3 + 1 + 81)        # four votes, lost report proof
QUORUM_START_MAX = 169 + 98 + 64 + 2 + Q_TRAILER_MAX
ENT_PROFILE = 135
sz = {}
sz["descriptor fixed part (no rotation, no term start, no entitlement)"] = DESC_FIXED
sz["descriptor V23a before padding (one owner start with 3 voters, no entitlement)"] = d1_unpadded
sz["descriptor V23a padded"] = len(d1)
sz["owner start, four voters (wire)"] = OWNER_START_MAX
sz["quorum start, four votes and a lost report proof (wire)"] = QUORUM_START_MAX
typ = DESC_FIXED + 2 + 468 + ENT_PROFILE
sz["descriptor: owner start with 3 voters, Kryfo entitlement (135 B)"] = typ
sz["descriptor: same, padded"] = pad_class(typ)
big_starts = (2 + OWNER_START_MAX) + 4 * (2 + QUORUM_START_MAX)
sz["term start chain, largest (owner start and four quorum starts, with lengths)"] = big_starts
worst = DESC_FIXED + 64 * 375 + big_starts + 512
sz["descriptor, largest: 64 rotations, largest start chain, 512 B entitlement"] = worst
sz["descriptor, 64 rotations, one owner start with 3 voters, Kryfo entitlement"] = DESC_FIXED + 64 * 375 + 470 + ENT_PROFILE
sz["descriptor cap (2.4)"] = 32768
assert worst <= 32768
sz["entitlement, Kryfo profile layout"] = ENT_PROFILE
sz["mention wrap plaintext"] = len(pt)
sz["mention wrap content, padded"] = wrap_len
sz["mention wrap content before padding"] = WRAP_FIXED + len(pt) + TAG
sz["post: mention public key appended (flag bit 1)"] = 1216
sz["notice key certificate"] = 159
sz["notice key entry (wire)"] = ENTRY_OVER + 159
sz["period correction object"] = 128
sz["period correction entry (wire)"] = ENTRY_OVER + 128

# MD-3 option: rotating tags
TS_d = hkdf(R1, CID, lbl("stream seed") + u32(DAY))
alias = H(lbl("stream tag") + CID + TS_d + stream_id + u32(DAY))[:16]
put("V35_option_alias", {"stream id (announcements)": hx(stream_id), "tag seed TS_d (root R1)": hx(TS_d),
                         "alias": hx(alias)}, SRC_CRY)
for n in (2, 66, 258):
    sz[f"alias table, {n} streams"] = 1 + 32 + 4 + 2 + 32 * n + 8 + 64

# lift ban
sz["lift request, one line head"] = 178 + 1 + 32
sz["lift request, 200 line heads"] = 178 + 1 + 32 * 200
sz["timeout request (early end uses the same 218 B)"] = 178 + 32 + 8

# grow: renumbering check and costs


def grow_map(v_):
    level = v_.bit_length() - 1
    return v_ + (1 << level)


for d in range(1, 12):
    cap = 1 << d
    for vv in range(1, 2 * cap):
        w = grow_map(vv)
        assert w.bit_length() - 1 == (vv.bit_length() - 1) + 1  # one level down
        assert w >> ((w.bit_length() - 1)) == 1 and (w >> (w.bit_length() - 2)) & 1 == 0  # under node 2
        if vv >= cap:
            assert w - 2 * cap == vv - cap  # leaf j stays leaf j
        if vv > 1:
            assert grow_map(vv // 2) == w // 2  # parents map to parents
GROW_PART = pad_class(81 + 2 * 52 + 64)
sz["grow rekey header entry (history off)"] = 344
sz["grow top part (two wraps, padded)"] = GROW_PART
sz["grow on the wire"] = 344 + GROW_PART
sz["grow on the wire, history on"] = 424 + GROW_PART
sz["digest header with the depth byte"] = 428

P1 = 1792


def band_top(n):
    step = 10 ** max(0, len(str(n)) - 2)
    return (n // step) * step + step - 1


def wrap_bytes(cap):
    wr = 2 * (cap - 1) * 52
    return -(-wr // (65536 - 81 - 64)) * 65536


rows = []
tot = 0
for d in range(10, 18):
    cap = 1 << d
    n = cap + 1
    newcap = cap * 2
    parts = min(band_top(n), newcap)
    mb = (parts * P1 + wrap_bytes(newcap)) / 1e6
    tot += mb
    rows.append({"members": n, "capacity after": newcap, "seal parts": parts, "rebuild MB": round(mb, 1),
                 "minutes over Tor (117 MB in 31 to 78 min)": [round(mb * 31 / 117), round(mb * 78 / 117)],
                 "grow bytes": 344 + GROW_PART})
sz["rebuilds for every doubling from 1,025 to 131,073 (MB, sum)"] = round(tot, 1)
put("rebuild_per_doubling", rows, SRC_SUM + "; band of 10.6 (two significant digits, rounded down), "
                                                 "seal part 1,792 B, inner wraps in 64 KB parts")
put("sizes", sz, SRC_SUM)

with open(os.path.join(HERE, "vectors-0.4.json"), "w") as f:
    json.dump(OUT, f, indent=1)
for k, val in sz.items():
    print(f"{k}: {val}")
for r in rows:
    print(r)
print("commit", hx(commit))
print("addr", hx(addr))
print("notice cert sha", hx(H(nk)))
print("desc sha", hx(H(d1)), len(d1))
print("alias", hx(alias))
