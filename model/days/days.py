#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# kryfo tree key 0.2 vectors for amendments 26 to 33 and 35, on the chain of parts/parts.py,
# which is run here unchanged:
# v22 (a) the daily digest of day 20775: kind 2 wraps for the nodes the day's two rekeys made fresh, under each
#   child with a member at the window end (26); the cover of the join at leaf 7, whose empty seat at leaf 6 takes a
#   throwaway key (27); the list of the two rekeys; the checkpoint at 00:00 of day 20776 as its end head.
# v50 a running digest at 03:00 of day 20777, a day after a day with no entry: its end head is that checkpoint, its
#   end ER the period of 03:00 (28); refused: the end head's own period, and a term other than the end head's (29).
# v51 a ban and its lift inside the ban window on day 20777: the rekey still removes leaf 65, the checkpoint of
#   day 20778 has an empty ban set and the line's key in the removed set (32); the same state two other ways.
# v52 restated bans and lifts (33): removals, then bans and lifts in chain order, then the rest; a ban and a lift
#   of one line from two branches at one position put the lift first, and only that lift moves (35).
# the throwaway key, line keys and salts are fixed inputs. run: python3 -I days.py <out.json>
import hashlib
import json
import os
import sys

from cryptography.exceptions import InvalidTag

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.dirname(HERE)
PARTS = os.path.join(MODEL, "parts", "parts.py")
P = {"__file__": PARTS, "__name__": "parts"}
exec(compile(open(PARTS).read(), "parts.py", "exec"), P)
T = P["T"]

CID, D, DAY, DEPTH, MEMBERS = P["CID"], P["D"], P["DAY"], P["DEPTH"], P["MEMBERS"]
lbl, H, hkdf, aead, aead_open, mth = P["lbl"], P["H"], P["hkdf"], P["aead"], P["aead_open"], P["mth"]
u8, u16, u32, u64, hx, seq, kid, pub, sign = (P[k] for k in ("u8", "u16", "u32", "u64", "hx", "seq", "kid", "pub",
                                                          "sign"))
tick_n, kcv, seal_wrap, open_wrap = P["tick_n"], P["kcv"], P["seal_wrap"], P["open_wrap"]
period, er, head, sealed, entry = P["period"], P["er"], P["head"], P["sealed"], P["entry"]
leaf_hash, tree_of, all_parts, dump_bodies, dump_entry = (P[k] for k in ("leaf_hash", "tree_of", "all_parts",
                                                                       "dump_bodies", "dump_entry"))
set_root, missed_key, fresh = P["set_root"], P["missed_key"], P["fresh"]
kp, r1, r2, r3, cp, rm, jn = (P[k] for k in ("kp", "r1", "r2", "r3", "cp", "rm", "jn"))
E1, E2, E3, SEED_TK1, SEED_ADM, ADM, TK1 = (P[k] for k in ("E1", "E2", "E3", "SEED_TK1", "SEED_ADM", "ADM", "TK1"))
role = P["role"]
level, path, tparts = T["level"], T["path"], T["parts"]
CAP = kp.cap()


def root_e3(p):
    return tick_n(CID, r3["root"], p - r3["period"])


def bodies_of(ptype, items):
    # wraps or cover wraps bucketed as 8.3, sorted by child, top part first
    out = [{"type": ptype, "bucket": b["bucket"], "index": b["index"], "count": b["count"],
            "n": len(b["items"]) // 52, "items": b["items"]} for b in tparts(sorted(items))]
    if not out or out[0]["bucket"] != 0xFF:
        out.insert(0, {"type": ptype, "bucket": 0xFF, "index": 0, "count": 1, "n": 0, "items": b""})
    return out


def cover(joined):
    if not joined:
        return [1]
    hot = set()
    for j in joined:
        v = CAP + j
        while v >= 1:
            hot.add(v)
            v >>= 1
    return [v for v in range(2, 2 * CAP) if v not in hot and (v >> 1) in hot]


def digest(dtype, start_t, end_t, start_er, end_er, end_root, end_head_e, wraps, cov, xw, salt, entries, rekey,
           mention, term=1):
    # header (9.1) and parts (8.4, 9.4) of one digest; cov: (node, wrapping key) per cover node
    ctx = end_head_e["id"]
    present = dtype == 1 or (end_t % DAY // 3600) % 3 == 0
    bodies = bodies_of(dtype + 1, wraps)
    cw = [seal_wrap(u, salt, CID, 3, ctx, v, xw) for v, u in cov]
    bodies += bodies_of(5, cw)
    ml = None
    if present:
        ml = missed_key(start_root(start_er), xw, salt, start_er, end_er, ctx, 0)
        pt = u16(len(entries)) + b"".join(e + u32(p) + r for e, p, r in entries)
        bodies.append({"type": 4, "bucket": 0xFD, "index": 0, "count": 1, "n": 1,
                       "items": aead(ml, pt, CID + end_er + u16(0))})
    proot = tree_of([leaf_hash(b["items"]) for b in bodies])
    pe = int.from_bytes(end_er[32:], "big")
    pre = (u8(1) + u8(dtype) + CID + u16(0) + u32(term) + start_er + end_er + u64(start_t) + u64(end_t)
           + head(end_head_e) + salt + proot + kcv(end_root, CID, pe))
    assert len(pre) == 238
    xpt = rekey["read-auth seed"] + mention + end_head_extras_cp(end_head_e)
    xk = hkdf(end_root, salt, lbl("digest extra") + CID + end_er)
    signed = pre + aead(xk, xpt, pre) + u8(int(present)) + u8(DEPTH) + u32(len(entries)) + kid(TK1)
    assert len(signed) == 364
    dh = signed + sign(SEED_TK1, "digest", signed)
    did = H(lbl("digest id") + signed)
    prts = all_parts(did, end_t, bodies, dh)
    return {"header": dh, "id": did, "bodies": bodies, "parts": prts, "parts root": proot, "cover wraps": cw,
            "ML_0": ml, "extras plaintext": xpt, "extras key": xk, "present": present}


def end_head_extras_cp(e):
    # every end head here is a checkpoint, so it is the newest checkpoint at or below itself
    assert e["type"] == 0x05
    return e["id"]


# the checkpoint for the daily digest of day 20775, at 00:00 of day 20776 (9.3)
t_cp2 = (D + 1) * DAY
pe = period(t_cp2)
EMPTY_DELTA = u16(0) * 4
cp2_pt = (u8(1) + cp["id"] + set_root(1, [role]) + set_root(2, []) + set_root(3, []) + set_root(4, [])
          + set_root(5, []) + u8(DEPTH) + u8(1) + u16(len(EMPTY_DELTA)) + EMPTY_DELTA)
cp2 = sealed(0x05, 6, jn["id"], t_cp2, E3, root_e3, cp2_pt, seq(0x37, 16))

# v22 (a): the daily digest of day 20775
start_t, end_t = D * DAY, (D + 1) * DAY
p0 = period(start_t)
start_er, end_er = er(E1, p0), er(E3, pe)
R_END = root_e3(pe)
assert kp.key_at(1, pe) == R_END


def start_root(s_er):
    epoch, p = s_er[:32], int.from_bytes(s_er[32:], "big")
    base = {E1: r1, E3: r3}[epoch]
    return tick_n(CID, base["root"], p - base["period"])


# amendment 26: the nodes either rekey made fresh, each wrapped under every child with a member at the window end
changed = sorted(set(kp.fresh_nodes([64, 200])) | set(kp.fresh_nodes([7])))
SALT_A, XW_A = seq(0x36, 16), seq(0x24, 32)
dwraps, no_wrap = [], []
for v in changed:
    for c in (2 * v, 2 * v + 1):
        if kp.count(c) == 0:
            no_wrap.append(c)
            continue
        dwraps.append(seal_wrap(kp.key_at(c, pe), SALT_A, CID, 2, cp2["id"], c, kp.key_at(v, pe)))
assert CAP + 64 in no_wrap and CAP + 200 in no_wrap and CAP + 6 in no_wrap

# amendment 27: the cover of the join at leaf 7; leaf 6 is an empty seat
THROWAWAY = H(b"days vectors throwaway key, leaf 6")
cov_nodes = cover([7])
cov = []
for v in cov_nodes:
    if v >= CAP and (v - CAP) not in kp.occ:
        cov.append((v, THROWAWAY))
    else:
        cov.append((v, kp.key_at(v, pe)))
assert [v for v, u in cov if u == THROWAWAY] == [CAP + 6]
empty_inner = [v for v in cov_nodes if v < CAP and kp.count(v) == 0]

entries_a = [(E2, r2["period"], r2["root"]), (E3, r3["period"], r3["root"])]
M_NEXT = hkdf(R_END, CID, lbl("mention") + end_er)
dA = digest(1, start_t, end_t, start_er, end_er, R_END, cp2, dwraps, cov, XW_A, SALT_A, entries_a, r3, M_NEXT)

# checks: members present all day reach the end keys from their start keys and the digest alone
kp0 = T["Keeper"](CID, DEPTH, private=True, history=False)
kp0.occ = set(MEMBERS)
kp0.rebuild(fresh("first keying", 2 * kp0.cap() - 1), P["SALT1"], P["ostart"]["id"], r1["period"], None, 1)
assert kp0.keys[1][0] == r1["root"]
by_child = {int.from_bytes(w[:4], "big"): w for w in dwraps}
cov_by = {int.from_bytes(w[:4], "big"): w for w in dA["cover wraps"]}
wrapping = {kp.key_at(int.from_bytes(w[:4], "big"), pe) for w in dwraps} | {u for _, u in cov}


def held_at(j, p):
    return {v: kp0.key_at(v, p) for v in path(DEPTH, j)}


for j in sorted(set(MEMBERS) - {64, 200}):
    ks = held_at(j, pe)
    ns = path(DEPTH, j)
    for i in range(len(ns) - 1):
        c, v = ns[i], ns[i + 1]
        if v in changed:
            ks[v] = open_wrap(ks[c], SALT_A, CID, 2, cp2["id"], by_child[c])
        assert ks[v] == kp.key_at(v, pe)
    assert kcv(ks[1], CID, pe) == kcv(R_END, CID, pe)
    cn = [v for v in ns if v in cov_by]
    assert len(cn) == 1
    xw = open_wrap(ks[cn[0]], SALT_A, CID, 3, cp2["id"], cov_by[cn[0]])
    assert xw == XW_A
    lst = aead_open(dA["ML_0"], dA["bodies"][-1]["items"], CID + end_er + u16(0))
    assert lst == u16(2) + b"".join(e + u32(p) + r for e, p, r in entries_a)
# the removed members' old keys and the joiner's keys open nothing of it
for j in (64, 200):
    assert not (set(held_at(j, pe).values()) & wrapping)
    assert not (set(held_at(j, p0).values()) & wrapping)
j7 = [tick_n(CID, k, pe - r3["period"]) for k in kp.path_keys(7, r3["period"])]
assert not (set(j7) & {u for _, u in cov})
# the zero key ticked, a stand-in any reader can compute, does not open the empty seat's wrap
try:
    open_wrap(tick_n(CID, bytes(32), pe), SALT_A, CID, 3, cp2["id"], cov_by[CAP + 6])
    raise AssertionError("opened")
except InvalidTag:
    pass

# v50: running digest at 03:00 of day 20777; day 20776 had no entry, so no checkpoint at 00:00 of it
start2 = (D + 2) * DAY
end2 = start2 + 3 * 3600
p_s2, p_e2 = period(start2), period(end2)
start_er2, end_er2 = er(E3, p_s2), er(E3, p_e2)
assert cp2["period"] < p_s2 < p_e2
SALT_B, XW_B = seq(0x3A, 16), seq(0x25, 32)
d50 = digest(2, start2, end2, start_er2, end_er2, root_e3(p_e2), cp2, [], [(1, root_e3(p_e2))], XW_B, SALT_B, [], r3,
             bytes(32))
assert open_wrap(root_e3(p_e2), SALT_B, CID, 3, cp2["id"], d50["cover wraps"][0]) == XW_B
# refused: the end head's own period as the end ER (start after end), and term 2 on a term 1 end head
d50_b = digest(2, start2, end2, start_er2, er(E3, cp2["period"]), root_e3(cp2["period"]), cp2, [],
               [(1, root_e3(cp2["period"]))], XW_B, SALT_B, [], r3, bytes(32))
d50_t = digest(2, start2, end2, start_er2, end_er2, root_e3(p_e2), cp2, [], [(1, root_e3(p_e2))], XW_B, SALT_B, [],
               r3, bytes(32), term=2)

# requests (7.1) and the ban model of 7.1 and 9.2 (amendments 32 and 33)
LINE_SEEDS = {name: seq(a, 32) for name, a in (("L65", 0x65), ("L1", 0x71), ("L2", 0x72), ("L3", 0x73), ("X", 0x78))}
LINE = {name: pub(s) for name, s in LINE_SEEDS.items()}
ACT = {3: "setting", 4: "ban", 6: "remove", 10: "lift"}


def request(action, body, made_at, rid, time, seed=SEED_ADM[0]):
    pre = (u8(1) + u8(action) + CID + made_at + kid(pub(seed)) + u64(time) + rid + u16(len(body)) + body)
    return pre + sign(seed, "request", pre)


def ban_req(heads, made_at, rid, time):
    hs = sorted(heads)
    return request(4, u8(0) + u8(len(hs)) + b"".join(hs), made_at, rid, time)


def lift_req(heads, made_at, rid, time):
    hs = sorted(heads)
    return request(10, u8(len(hs)) + b"".join(hs), made_at, rid, time)


def heads_of(r):
    a = r[1]
    n = r[114 + 1] if a == 4 else r[114]
    at = 116 if a == 4 else 115
    return [r[at + 32 * i:at + 32 * i + 32] for i in range(n)]


def apply(bans, named, r):
    # one request on the ban set; named collects every line an applied ban named, lifted later or not
    a = r[1]
    if a == 4:
        for h in heads_of(r):
            bans.add(h)
            named.add(h)
        return "applied"
    if a == 10:
        hs = heads_of(r)
        if not all(h in bans for h in hs):
            return "refused, admin told"
        for h in hs:
            bans.discard(h)
        return "applied"
    return "applied"


def restate_order(branches):
    # branches: name -> [(position, [request])]. removals first, then bans and lifts in chain order (the
    # position of the voided entry, then branch, then entry order), then the rest. a lift naming a line head
    # that more than one branch bans or lifts at its position goes before the other bans and lifts there
    # (35). a total order: no input is refused
    rows = []
    for bi, (name, ents) in enumerate(sorted(branches.items())):
        for pos, reqs in ents:
            for i, r in enumerate(reqs):
                rows.append({"branch": name, "bi": bi, "pos": tuple(pos), "i": i, "r": r})
    naming = {}
    for x in rows:
        if x["r"][1] in (4, 10):
            for h in heads_of(x["r"]):
                naming.setdefault((x["pos"], h), set()).add(x["branch"])

    def group(x):
        return {6: 0, 9: 0, 4: 1, 10: 1}.get(x["r"][1], 2)

    def key(x):
        moved = x["r"][1] == 10 and any(len(naming[(x["pos"], h)]) > 1 for h in heads_of(x["r"]))
        return (group(x), x["pos"], 0 if moved else 1, x["bi"], x["i"])
    return sorted(rows, key=key)


def ban_items(bans):
    return sorted(h + u8(1) for h in bans)


def run_restate(base, branches):
    bans, named = set(base), set()
    out = []
    for x in restate_order(branches):
        v = apply(bans, named, x["r"])
        out.append({"branch": x["branch"], "position": list(x["pos"]), "action": ACT[x["r"][1]],
                    "request id": hx(x["r"][96:112]), "verdict": v})
    return out, bans, named


# v51: ban and lift of leaf 65's line inside the ban window, then the ban's rekey, then the checkpoint
t_ban = start2 + 4 * 3600
t_lift, t_rk = t_ban + 30, t_ban + 60
r_ban = ban_req([LINE["L65"]], head(cp2), seq(0x41, 16), t_ban - 5)
rq_ban = sealed(0x04, 7, cp2["id"], t_ban, E3, root_e3, u16(1) + u16(len(r_ban)) + r_ban, seq(0x38, 16))
r_lift = lift_req([LINE["L65"]], head(rq_ban), seq(0x42, 16), t_lift - 5)
rq_lift = sealed(0x04, 8, rq_ban["id"], t_lift, E3, root_e3, u16(1) + u16(len(r_lift)) + r_lift, seq(0x39, 16))
bans, named = set(), set()
assert apply(bans, named, r_ban) == "applied" and apply(bans, named, r_lift) == "applied"
assert bans == set() and named == {LINE["L65"]}
# the leaves to remove: every line a ban named, lifted or not (leaf 65 holds L65, no rollover)
LEAF_OF = {LINE["L65"]: 65}
gone = sorted(LEAF_OF[h] for h in named)
SALT4 = seq(0x54, 16)
r4 = kp.remove(gone, fresh("ban 65", len(kp.fresh_nodes(gone))), SALT4, rq_lift["id"], period(t_rk), None, 4)
rk = entry(0x0A, 1, 9, rq_lift["id"], t_rk, E3, SEED_TK1, r4["body"])
E4 = rk["id"]
assert 65 not in kp.occ


def root_e4(p):
    return tick_n(CID, r4["root"], p - r4["period"])


t_cp3 = (D + 3) * DAY
removed = [LINE["L65"]]
cp3_pt = (u8(1) + cp2["id"] + set_root(1, [role]) + set_root(2, []) + set_root(3, ban_items(bans))
          + set_root(4, removed) + set_root(5, []) + u8(DEPTH) + u8(1) + u16(len(EMPTY_DELTA)) + EMPTY_DELTA)
cp3 = sealed(0x05, 10, rk["id"], t_cp3, E4, root_e4, cp3_pt, seq(0x3B, 16))
# the same state two other ways: the lift after the rekey (as amendment 11), and both restated in one entry
b2_, n2_ = set(), set()
apply(b2_, n2_, r_ban)
apply(b2_, n2_, r_lift)
assert (b2_, n2_) == (bans, named)
one, b3_, n3_ = run_restate([], {"A": [([0, 1, 7], [r_ban, r_lift])]})
assert (b3_, n3_) == (bans, named) and [x["verdict"] for x in one] == ["applied", "applied"]

# v52: restated requests from voided branches, checked against the state at the base
MADE = head(cp2)
t_r = start2 + 5 * 3600
rq = {
    "set": request(3, u16(0x0001) + u16(4) + b"name", MADE, seq(0x50, 16), t_r),
    "rm X": request(6, u8(1) + LINE["X"], MADE, seq(0x51, 16), t_r + 1),
    "ban L1 a": ban_req([LINE["L1"]], MADE, seq(0x52, 16), t_r + 2),
    "lift L1": lift_req([LINE["L1"]], MADE, seq(0x53, 16), t_r + 3),
    "ban L1 b": ban_req([LINE["L1"]], MADE, seq(0x54, 16), t_r + 4),
    "ban L2": ban_req([LINE["L2"]], MADE, seq(0x55, 16), t_r + 5),
    "lift L2": lift_req([LINE["L2"]], MADE, seq(0x56, 16), t_r + 6),
    "lift L3 a": lift_req([LINE["L3"]], MADE, seq(0x57, 16), t_r + 7),
    "ban L3": ban_req([LINE["L3"]], MADE, seq(0x58, 16), t_r + 8),
    "lift L3 b": lift_req([LINE["L3"]], MADE, seq(0x59, 16), t_r + 9),
    "ban L1 c": ban_req([LINE["L1"]], MADE, seq(0x5a, 16), t_r + 10),
    "ban L2 c": ban_req([LINE["L2"]], MADE, seq(0x5b, 16), t_r + 11),
    "lift L1 c": lift_req([LINE["L1"]], MADE, seq(0x5c, 16), t_r + 12),
    "ban L3 c": ban_req([LINE["L3"]], MADE, seq(0x5d, 16), t_r + 13),
    "lift L2 c": lift_req([LINE["L2"]], MADE, seq(0x5e, 16), t_r + 14),
}
cases = {
    "one branch: setting and ban L1, lift L1, ban L1 and a removal": (
        [], {"A": [([0, 1, 7], [rq["set"], rq["ban L1 a"]]), ([0, 1, 8], [rq["lift L1"]]),
                   ([0, 1, 9], [rq["ban L1 b"], rq["rm X"]])]}),
    "two branches at (0, 1, 7): A bans L2, B lifts L2, L2 not banned at the base": (
        [], {"A": [([0, 1, 7], [rq["ban L2"]])], "B": [([0, 1, 7], [rq["lift L2"]])]}),
    "L3 banned at the base: A lifts L3 at (0, 1, 7) and bans it at (0, 1, 8), B lifts L3 at (0, 1, 8)": (
        [LINE["L3"]], {"A": [([0, 1, 7], [rq["lift L3 a"]]), ([0, 1, 8], [rq["ban L3"]])],
                       "B": [([0, 1, 8], [rq["lift L3 b"]])]}),
    # amendment 35: only the lift of the line both branches name moves; A keeps its own ban, lift of L1
    "two branches at (0, 1, 7): A bans L1 and L2 and lifts L1, B bans L3 and lifts L2, nothing banned at the base": (
        [], {"A": [([0, 1, 7], [rq["ban L1 c"], rq["ban L2 c"], rq["lift L1 c"]])],
             "B": [([0, 1, 7], [rq["ban L3 c"], rq["lift L2 c"]])]}),
}
v52 = {}
want = {0: ({LINE["L1"]}, ["applied"] * 5), 1: ({LINE["L2"]}, ["refused, admin told", "applied"]),
        2: ({LINE["L3"]}, ["applied", "refused, admin told", "applied"]),
        3: ({LINE["L2"], LINE["L3"]}, ["refused, admin told"] + ["applied"] * 4)}
for n, (name, (base, br)) in enumerate(cases.items()):
    assert all(len(i) == 33 for i in ban_items(set(base)))
    order, end, nm = run_restate(base, br)
    assert end == want[n][0] and [x["verdict"] for x in order] == want[n][1], (name, order)
    v52[name] = {
        "ban set at the base": [hx(i) for i in ban_items(set(base))],
        "branches": {b: [{"position": p, "requests": [hx(r) for r in reqs]} for p, reqs in ents]
                     for b, ents in sorted(br.items())},
        "restated order": order,
        "ban set after": [hx(i) for i in ban_items(end)],
        "ban set root after": hx(set_root(3, ban_items(end))),
        "lines whose leaves are removed (named by an applied ban)": sorted(hx(h) for h in nm),
    }
assert [x["action"] for x in v52[list(cases)[0]]["restated order"]] == ["remove", "ban", "lift", "ban", "setting"]
assert [x["branch"] for x in v52[list(cases)[1]]["restated order"]] == ["B", "A"]
assert [(x["branch"], x["action"]) for x in v52[list(cases)[3]]["restated order"]] == [
    ("B", "lift"), ("A", "ban"), ("A", "ban"), ("A", "lift"), ("B", "ban")]
assert v52[list(cases)[3]]["lines whose leaves are removed (named by an applied ban)"] == sorted(
    hx(LINE[n]) for n in ("L1", "L2", "L3"))


# output
def dump_digest(d):
    return {"header": hx(d["header"]), "digest id": hx(d["id"]), "parts root": hx(d["parts root"]),
            "list present": d["present"], "extras plaintext": hx(d["extras plaintext"]),
            "extras key": hx(d["extras key"]), "list key ML_0": hx(d["ML_0"]) if d["ML_0"] else None,
            "bodies": dump_bodies(d["bodies"]), "parts": [hx(p) for p in d["parts"]],
            "part sha-256": [hashlib.sha256(p).hexdigest() for p in d["parts"]]}


OUT = {
    "V22a_daily_digest": {"value": {
        "chain": "parts/parts.json chain, then this checkpoint at (0, 1, 6)",
        "checkpoint (end head)": dump_entry(cp2), "checkpoint plaintext": hx(cp2_pt),
        "window start time": start_t, "window end time": end_t, "window start ER": hx(start_er),
        "window end ER": hx(end_er), "end root": hx(R_END), "KCV": hx(kcv(R_END, CID, pe)), "salt S": hx(SALT_A),
        "X_W": hx(XW_A), "next day's mention seed": hx(M_NEXT),
        "nodes made fresh in the window (amendment 26)": changed,
        "digest wraps (child, item)": [[int.from_bytes(w[:4], "big"), hx(w)] for w in sorted(dwraps)],
        "children with no member at the window end, no wrap": sorted(no_wrap),
        "members at the window end": sorted(kp0.occ - {64, 200} | {7}),
        "cover nodes": cov_nodes, "empty seats in the cover (amendment 27)": [CAP + 6],
        "cover nodes above the leaves with no member (own key)": empty_inner,
        "throwaway key for leaf 6 (random in use, fixed here, forgotten after the wrap)": hx(THROWAWAY),
        "cover wraps (node, item)": [[v, hx(w)] for (v, _), w in zip(cov, dA["cover wraps"])],
        "list entries (epoch, period, root)": [[hx(e), p, hx(r)] for e, p, r in entries_a],
        "digest": dump_digest(dA),
        "checks": "members 0, 5, 65, 202, 255 reach the end root and X_W from their start keys and these parts; "
                  "the old keys of 64 and 200 and the joiner's keys are no wrapping key; the zero key ticked "
                  "does not open leaf 6's wrap",
    }, "source": "script"},
    "V50_running_digest_end": {"value": {
        "window start time": start2, "window end time": end2, "window start ER": hx(start_er2),
        "window end ER": hx(end_er2), "end head (the checkpoint of V22a, day 20776)": hx(head(cp2)),
        "end head period": cp2["period"], "start period": p_s2, "end period": p_e2, "salt S": hx(SALT_B),
        "X_W": hx(XW_B), "digest": dump_digest(d50),
        "refused headers": {
            "end ER at the end head's own period (start ER after end ER)": {"header": hx(d50_b["header"]),
                                                                            "code": "Value"},
            "term 2 on a term 1 end head": {"header": hx(d50_t["header"]), "code": "Value"},
        },
    }, "source": "script"},
    "V51_lift_in_ban_window": {"value": {
        "line head and live key of leaf 65 (fixed input, no rollover)": hx(LINE["L65"]),
        "ban request": hx(r_ban), "lift request": hx(r_lift),
        "entries (ban, lift, rekey, checkpoint)": [dump_entry(e) for e in (rq_ban, rq_lift, rk, cp3)],
        "rekey removes leaves": gone, "rekey salt (caller)": hx(SALT4), "rekey root": hx(r4["root"]),
        "rekey parts root": hx(r4["parts root"]), "checkpoint plaintext": hx(cp3_pt),
        "ban set root": hx(set_root(3, [])), "removed set root": hx(set_root(4, removed)),
        "same state": "ban, rekey, lift (as amendment 11) and ban and lift restated in one entry give the same "
                      "ban set (empty) and lines to remove (L65)",
    }, "source": "script"},
    "V52_restated_bans_and_lifts": {"value": {
        "line heads (fixed inputs)": {k: hx(v) for k, v in LINE.items() if k != "L65"},
        "cases": v52,
    }, "source": "script"},
}

if __name__ == "__main__":
    json.dump(OUT, open(sys.argv[1], "w"), indent=1)
    print("ok", len(dA["parts"]), len(dwraps), len(cov), len(d50["parts"]), len(r4["wraps"]))
