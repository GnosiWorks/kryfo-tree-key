#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# kryfo tree key 0.2: three more running digests on the chain of days.py (run here unchanged), all at 06:00 of
# day 20777, two hours after the v51 rekey that removed leaf 65 (E4 at 04:01). the window starts where the
# daily digest of day 20776 ended, at (E3, 00:00 of day 20777); nothing joined, so the cover is node 1. the end
# head is the newest entry, the newest checkpoint is v22 (a)'s.
# v62 a running digest with a non-empty missed-epoch list: the list holds E4.
# v63 the same day with a grow (kind 4, depth 8 to 9) at 05:00 after E4: the nodes E4 made fresh, renumbered,
#   and node 1 of the grow get digest wraps at depth 9; the list holds E4 and the grow.
# v64 the same day with a root-only rekey (kind 1, no leaf removed or joined, 8.2) at 05:00 after E4: node 1
#   wrapped under nodes 2 and 3; the list holds E4 and the root-only rekey.
# each is checked as a member present all day: from its keys at the window start it reaches the end root, X_W
# and the list. salts, X_W and the keepers' draws are fixed inputs. run: python3 -I more.py <out.json>
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.dirname(HERE)
G = {"__file__": os.path.join(HERE, "days.py"), "__name__": "days"}
exec(compile(open(os.path.join(HERE, "days.py")).read(), "days.py", "exec"), G)
P, T = G["P"], G["T"]

CID, D, DAY, CAP8 = G["CID"], G["D"], G["DAY"], G["CAP"]
lbl, H, hkdf, aead, aead_open = G["lbl"], G["H"], G["hkdf"], G["aead"], G["aead_open"]
u8, u16, u32, u64, hx, seq, kid = (G[k] for k in ("u8", "u16", "u32", "u64", "hx", "seq", "kid"))
tick_n, kcv, seal_wrap, open_wrap = G["tick_n"], G["kcv"], G["seal_wrap"], G["open_wrap"]
period, er, head, entry = G["period"], G["er"], G["head"], G["entry"]
leaf_hash, tree_of, all_parts, missed_key, fresh = (G[k] for k in ("leaf_hash", "tree_of", "all_parts",
                                                                   "missed_key", "fresh"))
bodies_of, dump_digest, dump_entry = G["bodies_of"], G["dump_digest"], G["dump_entry"]
SEED_TK1, TK1 = G["SEED_TK1"], G["TK1"]
level, path, grow_map = T["level"], T["path"], T["grow_map"]
fresh_key, rekey_salt = T["fresh_key"], T["rekey_salt"]
kp, r3, r4, rk, cp2, E3, E4 = (G[k] for k in ("kp", "r3", "r4", "rk", "cp2", "E3", "E4"))
root_e3 = G["root_e3"]
SEED_TK1 = G["SEED_TK1"]

# the tree at E3, for the members' keys at the window start: parts.py run again, unchanged
P2 = {"__file__": os.path.join(MODEL, "parts", "parts.py"), "__name__": "parts"}
exec(compile(open(os.path.join(MODEL, "parts", "parts.py")).read(), "parts.py", "exec"), P2)
kp_e3 = P2["kp"]
assert kp_e3.key_at(1, r3["period"]) == r3["root"] and 65 in kp_e3.occ

start2 = (D + 2) * DAY
end6 = start2 + 6 * 3600
t_x = start2 + 5 * 3600
p_s2, p_e = period(start2), period(end6)
start_er2 = er(E3, p_s2)
assert r4["period"] <= period(t_x) <= p_e


def root_rekey(k, draw, caller, ctx, p, prev_ck, display):
    # 8.2: kind 1 with no leaf removed and none joined. node 1 alone takes a fresh key, wrapped under node 2 and
    # node 3 where a member sits below; the operation hash binds the two empty lists
    k.at(p)
    assert k.occ
    held = [(c, k.key_at(c, p)) for c in (2, 3) if k.count(c) > 0]
    op = k.op([], [], p, held)
    new = fresh_key(draw, caller, k.cid, 1, ctx, 1, op)
    salt = rekey_salt(new, caller)
    wraps = [seal_wrap(u, salt, k.cid, 1, ctx, c, new) for c, u in held]
    k.keys[1] = (new, p)
    k.rekeyed = p
    return k.rekey_out(1, caller, salt, ctx, p, wraps, new, prev_ck, display)


def digest(k, end_head_e, fresh_nodes, entries, read_auth, salt, xw):
    # a running digest at 06:00 from the window start (E3, 00:00) to the end head's epoch at the period of 06:00
    ctx = end_head_e["id"]
    end_epoch = entries[-1][0]
    end_er = er(end_epoch, p_e)
    end_root = k.key_at(1, p_e)
    wraps, no_wrap = [], []
    for v in fresh_nodes:
        for c in (2 * v, 2 * v + 1):
            if c >= 2 * k.cap():
                continue
            if k.count(c) == 0:
                no_wrap.append(c)
                continue
            wraps.append(seal_wrap(k.key_at(c, p_e), salt, CID, 2, ctx, c, k.key_at(v, p_e)))
    bodies = bodies_of(3, wraps)
    cw = [seal_wrap(end_root, salt, CID, 3, ctx, 1, xw)]
    bodies += bodies_of(5, cw)
    ml = missed_key(root_e3(p_s2), xw, salt, start_er2, end_er, ctx, 0)
    pt = u16(len(entries)) + b"".join(e + u32(p) + r for e, p, r in entries)
    bodies.append({"type": 4, "bucket": 0xFD, "index": 0, "count": 1, "n": 1,
                   "items": aead(ml, pt, CID + end_er + u16(0))})
    proot = tree_of([leaf_hash(b["items"]) for b in bodies])
    pre = (u8(1) + u8(2) + CID + u16(0) + u32(1) + start_er2 + end_er + u64(start2) + u64(end6)
           + head(end_head_e) + salt + proot + kcv(end_root, CID, p_e))
    assert len(pre) == 238
    xpt = read_auth + bytes(32) + cp2["id"]
    xk = hkdf(end_root, salt, lbl("digest extra") + CID + end_er)
    signed = pre + aead(xk, xpt, pre) + u8(1) + u8(k.depth) + u32(len(entries)) + kid(TK1)
    assert len(signed) == 364
    dh = signed + G["sign"](SEED_TK1, "digest", signed)
    did = H(lbl("digest id") + signed)
    d = {"header": dh, "id": did, "bodies": bodies, "parts": all_parts(did, end6, bodies, dh), "parts root": proot,
         "ML_0": ml, "extras plaintext": xpt, "extras key": xk, "present": True}
    # members present all day: start keys at E3, renumbered to the end depth, ticked to the end, then up the wraps
    by = {int.from_bytes(w[:4], "big"): w for w in wraps}
    grows = k.depth - kp_e3.depth
    for j in sorted(k.occ):
        ks = {}
        for v in path(kp_e3.depth, j):
            u = kp_e3.key_at(v, p_s2)
            for _ in range(grows):
                v = grow_map(v)
            ks[v] = tick_n(CID, u, p_e - p_s2)
        r_start = kp_e3.key_at(1, p_s2)
        ns = path(k.depth, j)
        for c, v in zip(ns, ns[1:]):
            if v in fresh_nodes:
                ks[v] = open_wrap(ks[c], salt, CID, 2, ctx, by[c])
            assert ks[v] == k.key_at(v, p_e), (j, v)
        assert open_wrap(ks[1], salt, CID, 3, ctx, cw[0]) == xw
        assert aead_open(missed_key(r_start, xw, salt, start_er2, end_er, ctx, 0), bodies[-1]["items"],
                         CID + end_er + u16(0)) == pt
    # leaf 65, removed in the window: none of its keys is a wrapping key
    old = {kp_e3.key_at(v, q) for v in path(kp_e3.depth, 65) for q in (p_s2, p_e)}
    assert not old & {k.key_at(c, p_e) for c in by}
    return d, sorted(by), sorted(no_wrap)


list_e4 = (E4, r4["period"], r4["root"])
fresh_e4 = kp.fresh_nodes([65])

# v62: E4 alone
d62, w62, n62 = digest(kp, rk, fresh_e4, [list_e4], r4["read-auth seed"], seq(0x3C, 16), seq(0x26, 32))

# v63: a grow at 05:00 after E4
kg = copy.deepcopy(kp)
SALT_G = seq(0x56, 16)
r5g = kg.grow(fresh("grow", kg.grow_fresh_count()), SALT_G, rk["id"], period(t_x), None, 5)
gk = entry(0x0A, 1, 10, rk["id"], t_x, E4, SEED_TK1, r5g["body"])
grow_fresh = [1] + [v for v in range(2, kg.cap()) if (v >> (level(v) - 1)) == 3]
fresh_g = sorted({grow_map(v) for v in fresh_e4} | set(grow_fresh))
d63, w63, n63 = digest(kg, gk, fresh_g, [list_e4, (gk["id"], r5g["period"], r5g["root"])], r5g["read-auth seed"],
                       seq(0x3D, 16), seq(0x27, 32))
assert kg.depth == 9 and 3 in n63

# v64: a root-only rekey at 05:00 after E4
kr = copy.deepcopy(kp)
SALT_R = seq(0x57, 16)
r5r = root_rekey(kr, fresh("root only", 1)[0], SALT_R, rk["id"], period(t_x), None, 5)
rr = entry(0x0A, 1, 10, rk["id"], t_x, E4, SEED_TK1, r5r["body"])
assert len(r5r["wraps"]) == 2
d64, w64, n64 = digest(kr, rr, sorted(set(fresh_e4) | {1}), [list_e4, (rr["id"], r5r["period"], r5r["root"])],
                       r5r["read-auth seed"], seq(0x3E, 16), seq(0x28, 32))


def dump(d, salt, xw, end_head_e, fresh_nodes, wrapped, no_wrap, entries, extra):
    out = {"window start ER": hx(start_er2), "window start time": start2, "window end time": end6,
           "end period": p_e, "end head": hx(head(end_head_e)), "newest checkpoint (V22a)": hx(cp2["id"]),
           "salt S": hx(salt), "X_W": hx(xw), "nodes made fresh in the window, numbered at the end": fresh_nodes,
           "children wrapped": wrapped, "children with no member, no wrap": no_wrap,
           "list entries (epoch, period, root)": [[hx(e), p, hx(r)] for e, p, r in entries],
           "digest": dump_digest(d)}
    out.update(extra)
    return out


OUT = {
    "V62_running_digest_with_list": {"value": dump(
        d62, seq(0x3C, 16), seq(0x26, 32), rk, fresh_e4, w62, n62, [list_e4],
        {"chain": "days.json V51 entries up to the rekey (E4, end head)"}), "source": "script"},
    "V63_running_digest_across_a_grow": {"value": dump(
        d63, seq(0x3D, 16), seq(0x27, 32), gk, fresh_g, w63, n63,
        [list_e4, (gk["id"], r5g["period"], r5g["root"])],
        {"grow": {"draws": "parts vectors grow || i, 512 of them", "caller salt": hx(SALT_G),
                  "root": hx(r5g["root"]), "parts root": hx(r5g["parts root"]), "entry": dump_entry(gk)},
         "depth at the end": kg.depth}), "source": "script"},
    "V64_running_digest_with_root_only_rekey": {"value": dump(
        d64, seq(0x3E, 16), seq(0x28, 32), rr, sorted(set(fresh_e4) | {1}), w64, n64,
        [list_e4, (rr["id"], r5r["period"], r5r["root"])],
        {"root-only rekey": {"draw": hx(fresh("root only", 1)[0]), "caller salt": hx(SALT_R),
                             "root": hx(r5r["root"]), "parts root": hx(r5r["parts root"]),
                             "wraps": [hx(w) for w in r5r["wraps"]], "entry": dump_entry(rr)}}),
        "source": "script"},
}

if __name__ == "__main__":
    json.dump(OUT, open(sys.argv[1], "w"), indent=1)
    print("ok", len(d62["parts"]), len(d63["parts"]), len(d64["parts"]), len(w62), len(w63), len(w64))
