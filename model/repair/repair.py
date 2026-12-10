#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# reference for the repair rekey (kind 2, spec 0.2 8.1, 8.2, 8.4, 8.5, 3 'rekey op', outline 8.6 FK-5 to FK-7),
# written from the spec text, on tree/tree.py's keeper (run unchanged up to its scenarios).
# a base tree, two voided branches of rekeys and joins, then the new keeper's repair at the base: fresh keys for
# every inner node any branch changed and every node on the path of a leaf that is no member after it (restated
# removals, every newcomer of a voided branch); a fresh node is wrapped (kind 4, with a key hint) under every
# version its children had from the base on, except a child on such a path, which wraps under its fresh key.
# history on: one voided epoch link item per voided epoch in a type 7 part, keyed from the repair's history secret.
# every holder of every state opens the repair to the new root; no removed member and no newcomer opens a wrap.
# fixed inputs as in tree.py; epoch ids and prevs are fixed inputs. run: python3 -I repair.py [out.json]
import copy
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.dirname(HERE)

_src = open(os.path.join(MODEL, "tree", "tree.py")).read()
T = {"__file__": os.path.join(MODEL, "tree", "tree.py")}
exec(compile(_src[:_src.index("\ndef scenario(")], "tree.py", "exec"), T)
lbl, H, hkdf, aead, aead_open, mth = T["lbl"], T["H"], T["hkdf"], T["aead"], T["aead_open"], T["mth"]
u8, u16, u32, rnd, level, path, bucket = T["u8"], T["u16"], T["u32"], T["rnd"], T["level"], T["path"], T["bucket"]
tick_n, kcv, wrap_key, wrap_aad, fresh_key = T["tick_n"], T["kcv"], T["wrap_key"], T["wrap_aad"], T["fresh_key"]
rekey_salt, read_auth_seed, history_secret = T["rekey_salt"], T["read_auth_seed"], T["history_secret"]
history_link, open_history_link, epoch_keys = T["history_link"], T["open_history_link"], T["epoch_keys"]
seal_wrap, open_wrap, Keeper, Member, fetched, dump_rekey = (T[k] for k in (
    "seal_wrap", "open_wrap", "Keeper", "Member", "fetched", "dump_rekey"))
hx = T["hx"]

REPAIR = 4                     # wrap kind of every repair wrap (8.2)
RWRAP = 56
RPART_ITEMS = (65536 - 81 - 64) // RWRAP
LINK_ITEM = 112
RA_PUB = bytes(range(0xAB, 0xAB + 32))   # read-auth public key placeholder, as tree.py


def key_hint(u):
    return H(lbl("key hint") + u)[:4]


def seal_repair(u, salt, cid, ctx, child, pt):
    # 8.2: child u32, key hint, AEAD under WK(U, kind 4)
    return u32(child) + key_hint(u) + aead(wrap_key(u, salt, cid, REPAIR, ctx, child), pt,
                                           wrap_aad(cid, REPAIR, ctx, child))


def open_repair(u, salt, cid, ctx, item):
    child = struct.unpack(">I", item[:4])[0]
    return aead_open(wrap_key(u, salt, cid, REPAIR, ctx, child), item[8:], wrap_aad(cid, REPAIR, ctx, child))


def voided_key(hs, salt, cid, eid):
    return hkdf(hs, salt, lbl("voided link") + cid + eid)


def seal_voided(hs, salt, cid, eid, ck, vhs):
    # 8.5: voided epoch id, then its CK and hs sealed under the repair's own history secret; AAD cid || id
    return eid + aead(voided_key(hs, salt, cid, eid), ck + vhs, cid + eid)


def open_voided(hs, salt, cid, item):
    eid = item[:32]
    pt = aead_open(voided_key(hs, salt, cid, eid), item[32:], cid + eid)
    return eid, pt[:32], pt[32:]


def rparts(items):
    # 8.3, 8.4: top part first, then buckets ascending; items already sorted by child, hint, then ciphertext
    by = {}
    for it in items:
        by.setdefault(bucket(struct.unpack(">I", it[:4])[0]), []).append(it)
    order = ([0xFF] if 0xFF in by else []) + sorted(b for b in by if b != 0xFF)
    out = []
    for b in order:
        its = by[b]
        chunks = [its[i:i + RPART_ITEMS] for i in range(0, len(its), RPART_ITEMS)]
        for i, c in enumerate(chunks):
            out.append({"type": 1, "bucket": b, "index": i, "count": len(chunks), "items": b"".join(c)})
    return out


def leaf_list(prts):
    # 8.4: one 35 B item per part under the parts root; empty with one part
    if len(prts) < 2:
        return b""
    return b"".join(u8(p["type"]) + u8(p["bucket"]) + u8(p["index"]) + H(b"\x00" + p["items"]) for p in prts)


def under(depth, v, j):
    l = level(v)
    lo = (v << (depth - l)) - (1 << depth)
    return lo <= j < lo + (1 << (depth - l))


def versions(trees, v, p):
    # every version of node v's key from the base on, ticked to p, first seen first; only from a tree with a
    # member under v: a version nobody held is no wrapping key (core choice, spec gap 2)
    out = []
    for t in trees:
        if v in t.keys and any(under(t.depth, v, j) for j in t.occ):
            k = t.key_at(v, p)
            if k not in out:
                out.append(k)
    return out


def repair(base, states, removed, joined, draws, caller, ctx, p, back, voided, display):
    """base: the keeper tree at the base; states: the tree after every voided rekey or join of either branch;
    removed: the restated removals; joined: every newcomer of a voided branch. returns (new tree, rekey)."""
    cap, depth, cid = base.cap(), base.depth, base.cid
    assert removed == sorted(set(removed)) and all(j in base.occ for j in removed)
    assert joined == sorted(set(joined)) and not (set(joined) & base.occ)
    # a keeper that lacks a branch's joins rebuilds instead (8.2)
    newcomers = set()
    for t in states:
        assert t.depth == depth, "a repair across a grow is not in version 1"
        newcomers |= t.occ - base.occ
    assert newcomers == set(joined), "every newcomer of a voided branch must be named"
    members = base.occ - set(removed)
    # nodes on the path of a leaf that is no member after the repair: never a wrapping key, any version
    hot = set()
    for j in removed + joined:
        hot |= set(path(depth, j))
    fresh = plan_fresh(base, states, removed, joined, p)
    assert len(draws) == len(fresh) and fresh[0] == 1

    def count(c):
        return sum(1 for j in members if under(depth, c, j))

    trees = [base] + states
    held = []
    for v in fresh:
        for c in (2 * v, 2 * v + 1):
            if count(c) and c not in hot:
                held += [(c, u) for u in versions(trees, c, p)]
    held.sort()
    # 3 'rekey op': depth, taken leaves (before), removed, joined count 0 (a repair joins nobody; its newcomers
    # are shut out, core choice, spec gap 1), period, held versions by child then key, fresh node count and nodes
    m = bytearray((cap + 7) // 8)
    for j in base.occ:
        m[j // 8] |= 1 << (j % 8)
    b = lbl("rekey op") + u8(depth) + bytes(m) + u32(len(removed)) + b"".join(u32(j) for j in removed)
    b += u32(0)
    b += u32(p) + u32(len(held)) + b"".join(u32(c) + k for c, k in held)
    b += u32(len(fresh)) + b"".join(u32(v) for v in fresh)
    op = H(b)
    new = {v: fresh_key(d, caller, cid, 2, ctx, v, op) for v, d in zip(fresh, draws)}
    root = new[1]
    salt = rekey_salt(root, caller)
    wraps = []
    for v in fresh:
        for c in (2 * v, 2 * v + 1):
            if not count(c):
                continue
            us = [new[c]] if c in hot else versions(trees, c, p)
            wraps += [seal_repair(u, salt, cid, ctx, c, new[v]) for u in us]
    # by child, hint, then ciphertext: the bytes of the item (a hint tie goes by the ciphertext)
    wraps.sort()
    prts = rparts(wraps)
    hs = history_secret(root, salt, cid, ctx)
    links = b""
    if base.history:
        items = sorted(seal_voided(hs, salt, cid, eid, ck, vhs) for eid, ck, vhs in voided)
        assert 1 <= len(items) <= 64
        links = b"".join(items)
        prts.append({"type": 7, "bucket": 0xFF, "index": 0, "count": 1, "items": links})
    else:
        assert not voided
    link = history_link(hs, cid, ctx, back) if back is not None else b""
    k = kcv(root, cid, p)
    proot = mth([x["items"] for x in prts])
    body = (salt + u8(2) + u32(display) + u8(depth) + u32(len(wraps)) + u16(len(prts)) + proot + RA_PUB + k
            + u8(len(link)) + link)
    # the tree after the repair: the base with fresh keys, restated removals gone, newcomers never in
    t = copy.deepcopy(base)
    t.at(p)
    for v in fresh:
        t.keys[v] = (new[v], p)
    for j in removed:
        t.occ.discard(j)
        del t.keys[cap + j]
    t.rekeyed = p
    r = {"kind": 2, "period": p, "prev": ctx, "caller salt": caller, "salt": salt, "depth": depth,
         "wraps": wraps, "parts": prts, "parts root": proot, "root": root, "KCV": k,
         "read-auth seed": read_auth_seed(root, salt, cid), "history secret": hs, "history link": link,
         "body": body, "fresh nodes": fresh, "held": held, "op": op, "links": links,
         "leaf list": leaf_list(prts)}
    return t, r


def member_repair(cid, depth, leaf, at, keys, r):
    # a holder of any version: ticks to the repair's period, then bottom-up opens each fresh parent with the
    # wrap whose hint matches the version of the child it held, or the child's fresh key
    keys = [tick_n(cid, k, r["period"] - at) for k in keys]
    old = list(keys)
    by = {}
    for w in r["wraps"]:
        by.setdefault(struct.unpack(">I", w[:4])[0], []).append(w)
    fresh = {c >> 1 for c in by}
    ns = path(depth, leaf)
    for i in range(len(ns) - 1):
        if ns[i] >> 1 not in fresh:
            continue
        got = None
        for u in (old[i], keys[i]):
            for w in by.get(ns[i], []):
                if w[4:8] == key_hint(u):
                    got = open_repair(u, r["salt"], cid, r["prev"], w)
                    break
            if got:
                break
        assert got is not None, ("no wrap opens", leaf, ns[i])
        keys[i + 1] = got
    assert kcv(keys[-1], cid, r["period"]) == r["KCV"]
    return keys


def opens_none(cid, keys, at, r):
    # no key it holds, ticked to the repair's period, opens any wrap, whatever the hint
    for k in keys:
        kk = tick_n(cid, k, r["period"] - at)
        for w in r["wraps"]:
            try:
                open_repair(kk, r["salt"], cid, r["prev"], w)
            except Exception:
                continue
            return False
    return True


def dump_repair(r):
    d = dump_rekey(r)
    d["parts"] = [{"type": p["type"], "bucket": p["bucket"], "index": p["index"], "count": p["count"],
                   "items": hx(p["items"])} for p in r["parts"]]
    d["fresh nodes"] = r["fresh nodes"]
    d["held versions (child, key)"] = [[c, hx(k)] for c, k in r["held"]]
    d["op"] = hx(r["op"])
    d["voided epoch link items"] = [hx(r["links"][i:i + LINK_ITEM]) for i in range(0, len(r["links"]), LINK_ITEM)]
    d["leaf list"] = hx(r["leaf list"])
    return d


class World:
    # one keeper line: rekeys and joins with fixed inputs, every epoch's content key and history secret
    def __init__(self, name, kp):
        self.name, self.kp, self.n = name, kp, 0
        self.back = None      # (ck, hs) of the newest epoch
        self.epochs = []      # (eid, ck, hs) of each rekey on this line

    def inputs(self):
        self.n += 1
        return (rnd(self.name + " prev", self.n), rnd(self.name + " salt", self.n)[:16],
                rnd(self.name + " epoch id", self.n))

    def finish(self, r, eid, p):
        ck = epoch_keys(r["root"], self.kp.cid, eid + u32(p))["content"]
        if self.kp.history:
            self.back = (ck, r["history secret"])
        self.epochs.append((eid, ck, r["history secret"]))
        return ck

    def step(self, op, a, display):
        kp, p = self.kp, a.get("period", self.kp.period)
        rec = {"op": op, "period": p}
        ctx, salt, eid = self.inputs()
        back = self.back if kp.history else None
        tag = "%s %d" % (self.name, self.n)
        if op == "rebuild":
            fresh = [rnd(tag + " fresh", i) for i in range(2 * kp.cap() - 1)]
            for j in a["leaves"]:
                kp.occ.add(j)
            r = kp.rebuild(fresh, salt, ctx, p, back, display)
            rec.update({"leaves": a["leaves"], "fresh keys": [hx(k) for k in fresh]})
        elif op == "join":
            k = rnd(tag + " leaf key", 0)
            keys = kp.join(a["leaf"], k, p)
            rec.update({"leaf": a["leaf"], "leaf key": hx(k), "path keys": [hx(x) for x in keys]})
            return rec
        elif op in ("remove", "join rekey"):
            leaves, joined = a.get("leaves", []), a.get("joins", [])
            nodes = kp.fresh_nodes(leaves + joined)
            fresh = [rnd(tag + " fresh", i) for i in range(len(nodes))]
            lks = [rnd(tag + " leaf key", j) for j in joined]
            r = kp.path_rekey(leaves, list(zip(joined, lks)), fresh, salt, ctx, p, back, display)
            rec.update({"leaves": leaves, "joins": joined, "fresh nodes": nodes, "fresh keys": [hx(k) for k in fresh],
                        "leaf keys": [hx(k) for k in lks]})
        else:
            raise SystemExit("unknown op " + op)
        ck = self.finish(r, eid, p)
        rec.update({"display epoch number": display, "epoch id (fixed input)": hx(eid), "content key": hx(ck),
                    "rekey": dump_rekey(r)})
        return rec


def holders(states):
    # every (leaf, period, keys) some device can hold: each member's path in each state
    out = []
    seen = set()
    for t in states:
        for j in sorted(t.occ):
            ks = tuple(t.path_keys(j, t.period))
            if (j, ks) not in seen:
                seen.add((j, ks))
                out.append((j, t.period, list(ks)))
    return out


def scenario(name, cid, depth, history, pre, branches, removed, after):
    kp = Keeper(cid, depth, False, history)
    w = World(name + " base", kp)
    display = 0
    steps = []
    for op, a in pre:
        if op != "join":
            display += 1
        steps.append(w.step(op, a, display))
    base = copy.deepcopy(kp)
    base_back, base_disp = w.back, display
    states, voided, out_br = [], [], {}
    for bname, ops in branches:
        bw = World(name + " " + bname, copy.deepcopy(base))
        bw.back = base_back
        d = base_disp
        recs = []
        for op, a in ops:
            if op != "join":
                d += 1
            recs.append(bw.step(op, a, d))
            states.append(copy.deepcopy(bw.kp))
        voided += bw.epochs
        out_br[bname] = recs
    joined = sorted(set().union(*(t.occ - base.occ for t in states)))
    p = after["period"]
    rw = World(name + " repair", None)
    ctx, caller, eid = rw.inputs()
    # draws: one per fresh node, ascending
    nf = len(plan_fresh(base, states, removed, joined, p))
    draws = [rnd(name + " repair fresh", i) for i in range(nf)]
    t, r = repair(base, states, removed, joined, draws, caller, ctx, p, base_back if history else None,
                  voided if history else [], base_disp + 1)
    ck_r = epoch_keys(r["root"], cid, eid + u32(p))["content"]
    # every holder: members reach the new path, the shut out open nothing
    hs_out = []
    for j, at, keys in holders([base] + states):
        if j in t.occ:
            got = member_repair(cid, depth, j, at, keys, r)
            assert got == t.path_keys(j, p), (name, j)
            hs_out.append({"leaf": j, "held at": at, "keys": [hx(k) for k in keys], "opens": True})
        else:
            assert opens_none(cid, keys, at, r), (name, "shut out opened", j)
            hs_out.append({"leaf": j, "held at": at, "keys": [hx(k) for k in keys], "opens": False})
    # the removed and the newcomers hold no wrapping key of any version
    wrapping = {c for c, _ in r["held"]}
    for j in removed + joined:
        assert not (set(path(depth, j)) & wrapping)
    res = {"cid": hx(cid), "depth": depth, "history": history, "mode": "public", "pre": steps,
           "branches": out_br, "base display epoch": base_disp,
           "base back (content key, history secret)": [hx(x) for x in base_back] if base_back else None,
           "repair": {"period": p, "removed": removed, "joined": joined,
                      "fresh keys": [hx(d) for d in draws], "display epoch number": base_disp + 1,
                      "epoch id (fixed input)": hx(eid), "content key": hx(ck_r),
                      "voided epochs (id, content key, history secret)": [[hx(e), hx(c), hx(h)] for e, c, h in
                                                                         sorted(voided)],
                      "rekey": dump_repair(r)},
           "holders": hs_out,
           "members after": {str(j): [hx(k) for k in t.path_keys(j, p)] for j in sorted(t.occ)}}
    # after the repair: a path rekey, then a public join; the joiner walks back from its root alone
    if after.get("then"):
        aw = World(name + " after", t)
        aw.back = (ck_r, r["history secret"]) if history else None
        recs = []
        d = base_disp + 1
        for op, a in after["then"]:
            if op != "join":
                d += 1
            recs.append(aw.step(op, a, d))
        res["after"] = recs
        if history:
            # the last rekey on the line and the joiner's path
            last = recs[-2]["rekey"]
            jr = recs[-1]
            jroot = bytes.fromhex(jr["path keys"][-1])
            assert jroot == bytes.fromhex(last["root"])
            hs = history_secret(jroot, bytes.fromhex(last["salt S"]), cid, bytes.fromhex(last["prev"]))
            ck, hs = open_history_link(hs, cid, bytes.fromhex(last["prev"]), bytes.fromhex(last["history link"]))
            assert ck == ck_r and hs == r["history secret"]
            walk = {"repair": [hx(ck), hx(hs)]}
            got = []
            for i in range(0, len(r["links"]), LINK_ITEM):
                e, c, h = open_voided(hs, r["salt"], cid, r["links"][i:i + LINK_ITEM])
                got.append((e, c, h))
            assert got == sorted(voided)
            walk["voided"] = [[hx(e), hx(c), hx(h)] for e, c, h in got]
            ck0, hs0 = open_history_link(hs, cid, r["prev"], r["history link"])
            assert (ck0, hs0) == base_back
            walk["base"] = [hx(ck0), hx(hs0)]
            # each voided epoch's history secret goes on back through its own branch to the base
            for bname, recs_b in out_br.items():
                rk = [x for x in recs_b if "rekey" in x]
                h = None
                for e, c, hh in got:
                    if e == bytes.fromhex(rk[-1]["epoch id (fixed input)"]):
                        h = hh
                for x in reversed(rk):
                    c, h = open_history_link(h, cid, bytes.fromhex(x["rekey"]["prev"]),
                                             bytes.fromhex(x["rekey"]["history link"]))
                assert (c, h) == base_back
            res["late joiner walk"] = walk
    return res


def plan_fresh(base, states, removed, joined, p):
    # every inner node changed after the base in any branch, every inner node on the path of a removed leaf or
    # a newcomer, and their ancestors, ascending
    cap, depth = base.cap(), base.depth
    fresh = set()
    for j in removed + joined:
        fresh |= {v for v in path(depth, j) if v < cap}
    for t in states:
        for v in range(1, cap):
            a = base.key_at(v, p) if v in base.keys else None
            b = t.key_at(v, p) if v in t.keys else None
            if a != b:
                fresh.add(v)
    for v in list(fresh):
        while v > 1:
            v >>= 1
            fresh.add(v)
    return sorted(fresh)


CID = bytes.fromhex("44be560fd505de97ec2b8d4e722a0aa2fc78fc77e7060368ff9702780326e12a")
CID_OFF = bytes.fromhex("8d95745b69610c6017f9acbe38232c38c0a66017b934e9f1726e611353b6ec8e")

OUT = {
    "about": {"value": "repair rekey reference (spec 0.2 8.1, 8.2, 8.4, 8.5, 3 'rekey op', outline 8.6): the tree "
                       "code and fixed-input rules are tree/tree.json's. A base tree, two voided branches (each "
                       "branch's states are the tree after each of its steps), the restated removals and every "
                       "newcomer of a voided branch, then the repair at the base: fresh nodes are every inner node a "
                       "branch changed, every inner node on the path of a removed leaf or a newcomer, and their "
                       "ancestors, ascending, one draw each; node v takes HKDF(draw, salt = caller salt, LBL('fresh "
                       "key') || cid || 2 || prev || v || op), op = H(LBL('rekey op') || depth || taken leaves at "
                       "the base || removed count and leaves || joined count 0 || period || held count, "
                       "then per held version child u32 and key, by child then key || fresh count and nodes). A "
                       "fresh node is wrapped (kind 4: child, key hint, AEAD) under every version from the base on, "
                       "held in the base or a state with a member under it, of each child with a member after the repair, except a child on the path of a removed leaf "
                       "or newcomer, which wraps under its fresh key only; items sorted by child, hint, then ciphertext. History "
                       "on: a type 7 part of 112 B voided epoch link items, sorted by voided epoch id, keyed from the "
                       "repair's history secret; the history link carries the base epoch back. 'holders' are every "
                       "path some device can hold (each member of the base and of each state)",
              "source": "script: hashlib, hmac, python cryptography 46 (hkdf, aes-gcm), written from the spec text"},
    "history on depth 4": {"value": scenario("repair on", CID, 4, True,
        pre=[("rebuild", {"leaves": [0, 1, 2, 3, 5, 6, 8, 9, 12, 13]}), ("join", {"leaf": 4})],
        branches=[("A", [("remove", {"leaves": [2]}), ("join", {"leaf": 10}), ("remove", {"leaves": [8, 9]})]),
                  ("B", [("remove", {"leaves": [5]}), ("join", {"leaf": 14}), ("remove", {"leaves": [12, 13]})])],
        removed=[2, 12, 13],
        after={"period": 0, "then": [("remove", {"leaves": [0]}), ("join", {"leaf": 15})]}),
        "source": "script"},
    "history off depth 3": {"value": scenario("repair off", CID_OFF, 3, False,
        pre=[("rebuild", {"leaves": [0, 1, 2, 4, 5, 6], "period": 5}), ("remove", {"leaves": [6], "period": 5})],
        branches=[("A", [("remove", {"leaves": [1], "period": 6}), ("join rekey", {"joins": [3], "period": 6})]),
                  ("B", [("join", {"leaf": 7, "period": 7}), ("remove", {"leaves": [5], "period": 7})])],
        removed=[1],
        after={"period": 8}),
        "source": "script"},
}

out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "repair.json")
with open(out, "w") as f:
    json.dump(OUT, f, indent=1)
print("ok", {k: len(v["value"]["repair"]["rekey"]["wrap items"]) for k, v in OUT.items() if k != "about"})
