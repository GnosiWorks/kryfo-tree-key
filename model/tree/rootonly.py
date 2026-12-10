#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# kryfo tree key 0.2, vector v61: the root-only rekey (kind 1 with no leaf removed and none joined, 8.2), written
# from the spec text on tree.py's keeper (run unchanged up to its scenarios). node 1 alone takes a fresh key,
# wrapped under node 2 and node 3 where a member sits below; the operation hash binds the two empty lists.
# cases: one side history on (members under node 2 only, after the removal that emptied node 3: one wrap),
# one side history off (members under node 3 only, ticked: one wrap), both sides history off (two wraps).
# each member applies it as any path rekey and reaches the keeper's new root; a removed member opens nothing;
# with history on every member walks the link back to the first keying. random bytes are SHA-256 of
# 'tree vectors <tag>' and a u32 counter, as in tree.py. run: python3 -I rootonly.py <out.json>
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_src = open(os.path.join(HERE, "tree.py")).read()
T = {"__file__": os.path.join(HERE, "tree.py")}
exec(compile(_src[:_src.index("\ndef scenario(")], "tree.py", "exec"), T)

H, lbl, u8, u32, rnd, hx = T["H"], T["lbl"], T["u8"], T["u32"], T["rnd"], T["hx"]
Keeper, Member, fetched, dump_rekey = T["Keeper"], T["Member"], T["fetched"], T["dump_rekey"]
fresh_key, rekey_salt, seal_wrap, open_wrap = T["fresh_key"], T["rekey_salt"], T["seal_wrap"], T["open_wrap"]
history_secret, open_history_link, epoch_keys = T["history_secret"], T["open_history_link"], T["epoch_keys"]
opens_any = T["opens_any"]


def root_rekey(k, draw, caller, ctx, p, prev_ck, display):
    # 8.2: node 1 alone, wrapped under node 2 and node 3 where a member sits below. the held keys are those two
    # children's keys at p; op = H(LBL("rekey op") || depth || taken leaves || 0 || 0 || p || held ...)
    k.at(p)
    assert k.occ
    held = [(c, k.key_at(c, p)) for c in (2, 3) if k.count(c) > 0]
    taken = bytearray((k.cap() + 7) // 8)
    for j in k.occ:
        taken[j // 8] |= 1 << (j % 8)
    op_in = (lbl("rekey op") + u8(k.depth) + bytes(taken) + u32(0) + u32(0) + u32(p) + u32(len(held))
             + b"".join(u32(c) + key for c, key in held))
    op = H(op_in)
    assert op == k.op([], [], p, held)
    new = fresh_key(draw, caller, k.cid, 1, ctx, 1, op)
    salt = rekey_salt(new, caller)
    wraps = [seal_wrap(u, salt, k.cid, 1, ctx, c, new) for c, u in held]
    k.keys[1] = (new, p)
    k.rekeyed = p
    r = k.rekey_out(1, caller, salt, ctx, p, wraps, new, prev_ck, display)
    r["op input"], r["op"], r["held children"] = op_in, op, [c for c, _ in held]
    return r


def case(name, cid, depth, steps, history):
    kp = Keeper(cid, depth, False, history)
    members, gone_all, done, out = {}, {}, [], []
    display, prev_ck = 0, None
    for n, (op, a) in enumerate(steps, 1):
        rec = {"op": op}
        p = a.get("period", 0)
        ctx = rnd(name + " prev", n)
        caller = rnd(name + " salt", n)[:16]
        eid = rnd(name + " epoch id", n)
        pck = prev_ck if history else None
        display += 1
        if op == "rebuild":
            fresh = [rnd(name + " fresh %d" % n, i) for i in range(2 * kp.cap() - 1)]
            for j in a["leaves"]:
                kp.occ.add(j)
            r = kp.rebuild(fresh, caller, ctx, p, pck, display)
            members = {j: Member.from_rebuild(cid, r, j, kp.keys[kp.cap() + j][0],
                                              fetched(r, Member(cid, kp.depth, j, p, [])))
                       for j in a["leaves"]}
            rec.update({"leaves": a["leaves"], "fresh keys": [hx(x) for x in fresh]})
        elif op == "remove":
            nodes = kp.fresh_nodes(a["leaves"])
            fresh = [rnd(name + " fresh %d" % n, i) for i in range(len(nodes))]
            r = kp.remove(a["leaves"], fresh, caller, ctx, p, pck, display)
            for j in a["leaves"]:
                gone_all[j] = members.pop(j)
            for m in members.values():
                m.apply(r, fetched(r, m))
            rec.update({"leaves": a["leaves"], "fresh nodes": nodes, "fresh keys": [hx(x) for x in fresh]})
        elif op == "root only":
            draw = rnd(name + " fresh %d" % n, 0)
            r = root_rekey(kp, draw, caller, ctx, p, pck, display)
            assert len(r["wraps"]) == a["wraps"] and len(r["parts"]) == 1 and r["parts"][0]["bucket"] == 0xFF
            assert [struct.unpack(">I", w[:4])[0] for w in r["wraps"]] == r["held children"]
            for m in members.values():
                m.apply(r, fetched(r, m))
            # a member removed earlier holds no key that opens the root-only wraps, whatever its period
            for g in gone_all.values():
                g.advance(p)
                assert not opens_any(cid, g.keys, p, [r])
            rec.update({"fresh nodes": [1], "fresh keys": [hx(draw)], "op input": hx(r["op input"]),
                        "op hash": hx(r["op"]), "children wrapped": r["held children"],
                        "children with no member, no wrap": [c for c in (2, 3) if c not in r["held children"]]})
        else:
            raise SystemExit("unknown op " + op)
        rec["period"] = p
        rec["display epoch number"] = display
        rec["rekey"] = dump_rekey(r)
        er = eid + u32(p)
        rec["epoch id (fixed input)"] = hx(eid)
        sched = epoch_keys(r["root"], cid, er)
        rec["key schedule"] = {x: hx(v) for x, v in sched.items()}
        if history and done:
            # walk every link back to the first keying from this root alone
            hs = history_secret(r["root"], r["salt"], cid, r["prev"])
            for old, older in zip(reversed(done[1:] + [r]), reversed(done)):
                ck, hs = open_history_link(hs, cid, old["prev"], old["history link"])
                assert ck == older["content"] and hs == older["history secret"], (name, n)
        r["content"] = sched["content"]
        done.append(r)
        prev_ck = (sched["content"], r["history secret"])
        for m in members.values():
            assert m.keys[-1] == r["root"], (name, n)
            assert m.keys == [kp.key_at(v, p) for v in m.nodes()]
        rec["members"] = {str(j): [hx(x) for x in m.keys] for j, m in sorted(members.items())}
        out.append(rec)
    return {"cid": hx(cid), "depth": depth, "history": history, "mode": "public", "steps": out}


CID = bytes.fromhex("44be560fd505de97ec2b8d4e722a0aa2fc78fc77e7060368ff9702780326e12a")   # V5
CID_OFF = bytes.fromhex("8d95745b69610c6017f9acbe38232c38c0a66017b934e9f1726e611353b6ec8e")  # V28

OUT = {
    "about": {"value": "V61, root-only rekey (spec 0.2 8.2, kind 1 with no leaf removed and none joined, the rekey "
                       "of a link reset in 10.8): node 1 alone takes HKDF(draw, salt = caller salt, LBL('fresh key') "
                       "|| cid || 1 || prev || 1 || op), op = H(LBL('rekey op') || depth || taken leaves || removed "
                       "count 0 || joined count 0 || period || held count, then per held key its child u32 and key), "
                       "the held keys being node 2 and node 3 where a member sits below; wrapped under each of them. "
                       "steps have the shape of tree/tree.json; 'op input' is the whole hashed string. random bytes "
                       "are SHA-256 of 'tree vectors <tag>' and a u32 counter; read-auth public key in each body "
                       "is ab..ca, as in V8",
              "source": "script (model/tree/rootonly.py on tree.py): hashlib, hmac, python cryptography "
                        "(hkdf, aes-gcm), written from the spec text"},
    "one side history on": {"value": case("root only one side", CID, 3, [
        ("rebuild", {"leaves": [0, 1, 3, 5]}),
        ("remove", {"leaves": [5]}),
        ("root only", {"wraps": 1}),
    ], True), "source": "script"},
    "one side history off": {"value": case("root only right side", CID_OFF, 2, [
        ("rebuild", {"leaves": [2, 3], "period": 5}),
        ("root only", {"wraps": 1, "period": 7}),
    ], False), "source": "script"},
    "both sides history off": {"value": case("root only both sides", CID_OFF, 2, [
        ("rebuild", {"leaves": [0, 3], "period": 5}),
        ("root only", {"wraps": 2, "period": 6}),
    ], False), "source": "script"},
}

if __name__ == "__main__":
    with open(sys.argv[1], "w") as f:
        json.dump(OUT, f, indent=1)
    print("ok", {k: [len(s["rekey"]["wrap items"]) for s in v["value"]["steps"] if s["op"] == "root only"]
                 for k, v in OUT.items() if k != "about"})
