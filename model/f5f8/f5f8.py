#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# vectors V75 to V78 (spec 0.2 draft 8, Amendments 41 to 44): the chain model's round 2 findings F5 to F8 on their
# minimal traces. V75 and V76 are repair scenarios in repair.py's shape (its scenario(), run unchanged up to its
# OUT); V77 and V78 are restate readings on days.py's requests (run unchanged, nothing written), with the
# readings of KtkBan.cfg: lifted bans pending, a newcomer's restated ban applied, the door checks the ban set
# (kind 1 and 2), a voided rollover sent again, its old key in the removed set only through a ban.
# run: python3 -I f5f8.py [out.json]
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.dirname(HERE)

_rp = os.path.join(MODEL, "repair", "repair.py")
_src = open(_rp).read()
R = {"__file__": _rp, "__name__": "repair"}
exec(compile(_src[:_src.index("\nOUT = {")], "repair.py", "exec"), R)
scenario = R["scenario"]

_dp = os.path.join(MODEL, "days", "days.py")
DY = {"__file__": _dp, "__name__": "days"}
exec(compile(open(_dp).read(), "days.py", "exec"), DY)
ban_req, lift_req, restate_order, apply_, ban_items, heads_of = (DY[k] for k in (
    "ban_req", "lift_req", "restate_order", "apply", "ban_items", "heads_of"))
set_root, hx, seq, pub, H, lbl, u8 = (DY[k] for k in ("set_root", "hx", "seq", "pub", "H", "lbl", "u8"))
DCID = DY["CID"]

CID = H(lbl("f5f8 cid"))
D = 3 * 3600
P = 300


def repair_stamp(now, p, start_period, branches):
    # 8.2, Amendment 41: max(clock, P x the period of every voided rekey kept); an entry more than D after the
    # clock, and the rest of its branch, left out
    kept = []
    for b in branches:
        n = 0
        for t, _ in b:
            if t > now + D:
                break
            n += 1
        kept.append(n)
    voided = max([q for b, n in zip(branches, kept) for _, q in b[:n]] or [0])
    clock = now // p if p else 0
    period = max(clock, start_period, voided)
    time = now if p == 0 else max(now, p * period)
    return period, time, kept


# V75: base members 0 to 2 at period 0; branch A removes leaf 0 at period 1 (its keeper's clock ahead, within
# D); a far branch more than D ahead left out
NOW = 100
BR_A = [(350, 1)]
BR_FAR = [(NOW + D + 1, 40)]
period75, time75, kept75 = repair_stamp(NOW, P, 0, [BR_A, BR_FAR])
assert (period75, time75, kept75) == (1, 300, [1, 0])
old75 = max(NOW // P, 0)
assert old75 == 0
v75 = scenario("v75", CID, 2, False,
               pre=[("rebuild", {"leaves": [0, 1, 2], "period": 0})],
               branches=[("A", [("remove", {"leaves": [0], "period": 1})])],
               removed=[0], after={"period": period75})
v75["stamp"] = {
    "now": NOW, "P": P, "start period": 0, "D": D,
    "branches (entry time, period)": [BR_A, BR_FAR],
    "kept": kept75, "period": period75, "time": time75,
    "old stamp period (5.6, the start's)": old75,
    "repair at the old stamp": "refused: Period (20) by the core; members at period 1 refuse it (20) and never step",
}

# V76: line L1 (leaf 1) banned and lifted inside its window at or below the base, no rekey yet; its rekey
# only in voided branch A
L1 = pub(seq(0x71, 32))
made = DY["head"](DY["cp2"])
b76 = ban_req([L1], made, seq(0x81, 16), 1_790_000_000)
l76 = lift_req([L1], made, seq(0x82, 16), 1_790_000_030)
bans, named = set(), set()
assert apply_(bans, named, b76) == "applied" and apply_(bans, named, l76) == "applied"
assert bans == set() and named == {L1}
pending_from_set = sorted(h for h in [L1] if h in bans)
assert pending_from_set == []
v76 = scenario("v76", CID, 2, False,
               pre=[("rebuild", {"leaves": [0, 1, 2], "period": 0})],
               branches=[("A", [("remove", {"leaves": [1], "period": 1})])],
               removed=[1], after={"period": 1})
v76["chain at the base"] = {
    "cid": hx(DCID), "line heads (leaf)": {hx(L1): 1},
    "requests": [hx(b76), hx(l76)],
    "ban set at the base": [], "ban set root at the base": hx(set_root(3, [])),
    "named lines (derived from the chain)": [hx(L1)], "pending leaves": [1],
    "pending from the ban set alone (the old reading)": [],
    "removed set after": [hx(L1)], "removed set root after": hx(set_root(4, [L1])),
}


# V77, V78: restate readings
def restate(base_lines, branches, pending=()):
    # StepRe and Final of KtkBan.tla with the decided readings; requests only (a rollover is no request: its old
    # leaf goes, no key to the removed set)
    b, n = set(), set()
    rows = []
    for x in restate_order(branches):
        rows.append({"branch": x["branch"], "position": list(x["pos"]), "index": x["i"],
                     "verdict": apply_(b, n, x["r"])})
    removed = sorted(h for h in set(pending) | n if h in base_lines)
    return rows, b, n, removed


def door(bans, kinds, removed, kind, key):
    if kind == "join":
        return "refused" if key in bans or key in kinds else "taken"
    return "refused" if key in bans or key in kinds or key in removed else "taken"


L2 = pub(seq(0x72, 32))
BASE = {L1, L2}
POS = (0, 2, 1)
cases77 = []
for name, reqs in (("innocent rollover", []),
                   ("banned, then rolled over", [ban_req([L1], made, seq(0x91, 16), 1_790_000_100)]),
                   ("banned and lifted, then rolled over", [ban_req([L1], made, seq(0x92, 16), 1_790_000_100),
                                                            lift_req([L1], made, seq(0x93, 16), 1_790_000_110)])):
    br = {"B": [(POS, reqs)]} if reqs else {}
    rows, b, n, removed = restate(BASE, br)
    cases77.append({
        "name": name, "branch B": {"position": list(POS), "requests": [hx(r) for r in reqs],
                                   "then": "L1 rolls over (continuity entry, restated as the removal of its old leaf)"},
        "restate": rows, "ban set": [hx(x) for x in ban_items(b)], "ban set root": hx(set_root(3, ban_items(b))),
        "removed set": [hx(x) for x in removed], "removed set root": hx(set_root(4, removed)),
        "rollover of L1 sent again": door(b, set(), set(removed), "rollover", L1),
        "rollover of L2": door(b, set(), set(removed), "rollover", L2),
    })
assert [c["rollover of L1 sent again"] for c in cases77] == ["taken", "refused", "refused"]

NB_SEED = H(lbl("f5f8 newcomer"))
NB = pub(NB_SEED)
F_SEED = H(lbl("f5f8 frozen"))
FZ = pub(F_SEED)
X_SEED = H(lbl("f5f8 stranger"))
r78 = ban_req([NB], made, seq(0xA1, 16), 1_790_000_200)
rows, b, n, removed = restate(BASE, {"B": [((0, 2, 2), [r78])]})
assert b == {NB} and removed == []
v78 = {
    "cid": hx(DCID),
    "newcomer": {"seed": hx(NB_SEED), "key": hx(NB), "joined": "branch B, position (0, 2, 1)"},
    "branch B": {"position": [0, 2, 2], "requests": [hx(r78)]},
    "restate": rows, "ban set": [hx(x) for x in ban_items(b)], "ban set root": hx(set_root(3, ban_items(b))),
    "removed set": [], "repair": "shuts the newcomer's leaf out (test a_named_branch_joiner_is_shut_out_without_its_state)",
    "door": {
        "same join sent again, public": door(b, set(), set(), "join", NB),
        "same join sent again, ask to join": door(b, set(), set(), "join", NB),
        "stranger": {"seed": hx(X_SEED), "verdict": door(b, set(), set(), "join", pub(X_SEED))},
        "kind 2 line head": {"seed": hx(F_SEED), "ban set": [hx(FZ + u8(2))],
                             "join": door(set(), {FZ}, set(), "join", FZ),
                             "rollover": door(set(), {FZ}, set(), "rollover", FZ)},
    },
}
assert v78["door"]["same join sent again, public"] == "refused" and v78["door"]["stranger"]["verdict"] == "taken"

OUT = {
    "about": {"value": "V75 to V78 (spec 0.2 draft 8, Amendments 41 to 44), from the chain model's round 2 traces. "
                       "V75 and V76 are repair scenarios as repair.json's; V77 and V78 restate bans and lifts in "
                       "days.py's order and check the door: a join refused when its key is a line head in the ban "
                       "set (kind 1 or 2), a rollover when its old key is one or is in the removed set",
              "source": "script: f5f8.py on repair.py and days.py, written from the spec text"},
    "V75_repair_period": {"value": v75, "source": "script"},
    "V76_lifted_ban_pending": {"value": v76, "source": "script"},
    "V77_voided_rollover": {"value": {"cid": hx(DCID), "line heads": {"L1": hx(L1), "L2": hx(L2)},
                                      "line seeds": {"L1": hx(seq(0x71, 32)), "L2": hx(seq(0x72, 32))},
                                      "cases": cases77}, "source": "script"},
    "V78_newcomer_ban_door": {"value": v78, "source": "script"},
}

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "f5f8.json")
    with open(out, "w") as f:
        json.dump(OUT, f, indent=1)
    print("ok", period75, kept75, [c["rollover of L1 sent again"] for c in cases77])
