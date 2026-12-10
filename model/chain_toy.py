#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# toy model of the ktk chain resolution rule (spec outline 0.1.1, 8.4 and 8.5).
# not app code, not a proof. checks the rule on random small runs.
# owner steps (amendment 24): rotations and transfers form the owner line; a transfer and any other step at its
# count freeze the community.
# run: python3 -I chain_toy.py [runs] [seed] [spec|walk-lower|any-term|outranked-base|every-count]
# walk-lower, any-term, outranked-base and every-count are rejected draft rules, kept to show the checks catch
# them.
import itertools
import random
import sys

VARIANT = "spec"


class E:
    # one signed object: a term start (seq 0), an entry, or rotation 1 (rot: its void position (term, seq) for
    # objects at count 0); rots is the rotation count of a start or entry, 0 or 1
    def __init__(self, eid, term, seq, prev, signer, start=False, owner=False, votes=(), keeper=None, vset=None,
                 report=None, rot=None, rots=0, count=None, pred=None, chain="G", xfer=None, okey=None):
        self.id, self.term, self.seq, self.prev, self.rots = eid, term, seq, prev, rots
        self.signer, self.start, self.owner = signer, start, owner
        self.votes, self.keeper = frozenset(votes), keeper
        self.vset = frozenset(vset) if vset is not None else None   # owner starts name it; quorum starts inherit
        self.report = report   # a quorum start's keeper lost report: "owner" or "admin" signed, or none
        self.rot = rot
        # owner steps: a rotation (rot set) or a transfer (xfer: base id, void (term, seq) at the count below,
        # pin: the new owner's first start). count, pred: the step's count and the step it rests on; chain: the
        # step whose chain the revealed key comes from ("G" for the genesis chain). a toy rotation without a count
        # is rotation 1 on the genesis
        self.xfer = xfer
        if rot is not None or xfer is not None:
            self.count = 1 if count is None else count
            self.pred = "G" if pred is None else pred
        else:
            self.count, self.pred = count, pred
        self.chain = chain
        # an owner start's key and pinned step: the line's step at its count; none means whatever the line holds
        self.okey = okey

    def __repr__(self):
        return self.id


G = E("G", 0, 0, None, "owner", start=True, owner=True, keeper="K0", vset=("A", "B", "C"))


def chain_ok(e, by_id):
    # every prev link back to genesis is held
    while e is not None:
        if e.id == "G":
            return True
        e = by_id.get(e.prev)
    return False


def path_to(eid, by_id):
    out = []
    while eid is not None:
        out.append(eid)
        eid = by_id[eid].prev
    return out[::-1]


def term_start_of(e, by_id):
    while not e.start:
        e = by_id[e.prev]
    return e


def voter_set(st, by_id):
    # owner starts name the set; a quorum start's set is its parent's minus its candidate
    if st.owner:
        return st.vset
    return voter_set(term_start_of(by_id[st.prev], by_id), by_id) - {st.signer}


def held(objs):
    # objects by id with the genesis; a transfer's pin travels in its trailer, so it is held with it
    by_id = {o.id: o for o in objs}
    by_id["G"] = G
    for o in objs:
        if o.xfer is not None and o.xfer.get("pin") is not None:
            by_id.setdefault(o.xfer["pin"].id, o.xfer["pin"])
    return by_id


def pinned(t):
    # the pin: an owner start at the transfer's count that names it and rests on its base head
    p = t.xfer.get("pin")
    return (p is not None and p.start and p.owner and p.rots == t.count and p.prev == t.xfer["base"]
            and p.okey == t.id)


def line(by_id):
    # the owner line (4.3): at each count the steps on the line's step below, by the chain in force. versions of
    # one rotation are one step; one pinned transfer alone is a step; a transfer and any other step freeze the
    # community. returns the steps, oldest first, as (kind, ids, void (term, seq) at the count below), and the
    # count of the dispute or none
    # a transfer without its pin (bare, as kind 3 carries it, m3) is a step of a dispute only
    steps = [o for o in by_id.values() if o.rot is not None or o.xfer is not None]
    out, below, chain = [], {"G"}, "G"
    for k in range(1, 65):
        rots = [o for o in steps if o.rot is not None and o.count == k and o.pred in below and o.chain == chain]
        xfs = [o for o in steps if o.xfer is not None and o.count == k and o.pred in below and o.chain == chain
               and k < 64 and pinned(o)]
        bares = [o for o in steps if o.xfer is not None and o.count == k and o.pred in below and o.chain == chain
                 and k < 64 and o.xfer.get("bare")]
        if (xfs or bares) and (rots or len(xfs) + len(bares) > 1):
            return out, k
        if xfs:
            out.append(("xfer", [xfs[0].id], xfs[0].xfer["void"]))
            below, chain = {xfs[0].id}, xfs[0].id
        elif rots:
            out.append(("rot", sorted(o.id for o in rots), max(o.rot for o in rots)))
            below = {o.id for o in rots}
        else:
            break
    return out, None


def frozen(by_id):
    return line(by_id)[1] is not None


def void_of(r, by_id):
    # the void position of the step at count r+1, if held: owner-signed objects at count r at or after it are
    # void (ow-3)
    steps, _ = line(by_id)
    return steps[r][2] if r < len(steps) else None


def void_at(by_id):
    # the void position of rotation 1, if held: owner-signed objects at count 0 at or after it are void
    return void_of(0, by_id)


def newest(by_id):
    # the newest owner step count on the line
    return len(line(by_id)[0])


def on_line(st, by_id):
    # an owner start names the line's step at its count
    if st.okey is None:
        return True
    steps, _ = line(by_id)
    if st.rots == 0:
        return st.okey == "G"
    return st.rots <= len(steps) and st.okey in steps[st.rots - 1][1]


def pos(o):
    return (o.rots, o.term, o.seq)


def owner_voided(st, by_id):
    # an owner start, or a quorum start's owner-signed lost report, sits at the start's own position
    # (amendment 21)
    v = void_of(st.rots, by_id)
    return v is not None and (st.owner or st.report == "owner") and (st.term, st.seq) >= v


def dead(parent, by_id):
    # a quorum start outranked by a valid owner start at its (rotations, term): its term is dead (amendment
    # 20), but only at the newest rotation count held (amendment 22)
    return (not parent.owner and VARIANT != "outranked-base"
            and (VARIANT == "every-count" or parent.rots == newest(by_id))
            and any(o.start and o.owner and (o.rots, o.term) == (parent.rots, parent.term) and valid_start(o, by_id)
                    for o in by_id.values() if o.id != "G"))


def valid_start(st, by_id):
    if not st.start or not chain_ok(st, by_id):
        return False
    if st.id == "G":
        return True
    if owner_voided(st, by_id) or st.rots > newest(by_id) or (st.owner and not on_line(st, by_id)):
        return False
    base = by_id[st.prev]
    parent = term_start_of(base, by_id)
    if dead(parent, by_id):
        return False
    # base held and valid (6.1): the start under it is valid, for an owner start too
    if not valid_start(parent, by_id) or pos(st) <= pos(base):
        return False
    if st.owner:
        return st.term > base.term
    if st.rots != parent.rots:
        return False
    if VARIANT != "any-term" and st.term != base.term + 1:
        return False
    vs = voter_set(parent, by_id)
    return st.signer in vs and len(st.votes & vs) > len(vs) // 2


def top_starts(starts):
    # the valid starts at the top (rotations, term), and that term; an owner start outranks quorum starts at
    # the same (rotations, term), and two or more owner starts are a dispute among themselves (amendment 17
    # case 2)
    at = max((s.rots, s.term) for s in starts)
    top = at[1]
    tops = [s for s in starts if (s.rots, s.term) == at]
    owners = [s for s in tops if s.owner]
    if owners:
        tops = owners
    return top, tops


def resolve(objs):
    # the rule: a pure function of the set of signed objects held; a frozen community has no start in force
    by_id = held(objs)
    if frozen(by_id):
        return ["G"]
    starts = [o for o in by_id.values() if valid_start(o, by_id)]
    top, tops = top_starts(starts)
    if len(tops) > 1 and VARIANT == "walk-lower":
        starts = [x for x in starts if (x.rots, x.term) < (tops[0].rots, top)]
        top = max(x.term for x in starts)
        tops = [x for x in starts if x.term == top]
    if len(tops) > 1:
        # two valid starts at one term: void both, stay at the common prefix of their bases
        paths = [path_to(s.prev, by_id) for s in tops]
        common = []
        for col in zip(*paths):
            if len(set(col)) != 1:
                break
            common.append(col[0])
        return common
    st = tops[0]
    # entries of this term signed by its keeper; any two at one seq is a fork, wherever their prev points
    ops = [o for o in by_id.values()
           if not o.start and o.rot is None and o.xfer is None and (o.rots, o.term) == (st.rots, top)
           and o.signer == st.keeper]
    seen, fork_at = {}, None
    for o in ops:
        if o.seq in seen and seen[o.seq] != o.id:
            fork_at = o.seq if fork_at is None else min(fork_at, o.seq)
        seen.setdefault(o.seq, o.id)
    cur, out = st, path_to(st.id, by_id)
    while True:
        nxt = [o for o in ops if o.prev == cur.id and o.seq == cur.seq + 1]
        if len(nxt) != 1 or (fork_at is not None and nxt[0].seq >= fork_at):
            return out
        cur = nxt[0]
        out.append(cur.id)


def settled(objs):
    # entries at or below the base of the newest term, when that term has exactly one valid start
    by_id = held(objs)
    if frozen(by_id):
        return []
    starts = [o for o in by_id.values() if valid_start(o, by_id)]
    top, tops = top_starts(starts)
    if len(tops) != 1 or tops[0].prev is None:
        return []
    return path_to(tops[0].prev, by_id)


def chain(prefix, term, first_seq, prev, signer, count, objs):
    for s in range(first_seq, first_seq + count):
        e = E(f"{prefix}{s}", term, s, prev, signer)
        objs.append(e)
        prev = e.id
    return prev


def scenario(rng):
    # build one run's signed objects and its fault flags
    objs, flags = [], set()
    n = rng.randint(3, 8)
    chain("k", 0, 1, "G", "K0", n, objs)
    if rng.random() < 0.3:
        flags.add("equivocation")             # keeper restored from a backup signs again from position j
        j = rng.randint(1, n)
        chain("r", 0, j, "G" if j == 1 else f"k{j-1}", "K0", rng.randint(1, 3), objs)
    if rng.random() < 0.7:
        flags.add("takeover")                 # A takes over with B's vote at a base no lower than their heads
        base = rng.randint(1, n)
        objs.append(E("T1a", 1, 0, f"k{base}", "A", start=True, votes=("A", "B"), keeper="K1a"))
        last = chain("a", 1, 1, "T1a", "K1a", rng.randint(0, 3), objs)
        if rng.random() < 0.3:
            flags.add("old keeper writes")    # stolen, or behind a partition
            chain("x", 0, n + 1, f"k{n}", "K0", 2, objs)
        if rng.random() < 0.2:
            flags.add("double vote")          # B also votes for C's claim
            objs.append(E("T1c", 1, 0, f"k{rng.randint(1, n)}", "C", start=True, votes=("B", "C"), keeper="K1c"))
        if rng.random() < 0.2:
            flags.add("owner same term")      # the owner signs term 1 too, at the same moment
            objs.append(E("T1o", 1, 0, f"k{rng.randint(1, n)}", "owner", start=True, owner=True,
                          keeper="K1o", vset=("A", "B", "C")))
        if rng.random() < 0.3:
            flags.add("owner replaces voters")  # owner term 2 with a new voter set, then stale voters try again
            objs.append(E("T2", 2, 0, rng.choice([last, f"k{base}"]), "owner", start=True, owner=True,
                          keeper="K2", vset=("D", "E", "F")))
            chain("b", 2, 1, "T2", "K2", rng.randint(0, 2), objs)
            # B and C, no longer voters, sign a high term on an old term-0 base
            objs.append(E("T9s", 9, 0, f"k{rng.randint(1, n)}", "B", start=True, votes=("B", "C"), keeper="K9s"))
    return objs, flags


stats = {"steps back": 0, "settled moved": 0}


def check(objs, flags, rng, orders=6):
    full = resolve(objs)
    by_id = {o.id: o for o in objs}
    by_id["G"] = G
    for _ in range(orders):
        order = objs[:]
        rng.shuffle(order)
        held, last, last_settled = [], ["G"], []
        for o in order:
            before = {x.id: x for x in held} | {"G": G}
            held.append(o)
            after = {x.id: x for x in held} | {"G": G}
            st, se = resolve(held), settled(held)
            # S1: the state is always one valid chain path from genesis
            assert st[0] == "G", st
            for a, b in zip(st, st[1:]):
                assert by_id[b].prev == a, (st, flags)
            fills_gap = any(h.start and not valid_start(h, before) and valid_start(h, after) for h in held)
            # S2: the state only steps back on a start, a second entry at a held position, or a gap filled
            if st[:len(last)] != last:
                same_seq = any(h is not o and not h.start and h.term == o.term and h.seq == o.seq for h in held)
                assert o.start or same_seq or fills_gap, ("step back by a plain entry", o, last, st, flags)
                stats["steps back"] += 1
            # S7: settled entries only move when the new object is a start signed by the owner or a quorum
            # (or a gap filled that makes such a start checkable); never by a keeper entry
            if se[:len(last_settled)] != last_settled and not all(x in st for x in last_settled):
                assert (o.start and valid_start(o, after)) or fills_gap, ("settled moved", o, flags)
                stats["settled moved"] += 1
            last, last_settled = st, se
        # S3: the order of delivery never changes the result
        assert last == full, (last, full, flags)
    starts = [o for o in by_id.values() if valid_start(o, by_id)]
    top, tt = top_starts(starts)
    if len(tt) == 1 and tt[0].prev is None:
        pass
    elif len(tt) == 1:
        # S4: with one valid start on top, no entry of its base's term after the base is in the state
        base = by_id[tt[0].prev]
        for eid in full:
            e = by_id[eid]
            assert not (not e.start and e.term == base.term and e.seq > base.seq), ("fenced entry applied", eid, flags)
    else:
        # S6: a disputed newest term still fences the old term at the lowest of its bases
        low = min(by_id[t.prev].seq for t in tt if by_id[t.prev].term == 0)
        for eid in full:
            e = by_id[eid]
            assert not (not e.start and e.term == 0 and e.seq > low), ("disputed term let old entries back", eid, flags)
    # S5: without a double vote or a second owner start, no two valid starts at one term
    if not flags & {"double vote", "owner same term"}:
        terms = [o.term for o in starts]
        assert len(terms) == len(set(terms)), ("two starts at one term", flags)
    # S8: voters the owner replaced can never take the community back from the owner's newer term
    if "owner replaces voters" in flags:
        assert "T9s" not in full, ("stale voters won", flags)
    return full


def dead_sets():
    # amendment 20: a quorum start outranked by an owner start at its term, and starts that rest on its term
    k = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0")]
    q = E("T1a", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1a")
    a1 = E("a1", 1, 1, "T1a", "K1a")
    o = E("T1o", 1, 0, "k1", "owner", start=True, owner=True, keeper="K1o", vset=("A", "B", "C"))
    q2 = lambda base: E("T2q", 2, 0, base, "B", start=True, votes=("B", "C"), keeper="K2q")
    o2 = E("T2o", 2, 0, "a1", "owner", start=True, owner=True, keeper="K2o", vset=("A", "B", "C"))
    q3 = E("T3q", 3, 0, "T2q", "C", start=True, votes=("C",), keeper="K3q")
    return [
        (["dead term: a quorum start on the outranked start"], k + [q, a1, o, q2("T1a")], "T1o"),
        (["dead term: a quorum start on an entry of the outranked term"], k + [q, a1, o, q2("a1")], "T1o"),
        (["dead term: an owner start on an entry of the outranked term"], k + [q, a1, o, o2], "T1o"),
        (["dead term: a start on a start on the outranked term"], k + [q, a1, o, q2("a1"), q3], "T1o"),
        (["dead term: the same starts without the owner start"], k + [q, a1, q2("a1"), q3], "T3q"),
        (["dead term: the start on the outranked start without the owner start"], k + [q, a1, q2("T1a")], "T2q"),
    ]


def void_sets():
    # amendment 21: an owner-signed lost report sits at the quorum start's own position
    k = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0"), E("k3", 0, 3, "k2", "K0")]
    # the trailer is outside the entry id, so the two reports go on starts with other term keys
    ql = lambda rep: E("T1l", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1l" + rep, report=rep)
    rot = lambda t, s: E("R1", -1, 0, None, "O1", rot=(t, s))
    q = E("T1a", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1a")
    o = E("T1o", 1, 0, "k1", "owner", start=True, owner=True, keeper="K1o", vset=("A", "B", "C"))
    q2 = E("T2q", 2, 0, "T1a", "B", start=True, votes=("B", "C"), keeper="K2q")
    return [
        (["owner lost report, void position between the base and the start"], k + [ql("owner"), rot(0, 3)], "G"),
        (["owner lost report, void position at the start"], k + [ql("owner"), rot(1, 0)], "G"),
        (["owner lost report, void position one above the start"], k + [ql("owner"), rot(1, 1)], "T1l"),
        (["admin lost report, void position between the base and the start"], k + [ql("admin"), rot(0, 3)], "T1l"),
        (["a rotation voids the owner start, the outranked term counts again"], k + [q, o, q2, rot(1, 0)], "T2q"),
    ]


def newest_count_sets():
    # amendment 22: the dead-term test applies only at the newest rotation count held. the device with O_0 and
    # the keeper is stolen, voters take over (T1a), the owner rotates and starts at count 1; the thief signs
    # with O_0 an owner start below the void position at the takeover's term (T1t)
    k = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0")]
    q = E("T1a", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1a")
    a1 = E("a1", 1, 1, "T1a", "K1a")
    thief = E("T1t", 1, 0, "k1", "owner", start=True, owner=True, keeper="K1t", vset=("A", "B", "C"))
    rot = lambda t, s: E("R1", -1, 0, None, "O1", rot=(t, s))
    own1 = lambda name, term, base: E(name, term, 0, base, "owner1", start=True, owner=True, keeper="K" + name,
                                      vset=("A", "B", "C"), rots=1)
    q2 = E("T2q", 2, 0, "a1", "B", start=True, votes=("B", "C"), keeper="K2q")
    b1 = E("b1", 2, 1, "T2q", "K2q")
    return [
        (["newest count: the count 1 start on the takeover's entry, a backdated owner start by the key rotated out"],
         k + [q, a1, rot(1, 2), own1("O2n", 2, "a1"), thief], "O2n"),
        (["newest count: the same with a quorum start between, the count 1 start two terms above"],
         k + [q, a1, q2, b1, rot(2, 2), own1("O3n", 3, "b1"), thief], "O3n"),
        (["newest count: a count 1 start below a count 0 quorum start outranks it"],
         k + [q, a1, q2, rot(2, 0), own1("O1n", 1, "k1")], "O1n"),
        (["newest count: rotation 1 held, no count 1 start yet, a start on the outranked term counts"],
         k + [q, a1, thief, q2, rot(2, 0)], "T2q"),
        (["newest count: no rotation held, the backdated owner start kills the takeover's term"],
         k + [q, a1, thief, q2], "T1t"),
    ]


def owner_base_sets():
    # an owner start's base must be valid (6.1): the start under it is valid too
    k = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0")]
    q = E("T1a", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1a")
    o = E("T1o", 1, 0, "k1", "owner", start=True, owner=True, keeper="K1o", vset=("A", "B", "C"))
    q2 = lambda base: E("T2q", 2, 0, base, "B", start=True, votes=("B", "C"), keeper="K2q")
    a1 = E("a1", 1, 1, "T1a", "K1a")
    b1 = E("b1", 2, 1, "T2q", "K2q")
    o3 = lambda base: E("T3o", 3, 0, base, "owner", start=True, owner=True, keeper="K3o", vset=("A", "B", "C"))
    qx = E("T1x", 1, 0, "k2", "A", start=True, votes=("A",), keeper="K1x")
    x1 = E("x1", 1, 1, "T1x", "K1x")
    o2 = E("T2o", 2, 0, "x1", "owner", start=True, owner=True, keeper="K2o", vset=("A", "B", "C"))
    return [
        (["owner base: an owner start on a start that rests on the dead term"], k + [q, a1, o, q2("T1a"), o3("T2q")],
         "T1o"),
        (["owner base: an owner start on an entry of a start that rests on the dead term"],
         k + [q, a1, o, q2("a1"), b1, o3("b1")], "T1o"),
        (["owner base: an owner start on an entry of a quorum start without a quorum"], k + [qx, x1, o2], "G"),
        (["owner base: the first set without the outranking owner start"], k + [q, a1, q2("T1a"), o3("T2q")],
         "T3o"),
        (["owner base: the second set without the outranking owner start"], k + [q, a1, q2("a1"), b1, o3("b1")],
         "T3o"),
    ]


def transfer_sets():
    # amendment 24: owner transfers on the owner line. the old owner O_0 hands over at count 1 with base k2; the
    # pin is the new owner's first start. "frozen" is a community no start counts in
    k = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0")]
    pin = lambda name, xid, base, term=1, count=1, vset=("A", "B", "C"): E(
        name, term, 0, base, "owner'", start=True, owner=True, keeper="K" + name, vset=vset, rots=count, okey=xid)
    xfer = lambda xid, base, void, pin_id, count=1, pred="G", chain="G", term=1: E(
        xid, -1, 0, None, "O1", count=count, pred=pred, chain=chain,
        xfer={"base": base, "void": void, "pin": pin(pin_id, xid, base, term, count)})
    x = xfer("X1", "k2", (0, 3), "P1")
    y = xfer("Y1", "k2", (0, 3), "Q1")
    rot = lambda rid, count, pred, void, chain="G": E(rid, -1, 0, None, "O%d" % count, rot=void, count=count,
                                                       pred=pred, chain=chain)
    r1 = rot("R1", 1, "G", (0, 3))
    r2 = rot("R2", 2, "R1", (1, 1))
    # the old owner's term 1 and entries, for a base inside a later term
    o1 = E("O1t", 1, 0, "k2", "owner", start=True, owner=True, keeper="KO1", vset=("A", "B", "C"))
    m = [E("m1", 1, 1, "O1t", "KO1"), E("m2", 1, 2, "m1", "KO1")]
    xm = xfer("X1m", "m2", (1, 3), "P1m", term=2)
    twin = E("O1w", 1, 0, "k1", "owner", start=True, owner=True, keeper="KO1w", vset=("A", "B", "C"))
    q = E("T1a", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1a")
    # rotation 1, a start at count 1, then a transfer at count 2 on rotation 1; the old seed also signs a
    # transfer at count 1 to a key of its own
    s1 = E("S1", 1, 0, "k2", "owner1", start=True, owner=True, keeper="KS1", vset=("A", "B", "C"), rots=1,
           okey="R1")
    x2 = xfer("X2", "S1", (1, 1), "P2", count=2, pred="R1", term=2)
    xb = xfer("Xb", "k2", (0, 3), "Pb")
    # after the transfer the new chain's first rotation, and the old chain's rotation 2 that fails it
    rn = rot("R2n", 2, "X1", (1, 1), chain="X1")
    # the old seed's transfer naming its base at a position the base does not have: still a step, so still frozen
    # once the base is held (the toy never reads base positions; the vector builds the lie)
    xe = xfer("Xe", "k1", (0, 2), "Pe")
    xe.xfer["named"] = (0, 7)
    ro = rot("R2o", 2, "X1", (1, 1))
    # m3: the honest transfer without its pin, as kind 3 carries it from a descriptor; and a second transfer to the
    # same new owner on another base, without its pin
    bare = lambda xid, base, void, owner=None: E(xid, -1, 0, None, "O1", count=1, pred="G", chain="G",
                                                 xfer={"base": base, "void": void, "pin": None, "bare": True,
                                                       "owner": owner})
    xu = bare("X1", "k2", (0, 3))
    xs = bare("X1s", "k1", (0, 2), owner="X1")
    return [
        (["transfer: with its pin it counts"], k + [x], "P1"),
        (["transfer: the old owner's rotation at its count"], k + [r1, x], "frozen"),
        (["transfer: the old owner's rotations 1 and 2 and the transfer"], k + [r1, r2, x], "frozen"),
        (["transfer: an earlier rotated count, the old seed's transfer to its own key"], k + [s1, r1, x2, xb],
         "frozen"),
        (["transfer: the same line without the old seed's transfer"], k + [r1, s1, x2], "P2"),
        (["transfer: two transfers to two owners"], k + [x, y], "frozen"),
        (["transfer: a rotation and two transfers at one count"], k + [r1, x, y], "frozen"),
        (["transfer: a rotation and the second transfer"], k + [r1, y], "frozen"),
        (["transfer: a twin owner start by O_0 below the void"], k + [o1] + m + [twin, xm], "P1m"),
        (["transfer: a count 0 takeover race under the transfer"], k + [q, x], "P1"),
        (["transfer: the new chain's rotation 2 and the old chain's"], k + [x, rn, ro], "P1"),
        (["transfer: the pin's base not held, the old term stays"], [k[0], x], "G"),
        (["transfer: a rotation and a transfer naming its held base at another position"], k + [x, r1, xe], "frozen"),
        (["transfer: the honest transfer and one naming its base at another position"], k + [x, xe], "frozen"),
        (["transfer: the old seed's rotations 1 and 2, and kind 3 with the transfer without its pin"],
         k + [r1, r2, xu], "frozen"),
        (["transfer: kind 3 with two transfers to one new owner, both without their pins"], k + [xu, xs], "frozen"),
        (["transfer: the honest transfer, and kind 3 with a second one to the same owner without its pin"],
         k + [x, xs], "frozen"),
    ]


def top_start(objs):
    by_id = held(objs)
    if frozen(by_id):
        return "frozen"
    _, tops = top_starts([o for o in by_id.values() if valid_start(o, by_id)])
    return tops[0].id if len(tops) == 1 else None


def exhaustive(objs):
    # every delivery order of a small set gives the same final state
    res = {tuple(resolve(list(p))) for p in itertools.permutations(objs)}
    assert len(res) == 1, res
    return res.pop()


def main():
    global VARIANT
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 7)
    if len(sys.argv) > 3:
        VARIANT = sys.argv[3]
    counts = {}
    for _ in range(runs):
        objs, flags = scenario(rng)
        check(objs, flags, rng)
        for f in flags:
            counts[f] = counts.get(f, 0) + 1
    small = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0"), E("r2", 0, 2, "k1", "K0"),
             E("T1a", 1, 0, "k2", "A", start=True, votes=("A", "B"), keeper="K1a"),
             E("a1", 1, 1, "T1a", "K1a"), E("x3", 0, 3, "k2", "K0")]
    final = exhaustive(small)
    # amendment 17 case 2: two owner starts and a quorum start at one term; the quorum start's base is below
    # the owner bases, so only the owner bases' common prefix gives k3
    case2 = [E("k1", 0, 1, "G", "K0"), E("k2", 0, 2, "k1", "K0"), E("k3", 0, 3, "k2", "K0"),
             E("k4", 0, 4, "k3", "K0"),
             E("T1a", 1, 0, "k1", "A", start=True, votes=("A", "B"), keeper="K1a"),
             E("O1a", 1, 0, "k3", "owner", start=True, owner=True, keeper="K1o", vset=("A", "B", "C")),
             E("O1b", 1, 0, "k4", "owner", start=True, owner=True, keeper="K1p", vset=("A", "B", "C"))]
    assert exhaustive(case2) == ("G", "k1", "k2", "k3"), "case 2"
    for flags, objs, want in (dead_sets() + void_sets() + newest_count_sets() + owner_base_sets()
                              + transfer_sets()):
        exhaustive(objs)
        assert top_start(objs) == want, (flags, top_start(objs), want)
    print("variant", VARIANT, "runs", runs, "ok;", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    print("steps back", stats["steps back"], "settled moved (each by an owner or quorum start)", stats["settled moved"])
    print("all 720 orders of the small fork set give", list(final))
    print("all 5040 orders of the case 2 set give the owner bases' common prefix")
    print("dead term, lost report void, newest count, owner base and transfer sets: every order gives one state,"
          " the term start as listed")


if __name__ == "__main__":
    main()
