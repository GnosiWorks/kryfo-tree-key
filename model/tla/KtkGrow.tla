\* SPDX-License-Identifier: AGPL-3.0-only
------------------------------- MODULE KtkGrow -------------------------------
\* the grow rekey (8.9, rekey kind 4, Amendment 12) with history off: the keeper grows the tree,
\* removes and takes joiners (in a path rekey, or a public join handed the current path), and the
\* clock ticks. symbolic keys (a number each), periods (1.5): a key held at period q gives the same
\* key at any later period, never an earlier one; a wrap made at period p opens from its wrapping
\* key held at a period at or below p.
\*
\* the keeper renumbers with the spec's map (old node v at level l becomes v + 2^l); a member never
\* does: as MemberPath, it holds (depth, leaf, keys leaf first) and computes its nodes from them.
\* members that are behind are replayed in the invariants: in order from where they joined (every
\* rekey and grow one by one), and by a digest from any later point (9.1: wraps named in the
\* numbering at the window end, the path renumbered from the held depth). a removal decided before a
\* grow and rekeyed after it is a Remove after a Grow (a grow carries no removals, 8.9).
\*
\* not modelled: the cover (9.4) for joiners inside a digest window and the missed-epoch list, history
\* on, repairs (a repair across a grow is a rebuild in version 1, 8.9), buckets.
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
  MaxDepth,     \* depth the tree may grow to (it starts at 1)
  MaxSteps,     \* keeper actions
  MaxPeriod,
  Public,       \* TRUE: public tree (joins may be handed the current path); FALSE: private
  LeftEdgeRule, \* 8.2: a public join below a node that holds a root a grow kept goes into a path rekey
  PeriodRule,   \* 8.2: a public join in a period that already had a rekey goes into a path rekey
  MemberMap     \* mutant: "recompute" (the member's nodes from depth and leaf), "stale" (a member that
                \* skipped a grow keeps the node ids of its held depth)

VARIABLES d, occ, key, nk, p, rek, old, log, ep, pp, dw, steps
vars == <<d, occ, key, nk, p, rek, old, log, ep, pp, dw, steps>>

Pow(n) == 2 ^ n
NodesAll == 1..(Pow(MaxDepth + 1) - 1)
LeavesAll == 0..(Pow(MaxDepth) - 1)
RECURSIVE Lvl(_)
Lvl(v) == IF v = 1 THEN 0 ELSE 1 + Lvl(v \div 2)
GrowMap(v) == v + Pow(Lvl(v))
Cap == Pow(d)
LeafNode(dd, j) == Pow(dd) + j
\* node at level-from-the-bottom i of leaf j's path in a tree of depth dd
PathNode(dd, j, i) == LeafNode(dd, j) \div Pow(i)
PathOf(dd, j) == {PathNode(dd, j, i) : i \in 0..dd}
Inner == {v \in 1..(Cap - 1) : TRUE}
Kids(v) == {2 * v, 2 * v + 1}
LeavesUnder(v) == {j \in 0..(Cap - 1) : v \in PathOf(d, j)}
HasMember(v) == \E j \in LeavesUnder(v) : occ[j] # 0
Members == {j \in 0..(Cap - 1) : occ[j] # 0}

\* ---------------------------------------------------------------- init: depth 1, persons 1 and 2
Init ==
  /\ d = 1
  /\ occ = [j \in LeavesAll |-> IF j = 0 THEN 1 ELSE IF j = 1 THEN 2 ELSE 0]
  /\ key = [v \in NodesAll |-> IF v = 1 THEN 1 ELSE IF v = 2 THEN 2 ELSE IF v = 3 THEN 3 ELSE 0]
  /\ nk = 4
  /\ p = 0
  /\ rek = TRUE
  /\ old = {}
  /\ log = <<>>
  /\ ep = <<1>>
  /\ pp = [x \in {1, 2} |-> [got |-> {[k |-> 1, p |-> 0], [k |-> x + 1, p |-> 0]},
                             pos |-> 0, keys |-> <<x + 1, 1>>, dd |-> 1, leaf |-> x - 1, jep |-> 1,
                             rem |-> 0, remk |-> 0]]
  /\ dw = {}
  /\ steps = 0

\* digest wraps the keeper may publish now: every inner node under each child with a member under
\* it, at the current period (a superset of every window's fresh nodes)
DigNow == UNION {{[c |-> c, u |-> key[c], k |-> key[v], p |-> p] : c \in {c \in Kids(v) : HasMember(c)}} : v \in Inner}

Common == /\ steps < MaxSteps /\ steps' = steps + 1 /\ dw' = dw \cup DigNow

\* a path rekey for leaf j with the tree after the op (occ2, leaf key lk): fresh ancestors, each
\* wrapped under every child with a member under it
PathRekey(j, occ2, lk, kind) ==
  LET anc == {PathNode(d, j, i) : i \in 1..d}
      Order(v) == d - Lvl(v)                               \* 1 for the leaf's parent
      key2 == [v \in NodesAll |-> IF v \in anc THEN nk + Order(v) - 1
                                  ELSE IF v = LeafNode(d, j) THEN lk ELSE key[v]]
      memb(c) == \E jj \in {jj \in 0..(Cap - 1) : c \in PathOf(d, jj)} : occ2[jj] # 0
      wraps == UNION {{[c |-> c, u |-> key2[c], k |-> key2[v]] : c \in {c \in Kids(v) : memb(c)}} : v \in anc}
  IN /\ key' = key2
     /\ nk' = nk + d + (IF lk = nk + d THEN 1 ELSE 0)
     /\ log' = Append(log, [kind |-> kind, dd |-> d, p |-> p, wraps |-> wraps, nk0 |-> nk])
     /\ ep' = Append(ep, key2[1])
     /\ old' = old \ anc
     /\ rek' = TRUE
     /\ occ' = occ2

Remove(j) ==
  /\ Common
  /\ j < Cap /\ occ[j] # 0
  /\ PathRekey(j, [occ EXCEPT ![j] = 0], 0, "path")
  /\ pp' = [pp EXCEPT ![occ[j]].rem = Len(ep) + 1, ![occ[j]].remk = nk]
  /\ UNCHANGED <<d, p>>

NewPerson(x, got, keys, jep, pos) ==
  [got |-> got, pos |-> pos, keys |-> keys, dd |-> d, leaf |-> 0, jep |-> jep, rem |-> 0, remk |-> 0]

\* a join in a path rekey: the joiner gets its leaf key and opens its path from the rekey's wraps
JoinRekey(j) ==
  /\ Common
  /\ j < Cap /\ occ[j] = 0
  /\ LET x == Cardinality(DOMAIN pp) + 1
         lk == nk + d
     IN /\ PathRekey(j, [occ EXCEPT ![j] = x], lk, "path")
        /\ pp' = [y \in DOMAIN pp \cup {x} |->
                    IF y = x THEN [NewPerson(x, {[k |-> lk, p |-> p]},
                                     [i \in 1..(d + 1) |-> IF i = 1 THEN lk ELSE nk + (i - 1) - 1],
                                     Len(ep) + 1, Len(log) + 1) EXCEPT !.leaf = j]
                    ELSE pp[y]]
  /\ UNCHANGED <<d, p>>

\* a public join handed the current path at the current period (no entry)
PubJoin(j) ==
  /\ Common
  /\ Public
  /\ j < Cap /\ occ[j] = 0
  /\ ~(PeriodRule /\ rek)
  /\ ~(LeftEdgeRule /\ PathOf(d, j) \cap old # {})
  /\ LET x == Cardinality(DOMAIN pp) + 1
         lk == nk
         keys == [i \in 1..(d + 1) |-> IF i = 1 THEN lk ELSE key[PathNode(d, j, i - 1)]]
     IN /\ occ' = [occ EXCEPT ![j] = x]
        /\ key' = [key EXCEPT ![LeafNode(d, j)] = lk]
        /\ nk' = nk + 1
        /\ pp' = [y \in DOMAIN pp \cup {x} |->
                    IF y = x THEN [NewPerson(x, {[k |-> keys[i], p |-> p] : i \in 1..(d + 1)}, keys, Len(ep), Len(log))
                                   EXCEPT !.leaf = j]
                    ELSE pp[y]]
  /\ UNCHANGED <<d, p, rek, old, log, ep>>

\* kind 4: one level above the old root; node 1 and the inner nodes under node 3 fresh, the new
\* half's leaves free; node 1 wrapped under node 2 (the old root) and node 3
Grow ==
  /\ Common
  /\ d < MaxDepth
  /\ LET d2 == d + 1
         newHalf == {v \in 3..(Pow(d2) - 1) : v \div Pow(Lvl(v) - 1) = 3}
         ids == [v \in newHalf |-> nk + 1 + (v - 3)]   \* distinct per node, sparse is fine
         key2 == [v \in NodesAll |->
                    IF v = 1 THEN nk
                    ELSE IF v \in newHalf THEN ids[v]
                    ELSE IF v < Pow(d2 + 1) /\ \E u \in 1..(Pow(d + 1) - 1) : GrowMap(u) = v
                         THEN key[CHOOSE u \in 1..(Pow(d + 1) - 1) : GrowMap(u) = v]
                    ELSE 0]
         wraps == {[c |-> 2, u |-> key[1], k |-> nk], [c |-> 3, u |-> key2[3], k |-> nk]}
     IN /\ key' = key2
        /\ nk' = nk + 1 + Pow(d2)
        /\ d' = d2
        /\ old' = {GrowMap(v) : v \in old} \cup {2}
        /\ log' = Append(log, [kind |-> "grow", dd |-> d2, p |-> p, wraps |-> wraps, nk0 |-> nk])
        /\ ep' = Append(ep, nk)
        /\ rek' = TRUE
  /\ UNCHANGED <<occ, p, pp>>

Tick ==
  /\ Common
  /\ p < MaxPeriod
  /\ p' = p + 1
  /\ rek' = FALSE
  /\ UNCHANGED <<d, occ, key, nk, old, log, ep, pp>>

Next == Grow \/ Tick \/ \E j \in LeavesAll : Remove(j) \/ JoinRekey(j) \/ PubJoin(j)

\* ---------------------------------------------------------------- closure (the adversary, uncapped ticks)
AllWraps == UNION {{[c |-> w.c, u |-> w.u, k |-> w.k, p |-> log[i].p] : w \in log[i].wraps} : i \in DOMAIN log} \cup dw
RECURSIVE CloseT(_)
CloseT(H) ==
  LET H2 == H \cup {[k |-> w.k, p |-> w.p] : w \in {w \in AllWraps : \E h \in H : h.k = w.u /\ h.p <= w.p}}
  IN IF H2 = H THEN H ELSE CloseT(H2)
Opens(x) == {h.k : h \in CloseT(pp[x].got)}

\* ---------------------------------------------------------------- member replay (MemberPath)
\* a member's nodes: recomputed from its depth and leaf, or (mutant) the ids of the depth it joined at
MNode(m, i) == IF MemberMap = "recompute" THEN PathNode(m.dd, m.leaf, i) ELSE PathNode(m.dd0, m.leaf, i)
WrapFor(ws, c) == {w \in ws : w.c = c}
\* apply: path rekey or grow, as tree.rs MemberPath::apply; "fail" on any refusal
ApplyE(m, e) ==
  IF m.fail THEN m
  ELSE IF e.kind = "grow" THEN
    IF e.dd # m.dd + 1 THEN [m EXCEPT !.fail = TRUE]
    ELSE LET ws == WrapFor(e.wraps, 2) IN
         IF ws = {} \/ (CHOOSE w \in ws : TRUE).u # m.keys[m.dd + 1] THEN [m EXCEPT !.fail = TRUE]
         ELSE [m EXCEPT !.keys = Append(m.keys, (CHOOSE w \in ws : TRUE).k), !.dd = e.dd]
  ELSE IF e.dd # m.dd THEN [m EXCEPT !.fail = TRUE]
  ELSE LET RECURSIVE Up(_, _)
           Up(ks, i) ==
             IF i >= m.dd THEN ks
             ELSE LET c == MNode(m, i)
                      sib == IF c % 2 = 0 THEN c + 1 ELSE c - 1
                  IN IF WrapFor(e.wraps, c) # {} THEN
                       LET w == CHOOSE w \in WrapFor(e.wraps, c) : TRUE IN
                       IF w.u # ks[i + 1] THEN <<>> ELSE Up([ks EXCEPT ![i + 2] = w.k], i + 1)
                     ELSE IF WrapFor(e.wraps, sib) # {} THEN <<>>
                     ELSE Up(ks, i + 1)
           r == Up(m.keys, 0)
       IN IF r = <<>> THEN [m EXCEPT !.fail = TRUE] ELSE [m EXCEPT !.keys = r]

RECURSIVE ReplayTo(_, _, _)
ReplayTo(m, i, n) == IF i > n THEN m ELSE ReplayTo(ApplyE(m, log[i]), i + 1, n)
MStart(x) == [keys |-> pp[x].keys, dd |-> pp[x].dd, dd0 |-> pp[x].dd, leaf |-> pp[x].leaf, fail |-> FALSE]
CurPath(j) == [i \in 1..(d + 1) |-> key[PathNode(d, j, i - 1)]]

\* digest of the window (s, now]: fresh nodes are those whose key was made after entry s; each is
\* wrapped under every child with a member under it, at the end period (9.1). the member renumbers
\* its path to the end depth: levels above its held root are not held yet (tree.rs apply_digest)
NkAfter(s) == IF s = 0 THEN 4 ELSE IF s >= Len(log) THEN nk ELSE log[s + 1].nk0
DigWraps(s) == UNION {{[c |-> c, u |-> key[c], k |-> key[v]] : c \in {c \in Kids(v) : HasMember(c)}} :
                        v \in {v \in Inner : key[v] >= NkAfter(s)}}
ApplyDig(m, s) ==
  IF m.fail \/ d < m.dd THEN FALSE
  ELSE LET ws == DigWraps(s)
           held0 == [i \in 1..(d + 1) |-> IF i <= m.dd + 1 THEN m.keys[i] ELSE 0]
           node(i) == IF MemberMap = "recompute" THEN PathNode(d, m.leaf, i) ELSE PathNode(m.dd, m.leaf, i)
           RECURSIVE Up(_, _)
           Up(h, i) ==
             IF i >= d THEN h
             ELSE LET c == node(i)
                      sib == IF c % 2 = 0 THEN c + 1 ELSE c - 1
                  IN IF WrapFor(ws, c) # {} THEN
                       LET w == CHOOSE w \in WrapFor(ws, c) : TRUE IN
                       IF h[i + 1] = 0 \/ w.u # h[i + 1] THEN <<>> ELSE Up([h EXCEPT ![i + 2] = w.k], i + 1)
                     ELSE IF WrapFor(ws, sib) # {} \/ h[i + 2] = 0 THEN <<>>
                     ELSE Up(h, i + 1)
           r == Up(held0, 0)
       IN r # <<>> /\ r = CurPath(m.leaf)

\* ---------------------------------------------------------------- properties
\* [5] a removed person opens no key made at or after its removal, at any period, from everything it
\* was handed and every wrap and digest wrap ever published
NoLaterKey == \A x \in DOMAIN pp : pp[x].rem > 0 => \A k \in Opens(x) : k < pp[x].remk

\* history off: a joiner opens no root of an epoch before the one it joined in (the old epoch members
\* that are behind still send in), at any period
JoinerNoOld == \A x \in DOMAIN pp : pp[x].jep > 1 => \A e \in 1..(pp[x].jep - 1) : ep[e] \notin Opens(x)

\* [19] every member, replaying every rekey and grow from where it joined, holds the current path
MembersReplay == \A j \in Members :
  LET x == occ[j] m == ReplayTo(MStart(x), pp[x].pos + 1, Len(log)) IN
  ~m.fail /\ m.keys = CurPath(j)

\* a member behind from any point s after its join opens a digest of (s, now]
MembersDigest == \A j \in Members : \A s \in pp[occ[j]].pos..Len(log) :
  ApplyDig(ReplayTo(MStart(occ[j]), pp[occ[j]].pos + 1, s), s)

\* the spec's map agrees with recomputing nodes from depth and leaf (and keeps parents)
RenumberOK == \A dd \in 1..6 : \A v \in 1..(Pow(dd + 1) - 1) :
  /\ (v >= Pow(dd) => GrowMap(v) = LeafNode(dd + 1, v - Pow(dd)))
  /\ (v > 1 => GrowMap(v \div 2) = GrowMap(v) \div 2)
  /\ \A j \in 0..(Pow(dd) - 1) : \A i \in 0..dd : GrowMap(PathNode(dd, j, i)) = PathNode(dd + 1, j, i)

\* witnesses (each should be violated)
NoGrowThenJoin == ~(d > 1 /\ \E x \in DOMAIN pp : pp[x].jep > 2)
NoRemoveAfterGrow == ~(\E x \in DOMAIN pp : pp[x].rem > 0 /\ \E i \in DOMAIN log : log[i].kind = "grow" /\ i < pp[x].rem - 1)
NoBehindAcrossGrow == ~(\E i \in DOMAIN log : log[i].kind = "grow") \/ Members = {}
NoTwoGrows == d < 3
=============================================================================
