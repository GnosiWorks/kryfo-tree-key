\* SPDX-License-Identifier: AGPL-3.0-only
----------------------------- MODULE KtkLateCover -----------------------------
\* KtkLate plus the 9.4 cover wraps and the missed-epoch list (C10 rest). a copy of KtkLate.tla, which
\* stays unchanged. new: a digest action (window from the last closed daily digest to now; daily closes
\* the window, running does not): X_W (a fresh number) wrapped under every cover node's key at the
\* window end (empty seats get no wrap: nobody opens a random key), and a list object sealed under
\* (R(start ER) at the start period, X_W) holding every epoch root made in W at its header period.
\* the adversary closure opens a list when it holds the start root at or below the start period and
\* X_W. Opens now includes cover wraps and lists, so every old property also covers them.
\* mutant CoverMut "start": the cover wraps go under the node keys at the window start (keeper bug).
\*
\* late member keys of a groups move (spec 18 O-5) on top of a
\* copy of KtkGrow (the KtkGrow part is unchanged except Init, NkAfter(0) and the new variables).
\* the cut is the first keying (epoch 1, Init). late persons are named in the move list but hold no
\* leaf at the cut; they stay in the outstanding set (C1) until they join or leave it. a late join is
\* a path rekey join (over the pairwise session, never a public join) plus a list of roots: every
\* epoch from the first keying to the one before the join's own epoch (C3), each at its header's
\* period. C2: the first keying is sized for keyed + late members (Sized), and the keeper sends no
\* list when a listed root is still a node key of the tree after the join's own rekey (fail closed
\* to a normal join). the cover (9.4 wraps of X_W) and the missed-epoch list are not modelled.
\*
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
  MemberMap,    \* mutant: "recompute" (the member's nodes from depth and leaf), "stale" (a member that
                \* skipped a grow keeps the node ids of its held depth)
  NLate,        \* late persons in the move list
  Sized,        \* C2 first half: the first keying has a free leaf per late person (depth 2), else depth 1 full
  C1,           \* "on": only a person in the outstanding set gets a list; mutants: "drop" (a late person
                \* dropped from the set is still served), "keyed" (a member keyed at the cut is served)
  C2,           \* no list when a listed root is a live node key; FALSE: the list is always sent
  CoverMut,     \* "none"; mutant "start": cover wraps under the node keys at the window start
  MaxDig        \* digests per run (a bound)

VARIABLES d, occ, key, nk, p, rek, old, log, ep, pp, dw, steps, lt, lateIn, lists, win, cw, ml
gvars == <<d, occ, key, nk, p, rek, old, log, ep, pp, dw, steps>>
lvars == <<lt, lateIn, lists>>
cvars == <<win, cw, ml>>
vars == <<gvars, lvars, cvars>>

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

\* ---------------------------------------------------------------- init: the cut (first keying)
\* not sized: depth 1, persons 1 and 2 (KtkGrow). sized: depth 2, persons 1 and 2 on leaves 0 and 1,
\* leaves 2 and 3 empty seats for the late persons (node 3 fresh, held by nobody)
N0 == IF Sized THEN 8 ELSE 4
LP == 1..NLate
Init ==
  /\ d = IF Sized THEN 2 ELSE 1
  /\ occ = [j \in LeavesAll |-> IF j = 0 THEN 1 ELSE IF j = 1 THEN 2 ELSE 0]
  /\ key = IF Sized THEN [v \in NodesAll |-> IF v <= 5 THEN v ELSE 0]
          ELSE [v \in NodesAll |-> IF v = 1 THEN 1 ELSE IF v = 2 THEN 2 ELSE IF v = 3 THEN 3 ELSE 0]
  /\ nk = N0
  /\ p = 0
  /\ rek = TRUE
  /\ old = {}
  /\ log = <<>>
  /\ ep = <<1>>
  /\ pp = IF Sized
         THEN [x \in {1, 2} |-> [got |-> {[k |-> 1, p |-> 0], [k |-> 2, p |-> 0], [k |-> x + 3, p |-> 0]},
                                 pos |-> 0, keys |-> <<x + 3, 2, 1>>, dd |-> 2, leaf |-> x - 1, jep |-> 1,
                                 rem |-> 0, remk |-> 0, jat |-> -1]]
         ELSE [x \in {1, 2} |-> [got |-> {[k |-> 1, p |-> 0], [k |-> x + 1, p |-> 0]},
                                 pos |-> 0, keys |-> <<x + 1, 1>>, dd |-> 1, leaf |-> x - 1, jep |-> 1,
                                 rem |-> 0, remk |-> 0, jat |-> -1]]
  /\ dw = {}
  /\ steps = 0
  /\ lt = [L \in LP |-> [st |-> "out", pid |-> 0, dk |-> 0, jk |-> 0, how |-> "none"]]
  /\ lateIn = {}
  /\ lists = {}
  \* the first window opens at the first keying (9.1: a keeper with no window opens one at the current
  \* period); s = log entries before the window start, so the start epoch is ep[s + 1]
  /\ win = [s |-> 0, t |-> -1, p |-> 0, key |-> IF CoverMut = "start" THEN key ELSE <<>>]
  /\ cw = {}
  /\ ml = {}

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
  [got |-> got, pos |-> pos, keys |-> keys, dd |-> d, leaf |-> 0, jep |-> jep, rem |-> 0, remk |-> 0,
   jat |-> steps]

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

\* ---------------------------------------------------------------- late joins (O-5, C1 to C3)
\* period of epoch e's rekey header (epoch 1 = the first keying at period 0)
EpP(e) == IF e = 1 THEN 0 ELSE log[e - 1].p

\* C1 exits from the outstanding set. removed, banned, left, blocked: nothing (dk = the first key made
\* after it). 14 days after the cut or a term start (C6): a normal join later, no list
LateDrop(L) ==
  /\ lt[L].st = "out"
  /\ lt' = [lt EXCEPT ![L].st = "gone", ![L].dk = nk]
  /\ UNCHANGED <<gvars, lateIn, lists>>
LateExpire(L) ==
  /\ lt[L].st = "out"
  /\ lt' = [lt EXCEPT ![L].st = "norm"]
  /\ UNCHANGED <<gvars, lateIn, lists>>

\* a late tj served: a path rekey join of a free leaf, then the list of every epoch before the join's
\* own epoch at its header period (C3), unless a listed root is still a node key after the rekey (C2)
LateJoin(L, j) ==
  /\ Common
  /\ j < Cap /\ occ[j] = 0
  /\ lt[L].pid = 0
  /\ lt[L].st \in (IF C1 = "drop" THEN {"out", "norm", "gone"} ELSE {"out", "norm"})
  /\ LET x == Cardinality(DOMAIN pp) + 1
         lk == nk + d
         listed == IF lt[L].st = "norm" THEN {} ELSE {[k |-> ep[e], p |-> EpP(e)] : e \in 1..Len(ep)}
     IN /\ PathRekey(j, [occ EXCEPT ![j] = x], lk, "path")
        /\ LET live == {key'[v] : v \in NodesAll} \ {0}
               closed == C2 /\ \E r \in listed : r.k \in live
               give == IF closed THEN {} ELSE listed
           IN /\ pp' = [y \in DOMAIN pp \cup {x} |->
                         IF y = x THEN [NewPerson(x, {[k |-> lk, p |-> p]} \cup give,
                                          [i \in 1..(d + 1) |-> IF i = 1 THEN lk ELSE nk + (i - 1) - 1],
                                          Len(ep) + 1, Len(log) + 1) EXCEPT !.leaf = j]
                         ELSE pp[y]]
              /\ lists' = lists \cup {[x |-> x, k |-> r.k] : r \in give}
              /\ lateIn' = IF give # {} THEN lateIn \cup {x} ELSE lateIn
              /\ lt' = [lt EXCEPT ![L].pid = x, ![L].jk = nk,
                                  ![L].st = IF @ = "gone" THEN "gone" ELSE "in",
                                  ![L].how = IF give # {} THEN "list" ELSE IF closed THEN "closed" ELSE "normal"]
  /\ UNCHANGED <<d, p>>

\* mutant (C1 "keyed", F1 first trace): a member keyed at the cut sends a tj later and is served a list
KeyedList(x) ==
  /\ C1 = "keyed"
  /\ x \in {1, 2}
  /\ ~\E r \in lists : r.x = x
  /\ LET listed == {[k |-> ep[e], p |-> EpP(e)] : e \in 1..Len(ep)}
     IN /\ pp' = [pp EXCEPT ![x].got = @ \cup listed]
        /\ lists' = lists \cup {[x |-> x, k |-> r.k] : r \in listed}
  /\ UNCHANGED <<d, occ, key, nk, p, rek, old, log, ep, dw, steps, lt, lateIn>>

\* ---------------------------------------------------------------- digest cover and list (9.4)
\* leaves joined in W: a person whose join action came after the action that opened the window (jat and
\* win.t are step counts, so a public join, which writes no entry, is placed right too; a leaf that got a
\* new holder and was emptied again in W still counts). leaves keep their index across a grow
JoinedW == {pp[x].leaf : x \in {x \in DOMAIN pp : pp[x].jat > win.t}}
\* the cover at the current depth: nodes with no joined leaf under them whose parent has one; the root
\* alone with no joined leaf
Under(v, J) == \E j \in J : v \in PathOf(d, j)
CoverW(J) == {v \in 1..(Pow(d + 1) - 1) : ~Under(v, J) /\ (v = 1 \/ Under(v \div 2, J))}
\* the wrapping key of cover node v: its key at the window end; an empty seat (a leaf with no member)
\* gets a random key nobody holds, so no wrap is modelled for it
CovKey(v) == IF CoverMut = "start" THEN (IF v \in DOMAIN win.key THEN win.key[v] ELSE 0) ELSE key[v]
CovOK(v) == CovKey(v) # 0 /\ (v >= Cap => occ[v - Cap] # 0)
\* a digest at the current period: X_W = nk (fresh); the list holds every epoch made by an entry in W,
\* at its header period; the start epoch is not listed. daily (close) starts the next window here
Digest(close) ==
  /\ Common
  /\ Cardinality(ml) < MaxDig
  /\ LET X == nk
         ents == {[k |-> ep[e], p |-> EpP(e)] : e \in (win.s + 2)..Len(ep)}
     IN /\ nk' = nk + 1
        /\ cw' = cw \cup {[c |-> v, u |-> CovKey(v), k |-> X, p |-> p] : v \in {v \in CoverW(JoinedW) : CovOK(v)}}
        /\ ml' = ml \cup {[a |-> ep[win.s + 1], ap |-> win.p, b |-> X, ents |-> ents]}
        /\ win' = IF close THEN [s |-> Len(log), t |-> steps, p |-> p, key |-> IF CoverMut = "start" THEN key ELSE <<>>]
                  ELSE win
  /\ UNCHANGED <<d, occ, key, p, rek, old, log, ep, pp, lvars>>

Next == ((Grow \/ Tick \/ \E j \in LeavesAll : Remove(j) \/ JoinRekey(j) \/ PubJoin(j)) /\ UNCHANGED <<lvars, cvars>>)
        \/ ((\E L \in LP : LateDrop(L) \/ LateExpire(L) \/ \E j \in LeavesAll : LateJoin(L, j)) /\ UNCHANGED cvars)
        \/ ((\E x \in {1, 2} : KeyedList(x)) /\ UNCHANGED cvars)
        \/ \E c \in BOOLEAN : Digest(c)

\* ---------------------------------------------------------------- closure (the adversary, uncapped ticks)
AllWraps == UNION {{[c |-> w.c, u |-> w.u, k |-> w.k, p |-> log[i].p] : w \in log[i].wraps} : i \in DOMAIN log} \cup dw \cup cw
\* a list opens with the start root held at or below the start period (ticks forward) and X_W
ListOpen(H, m) == (\E h \in H : h.k = m.a /\ h.p <= m.ap) /\ (\E h \in H : h.k = m.b)
RECURSIVE CloseT(_)
CloseT(H) ==
  LET H2 == H \cup {[k |-> w.k, p |-> w.p] : w \in {w \in AllWraps : \E h \in H : h.k = w.u /\ h.p <= w.p}}
              \cup UNION {m.ents : m \in {m \in ml : ListOpen(H, m)}}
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
NkAfter(s) == IF s = 0 THEN N0 ELSE IF s >= Len(log) THEN nk ELSE log[s + 1].nk0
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

\* ---------------------------------------------------------------- late properties
LiveKeys == {key[v] : v \in NodesAll} \ {0}
Listed(x) == \E r \in lists : r.x = x

\* LateNoAfter, part 1 (C1, C2 harm): a person served a list and removed later opens no key made at
\* or after its removal; a late person dropped from the set (removed, banned, left, blocked) opens no
\* key made from its drop to its own join, from everything handed and every wrap and digest wrap
LateNoKeyAfter ==
  /\ \A x \in DOMAIN pp : Listed(x) /\ pp[x].rem > 0 => \A k \in Opens(x) : k < pp[x].remk
  /\ \A L \in LP : lt[L].st = "gone" /\ lt[L].pid > 0 =>
       \A k \in Opens(lt[L].pid) : k < lt[L].dk \/ k >= lt[L].jk
\* LateNoAfter, part 2 (C2, C3): no listed root is ever a node key of the tree
LateNoLiveRoot == \A r \in lists : r.k \notin LiveKeys
LateNoAfter == LateNoKeyAfter /\ LateNoLiveRoot

\* history off: every joiner that got no list opens no root of an epoch before its join
JoinerNoOldL == \A x \in DOMAIN pp : ~Listed(x) /\ pp[x].jep > 1 =>
  \A e \in 1..(pp[x].jep - 1) : ep[e] \notin Opens(x)

\* the point of O-5: a late joiner with a list opens every root from the cut to its join
LateOpensAll == \A x \in lateIn : \A e \in 1..(pp[x].jep - 1) : ep[e] \in Opens(x)

\* late witnesses (each should be violated)
NoLateList == lateIn = {}
NoFailClosed == ~\E L \in LP : lt[L].how = "closed"
NoLateRemoved == ~\E x \in lateIn : pp[x].rem > 0
NoListAfterGrow == ~\E x \in lateIn : \E i \in 1..(pp[x].pos - 1) : log[i].kind = "grow"
NoNormalLate == ~\E L \in LP : lt[L].how = "normal"
\* two grows: fail closed on an old root at node 4 while node 2 is fresh (the check is not node 2 only)
NoClosedAtNode4 == ~(d = 3 /\ 4 \in old /\ 2 \notin old /\ \E L \in LP : lt[L].how = "closed")

\* witnesses (each should be violated)
NoGrowThenJoin == ~(d > 1 /\ \E x \in DOMAIN pp : pp[x].jep > 2)
NoRemoveAfterGrow == ~(\E x \in DOMAIN pp : pp[x].rem > 0 /\ \E i \in DOMAIN log : log[i].kind = "grow" /\ i < pp[x].rem - 1)
NoBehindAcrossGrow == ~(\E i \in DOMAIN log : log[i].kind = "grow") \/ Members = {}
NoTwoGrows == d < 3

\* ---------------------------------------------------------------- cover and list properties (C10 rest)
\* a late member's exit (listed, fail-closed, expired or normal late joins alike): removal (keys made at
\* or after remk), or a drop from the late set (keys made from
\* its drop to its own later normal join). Exited(x, k): key k is after x's exit
Exited(x, k) ==
  \/ pp[x].rem > 0 /\ k >= pp[x].remk
  \/ \E L \in LP : lt[L].st = "gone" /\ lt[L].pid = x /\ k >= lt[L].dk /\ k < lt[L].jk
LatePersons == {x \in DOMAIN pp : Listed(x) \/ \E L \in LP : lt[L].pid = x}
\* a late member never opens a cover wrap (X_W) of a digest made after its exit
LateNoXW == \A x \in LatePersons : \A m \in ml : Exited(x, m.b) => m.b \notin Opens(x)
\* nor a missed-epoch entry of an epoch made after its exit
LateNoMissed == \A x \in LatePersons : \A m \in ml : \A r \in m.ents : Exited(x, r.k) => r.k \notin Opens(x)
LateNoCover == LateNoXW /\ LateNoMissed
\* 9.4 pooling with a late member: a listed late member removed, pooled with anyone else, opens no key
\* made after its removal that the other one does not open alone
PoolNoGain == \A x \in DOMAIN pp : Listed(x) /\ pp[x].rem > 0 =>
  \A y \in DOMAIN pp \ {x} :
    \A k \in {h.k : h \in CloseT(pp[x].got \cup pp[y].got)} : k >= pp[x].remk => k \in Opens(y)

\* cover witnesses (each should be violated)
NoCoverWrap == cw = {}
NoListOpened == ~\E x \in DOMAIN pp : \E m \in ml : m.ents # {} /\ m.b \in Opens(x) /\ ListOpen(CloseT(pp[x].got), m)
NoLateXW == ~\E x \in lateIn : \E m \in ml : m.b \in Opens(x)
\* a late member removed after a digest whose list it can open (the property is not vacuous)
NoLateRemovedAfterList == ~\E x \in lateIn : pp[x].rem > 0 /\ \E m \in ml : m.ents # {} /\ ListOpen(CloseT(pp[x].got), m)
\* a listed late member present through a closed window: a digest after its join and before its removal,
\* a daily close after its join, and a digest after its removal (the case C10 is about)
NoLateRemovedLaterWindow == ~\E x \in lateIn : pp[x].rem > 0 /\ \E L \in LP : lt[L].pid = x /\
  \E m1, m2 \in ml : m1.b >= lt[L].jk /\ m1.b < pp[x].remk /\ m2.b >= pp[x].remk /\ m2.a \in {ep[e] : e \in pp[x].jep..Len(ep)}

\* state constraint for the bigger runs (as KtkLateRun): with C1 "on" a dropped late person never joins
\* and an expired one joins exactly as JoinRekey (jat included); Exited needs pid > 0 for a drop, so
\* every state after either is, but for lt, a state with that person still "out", checked there too
LatePrune == \A L \in LP : lt[L].st \notin {"gone", "norm"}
\* the same pruning as a next-state relation (no LateDrop, no LateExpire): the pruned states are not
\* generated at all, so their invariants are not re-checked (same argument as LatePrune)
NextP == ((Grow \/ Tick \/ \E j \in LeavesAll : Remove(j) \/ JoinRekey(j) \/ PubJoin(j)) /\ UNCHANGED <<lvars, cvars>>)
         \/ ((\E L \in LP : \E j \in LeavesAll : LateJoin(L, j)) /\ UNCHANGED cvars)
         \/ ((\E x \in {1, 2} : KeyedList(x)) /\ UNCHANGED cvars)
         \/ \E c \in BOOLEAN : Digest(c)
=============================================================================
