\* SPDX-License-Identifier: AGPL-3.0-only
----------------------------- MODULE KtkRepair -----------------------------
\* the repair rekey (outline 8.6 FK-5 to FK-7, spec 0.2 8.2)
\* on a 4 leaf tree, symbolic: a key is a node and a version, a
\* wrap gives its key to whoever holds the key it is under. not the outside secrecy
\* model: no ticks, no history links, no hints, no crypto. every scenario is one
\* initial state; the invariants read it.
\*
\* nodes in heap order: root 1, inner 2 and 3, leaf j at node 4 + j. the base has
\* members M0, M1, M2 on leaves 0 to 2; leaf 3 was P's, removed before the base by the
\* rekey that made the base keys of nodes 1 and 3. two voided branches A and B each
\* make up to MaxOps path rekeys (a removal or a join on the free leaf). the new keeper
\* then repairs at the base.
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
  MaxOps,        \* path rekeys per voided branch
  NamePending,   \* TRUE: the repair also shuts out a removal decided at or below the base
                 \* whose kind 1 rekey was only in a voided branch
  WrapHot,       \* mutant: wrap under every held version, also on a shut out leaf's path
  AllVersions,   \* S4 option (b): every version from the base on, held by a member or not
  WrapOld        \* mutant: a path rekey also wraps a fresh node under the old key of its child on the path

VARIABLES a, b, pend
vars == <<a, b, pend>>

Leaves == 0..3
Inner == {1, 2, 3}
Node(j) == 4 + j
Par(n) == n \div 2
Path(j) == {Node(j), Par(Node(j)), 1}
Kids(n) == {2 * n, 2 * n + 1}
Under(c, j) == c \in Path(j)
BaseOcc == [j \in Leaves |-> IF j < 3 THEN "M" \o ToString(j) ELSE ""]
BaseVer == [n \in Inner |-> "b"]
K(n, v) == [n |-> n, v |-> v]
LeafKey(j, who) == K(Node(j), "l" \o who)

Ops(tag) == {[kind |-> "rem", j |-> j, who |-> ""] : j \in Leaves}
            \cup {[kind |-> "join", j |-> j, who |-> "N" \o tag \o ToString(j)] : j \in Leaves}

\* the tree after each op of a branch, and the wraps each op's path rekey publishes
Apply(t, op, label) ==
  LET occ == [t.occ EXCEPT ![op.j] = IF op.kind = "rem" THEN "" ELSE op.who]
      ver == [n \in Inner |-> IF n \in Path(op.j) THEN label ELSE t.ver[n]]
  IN [occ |-> occ, ver |-> ver]
Valid(t, op) == IF op.kind = "rem" THEN t.occ[op.j] # "" ELSE t.occ[op.j] = ""

KeyIn(t, n) == IF n \in Inner THEN K(n, t.ver[n]) ELSE LeafKey(n - 4, t.occ[n - 4])
Members(t, c) == {j \in Leaves : Under(c, j) /\ t.occ[j] # ""}

\* kind 1: every fresh node wrapped under each child with a member under it (t is the tree
\* after the op, t0 the tree before it)
RekeyWraps(t0, t, op) ==
  UNION {{[k |-> KeyIn(t, p), u |-> KeyIn(t, c)] : c \in {c \in Kids(p) : Members(t, c) # {}}} : p \in Path(op.j) \cap Inner}
  \cup (IF WrapOld THEN UNION {{[k |-> KeyIn(t, p), u |-> KeyIn(t0, c)] : c \in Kids(p) \cap Path(op.j)} :
                                 p \in Path(op.j) \cap Inner}
        ELSE {})

RECURSIVE States(_, _, _, _)
States(t, ops, tag, i) ==
  IF i > Len(ops) THEN <<>>
  ELSE LET t2 == Apply(t, ops[i], tag \o ToString(i))
       IN <<[before |-> t, tree |-> t2, op |-> ops[i]]>> \o States(t2, ops, tag, i + 1)

Base == [occ |-> BaseOcc, ver |-> BaseVer]
SeqsUpTo(S, n) == UNION {[1..m -> S] : m \in 0..n}
GoodSeq(ops) == LET st == States(Base, ops, "x", 1) IN
  \A i \in DOMAIN ops : Valid(IF i = 1 THEN Base ELSE st[i - 1].tree, ops[i])

SA == States(Base, a, "A", 1)
SB == States(Base, b, "B", 1)
Trees == {Base} \cup {SA[i].tree : i \in DOMAIN SA} \cup {SB[i].tree : i \in DOMAIN SB}
BranchWraps == UNION {RekeyWraps(SA[i].before, SA[i].tree, SA[i].op) : i \in DOMAIN SA}
               \cup UNION {RekeyWraps(SB[i].before, SB[i].tree, SB[i].op) : i \in DOMAIN SB}
\* the rekey that removed P before the base
BaseWraps == {[k |-> K(1, "b"), u |-> K(2, "b")], [k |-> K(1, "b"), u |-> K(3, "b")],
              [k |-> K(3, "b"), u |-> LeafKey(2, "M2")]}

\* ---------------------------------------------------------------- the repair
\* who the branches removed and let in (pend: one of them was removed by an entry at or
\* below the base, and only its kind 1 rekey was in a voided branch)
RemovedIn == {BaseOcc[j] : j \in {j \in 0..2 : \E t \in Trees : t.occ[j] = ""}}
Newcomers == {who \in {t.occ[j] : t \in Trees, j \in Leaves} : who \notin {"", "M0", "M1", "M2"}}
\* restated removals (FK-5): requests carried in voided entries; a pending removal's
\* request is at or below the base, so it is not restated
Restated == RemovedIn \ pend
Shut == Restated \cup (IF NamePending THEN pend ELSE {})
After == {j \in 0..2 : BaseOcc[j] \notin Shut}
CountAfter(c) == Cardinality({j \in After : Under(c, j)})
\* core repair_plan: a leaf with keys in some tree and no member after the repair, and its path
HotLeaves == {j \in Leaves : (\E t \in Trees : t.occ[j] # "") /\ j \notin After}
Hot == UNION {Path(j) : j \in HotLeaves}
Changed == {n \in Inner : \E t \in Trees : t.ver[n] # "b"}
Fresh0 == (Hot \cap Inner) \cup Changed
Fresh == Fresh0 \cup (IF Fresh0 # {} THEN {1} ELSE {})
New(n) == K(n, "R")
\* S4 (a): the versions of c from trees with a member under c
Versions(c) == {KeyIn(t, c) : t \in {t \in Trees : AllVersions \/ Members(t, c) # {}}}
\* a fresh node: under the fresh key of a hot child (no key a shut out leaf held is ever a
\* wrapping key), else under every held version of the child; nothing under an empty child
WrapsFor(v, c) ==
  IF CountAfter(c) = 0 THEN {}
  ELSE {[k |-> New(v), u |-> x] :
          x \in IF c \in Hot THEN {New(c)} \cup (IF WrapHot THEN Versions(c) ELSE {}) ELSE Versions(c)}
RepairWraps == UNION {UNION {WrapsFor(v, c) : c \in Kids(v)} : v \in Fresh}
AllWraps == BaseWraps \cup BranchWraps \cup RepairWraps

Init ==
  /\ a \in {s \in SeqsUpTo(Ops("A"), MaxOps) : Len(s) >= 1 /\ GoodSeq(s)}
  /\ b \in {s \in SeqsUpTo(Ops("B"), MaxOps) : GoodSeq(s)}
  /\ pend \in {{}} \cup {{m} : m \in RemovedIn}
Next == UNCHANGED vars

RECURSIVE Close(_, _)
Close(Kn, W) == LET K2 == Kn \cup {w.k : w \in {x \in W : x.u \in Kn}} IN IF K2 = Kn THEN Kn ELSE Close(K2, W)

\* what a person held: its path in every tree it was in, P its old path
Know(who) ==
  IF who = "P" THEN {K(1, "o"), K(3, "o"), LeafKey(3, "P")}
  ELSE UNION {UNION {{KeyIn(t, n) : n \in Path(j)} : j \in {j \in Leaves : t.occ[j] = who}} : t \in Trees}

\* ---------------------------------------------------------------- properties
\* [5], [19]: nobody shut out, no newcomer of a voided branch, nobody removed before the
\* base, and no removal decided at the base opens any fresh key of the repair, from
\* everything it held and every wrap ever published
Out == Restated \cup pend \cup Newcomers \cup {"P"}
NoReadmit == \A x \in Out : Close(Know(x), AllWraps) \cap {New(n) : n \in Fresh} = {}

\* [5] the plain case: a member removed by a path rekey in a branch opens no key that
\* branch made at or after its removal, from everything it ever held and every wrap
BranchKeys(tag, from) == {K(n, tag \o ToString(k)) : n \in Inner, k \in from..MaxOps}
RemovedIn1(S, tag) ==
  \A i \in DOMAIN S :
    S[i].op.kind = "rem" =>
      LET who == S[i].before.occ[S[i].op.j] IN
      Close(Know(who), BaseWraps \cup BranchWraps) \cap BranchKeys(tag, i) = {}
NoLaterKey == RemovedIn1(SA, "A") /\ RemovedIn1(SB, "B")

\* [19]: every member after the repair reaches the new root from the keys of any one tree
\* it was in, with the repair's wraps alone (KCV matches whichever branch it applied)
MembersOpen == \A j \in After : \A t \in {t \in Trees : t.occ[j] = BaseOcc[j]} :
                 New(1) \in Close({KeyIn(t, n) : n \in Path(j)}, RepairWraps)

\* the repair has something to do
Repairs == Fresh # {}

Show == PrintT(<<a, b, pend, Fresh, Hot>>)

\* witnesses (each should be violated)
NoRemovalInBothBranches == ~(\E m \in {"M0", "M1", "M2"} : \E i \in DOMAIN a, k \in DOMAIN b :
                               a[i].kind = "rem" /\ b[k].kind = "rem" /\ a[i].j = k /\ BaseOcc[a[i].j] = m)
NoSplitRemoval == ~(\E i \in DOMAIN a : a[i].kind = "rem" /\ ~\E k \in DOMAIN b : b[k].kind = "rem" /\ b[k].j = a[i].j)
NoJoin == Newcomers = {}
=============================================================================
