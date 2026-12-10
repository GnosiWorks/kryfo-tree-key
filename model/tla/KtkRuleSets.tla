\* SPDX-License-Identifier: AGPL-3.0-only
---------------------------- MODULE KtkRuleSets ----------------------------
\* the named sets of model/chain_toy.py (dead term, lost report void, newest count,
\* owner base, transfer, amendment 17 case 2), with the toy's expected answers. if
\* the tla rule and the toy disagree here, nothing in the other modules means much.
EXTENDS KtkRule

VARIABLE done
vars == <<done>>

ABC == {"A", "B", "C"}
E(id, term, seq, prev, signer) == Entry(id, 0, term, seq, prev, signer)
Q(id, term, prev, cand, votes, keeper) == QuorumStart(id, 0, term, prev, cand, votes, keeper, "none")
Own(id, term, prev, keeper) == OwnerStart(id, 0, term, prev, keeper, ABC, NoId)
Own1(id, term, prev) == OwnerStart(id, 1, term, prev, "K" \o id, ABC, NoId)
R1(v) == Rot("R1", 1, "G", v, "G")

k1 == E("k1", 0, 1, "G", "K0")
k2 == E("k2", 0, 2, "k1", "K0")
k3 == E("k3", 0, 3, "k2", "K0")
k4 == E("k4", 0, 4, "k3", "K0")
K2 == {k1, k2}
K3 == {k1, k2, k3}

q   == Q("T1a", 1, "k2", "A", {"A", "B"}, "K1a")
a1  == E("a1", 1, 1, "T1a", "K1a")
o   == Own("T1o", 1, "k1", "K1o")
q2(b) == Q("T2q", 2, b, "B", {"B", "C"}, "K2q")
o2  == Own("T2o", 2, "a1", "K2o")
q3  == Q("T3q", 3, "T2q", "C", {"C"}, "K3q")
b1  == E("b1", 2, 1, "T2q", "K2q")

DeadSets == {
  [n |-> "dead: quorum start on the outranked start", s |-> K2 \cup {q, a1, o, q2("T1a")}, w |-> "T1o"],
  [n |-> "dead: quorum start on an entry of the outranked term", s |-> K2 \cup {q, a1, o, q2("a1")}, w |-> "T1o"],
  [n |-> "dead: owner start on an entry of the outranked term", s |-> K2 \cup {q, a1, o, o2}, w |-> "T1o"],
  [n |-> "dead: start on a start on the outranked term", s |-> K2 \cup {q, a1, o, q2("a1"), q3}, w |-> "T1o"],
  [n |-> "dead: same without the owner start", s |-> K2 \cup {q, a1, q2("a1"), q3}, w |-> "T3q"],
  [n |-> "dead: start on the outranked start without the owner start", s |-> K2 \cup {q, a1, q2("T1a")}, w |-> "T2q"]}

ql(rep) == QuorumStart("T1l", 0, 1, "k2", "A", {"A", "B"}, "K1l" \o rep, rep)
VoidSets == {
  [n |-> "void: owner report, void between base and start", s |-> K3 \cup {ql("owner"), R1(<<0, 3>>)}, w |-> "G"],
  [n |-> "void: owner report, void at the start", s |-> K3 \cup {ql("owner"), R1(<<1, 0>>)}, w |-> "G"],
  [n |-> "void: owner report, void one above the start", s |-> K3 \cup {ql("owner"), R1(<<1, 1>>)}, w |-> "T1l"],
  [n |-> "void: admin report, void between base and start", s |-> K3 \cup {ql("admin"), R1(<<0, 3>>)}, w |-> "T1l"],
  [n |-> "void: a rotation voids the owner start, outranked term counts again",
   s |-> K3 \cup {q, o, q2("T1a"), R1(<<1, 0>>)}, w |-> "T2q"]}

thief == Own("T1t", 1, "k1", "K1t")
NewestSets == {
  [n |-> "newest: count 1 start on the takeover's entry, backdated owner start",
   s |-> K2 \cup {q, a1, R1(<<1, 2>>), Own1("O2n", 2, "a1"), thief}, w |-> "O2n"],
  [n |-> "newest: same with a quorum start between",
   s |-> K2 \cup {q, a1, q2("a1"), b1, R1(<<2, 2>>), Own1("O3n", 3, "b1"), thief}, w |-> "O3n"],
  [n |-> "newest: count 1 start below a count 0 quorum start outranks it",
   s |-> K2 \cup {q, a1, q2("a1"), R1(<<2, 0>>), Own1("O1n", 1, "k1")}, w |-> "O1n"],
  [n |-> "newest: rotation held, no count 1 start, start on the outranked term counts",
   s |-> K2 \cup {q, a1, thief, q2("a1"), R1(<<2, 0>>)}, w |-> "T2q"],
  [n |-> "newest: no rotation, the backdated owner start kills the takeover's term",
   s |-> K2 \cup {q, a1, thief, q2("a1")}, w |-> "T1t"]}

o3(b) == Own("T3o", 3, b, "K3o")
qx == Q("T1x", 1, "k2", "A", {"A"}, "K1x")
x1 == E("x1", 1, 1, "T1x", "K1x")
o2x == Own("T2o", 2, "x1", "K2o")
OwnerBaseSets == {
  [n |-> "base: owner start on a start that rests on the dead term",
   s |-> K2 \cup {q, a1, o, q2("T1a"), o3("T2q")}, w |-> "T1o"],
  [n |-> "base: owner start on an entry of a start on the dead term",
   s |-> K2 \cup {q, a1, o, q2("a1"), b1, o3("b1")}, w |-> "T1o"],
  [n |-> "base: owner start on an entry of a quorum start without a quorum", s |-> K2 \cup {qx, x1, o2x}, w |-> "G"],
  [n |-> "base: first set without the outranking owner start",
   s |-> K2 \cup {q, a1, q2("T1a"), o3("T2q")}, w |-> "T3o"],
  [n |-> "base: second set without the outranking owner start",
   s |-> K2 \cup {q, a1, q2("a1"), b1, o3("b1")}, w |-> "T3o"]}

\* transfers (amendment 24)
Pin(id, xid, base, term, count) == OwnerStart(id, count, term, base, "K" \o id, ABC, xid)
X(xid, base, void, pid, count, pred, ch, term) ==
  Xfer(xid, count, pred, ch, base, void, {Pin(pid, xid, base, term, count)}, FALSE)
Bare(xid, base, void) == Xfer(xid, 1, "G", "G", base, void, {}, TRUE)
x   == X("X1", "k2", <<0, 3>>, "P1", 1, "G", "G", 1)
y   == X("Y1", "k2", <<0, 3>>, "Q1", 1, "G", "G", 1)
r1  == Rot("R1", 1, "G", <<0, 3>>, "G")
r2  == Rot("R2", 2, "R1", <<1, 1>>, "G")
o1t == Own("O1t", 1, "k2", "KO1")
m   == {E("m1", 1, 1, "O1t", "KO1"), E("m2", 1, 2, "m1", "KO1")}
xm  == X("X1m", "m2", <<1, 3>>, "P1m", 1, "G", "G", 2)
twin == Own("O1w", 1, "k1", "KO1w")
s1  == OwnerStart("S1", 1, 1, "k2", "KS1", ABC, "R1")
x2  == X("X2", "S1", <<1, 1>>, "P2", 2, "R1", "G", 2)
xb  == X("Xb", "k2", <<0, 3>>, "Pb", 1, "G", "G", 1)
rn  == Rot("R2n", 2, "X1", <<1, 1>>, "X1")
xe  == X("Xe", "k1", <<0, 2>>, "Pe", 1, "G", "G", 1)
ro  == Rot("R2o", 2, "X1", <<1, 1>>, "G")
xu  == Bare("X1", "k2", <<0, 3>>)
xs  == Bare("X1s", "k1", <<0, 2>>)
TransferSets == {
  [n |-> "xfer: with its pin it counts", s |-> K2 \cup {x}, w |-> "P1"],
  [n |-> "xfer: the old owner's rotation at its count", s |-> K2 \cup {r1, x}, w |-> "frozen"],
  [n |-> "xfer: rotations 1 and 2 and the transfer", s |-> K2 \cup {r1, r2, x}, w |-> "frozen"],
  [n |-> "xfer: old seed's transfer to its own key at a rotated count", s |-> K2 \cup {s1, r1, x2, xb}, w |-> "frozen"],
  [n |-> "xfer: same line without the old seed's transfer", s |-> K2 \cup {r1, s1, x2}, w |-> "P2"],
  [n |-> "xfer: two transfers to two owners", s |-> K2 \cup {x, y}, w |-> "frozen"],
  [n |-> "xfer: a rotation and two transfers", s |-> K2 \cup {r1, x, y}, w |-> "frozen"],
  [n |-> "xfer: a rotation and the second transfer", s |-> K2 \cup {r1, y}, w |-> "frozen"],
  [n |-> "xfer: twin owner start by O_0 below the void", s |-> K2 \cup {o1t, twin, xm} \cup m, w |-> "P1m"],
  [n |-> "xfer: a count 0 takeover race under the transfer", s |-> K2 \cup {q, x}, w |-> "P1"],
  [n |-> "xfer: new chain's rotation 2 and the old chain's", s |-> K2 \cup {x, rn, ro}, w |-> "P1"],
  [n |-> "xfer: pin's base not held", s |-> {k1, x}, w |-> "G"],
  [n |-> "xfer: rotation and a transfer naming its base elsewhere", s |-> K2 \cup {x, r1, xe}, w |-> "frozen"],
  [n |-> "xfer: honest transfer and one naming its base elsewhere", s |-> K2 \cup {x, xe}, w |-> "frozen"],
  [n |-> "xfer: rotations 1 and 2, kind 3 with a bare transfer", s |-> K2 \cup {r1, r2, xu}, w |-> "frozen"],
  [n |-> "xfer: kind 3 with two bare transfers", s |-> K2 \cup {xu, xs}, w |-> "frozen"],
  [n |-> "xfer: honest transfer, kind 3 with a second bare one", s |-> K2 \cup {x, xs}, w |-> "frozen"]}

Cases == DeadSets \cup VoidSets \cup NewestSets \cup OwnerBaseSets \cup TransferSets

\* amendment 17 case 2: two owner starts and a quorum start at one term
Case2 == {k1, k2, k3, k4, Q("T1a", 1, "k1", "A", {"A", "B"}, "K1a"),
          Own("O1a", 1, "k3", "K1o"), Own("O1b", 1, "k4", "K1p")}
\* the toy's small fork set: k2 and r2 at one seq, then a takeover on k2
Small == {k1, k2, E("r2", 0, 2, "k1", "K0"), q, a1, E("x3", 0, 3, "k2", "K0")}

Bad == {c \in Cases : TopStart(c.s) # c.w}

Init == done = FALSE
Next == done' = TRUE /\ ~done

\* invariants
ToyAgrees == Bad = {}
Case2Prefix == Resolve(Case2) = <<"G", "k1", "k2", "k3">>
SmallFork == Resolve(Small) = <<"G", "k1", "k2", "T1a", "a1">>
Report == PrintT(<<"bad", {<<c.n, TopStart(c.s), c.w>> : c \in Bad}>>) /\ PrintT(<<"small", Resolve(Small)>>)
=============================================================================
