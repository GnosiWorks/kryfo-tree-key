\* SPDX-License-Identifier: AGPL-3.0-only
---------------------------- MODULE KtkRepairTick ----------------------------
\* KtkRepair with periods (history off, 1.5, 5.6) and the path step cap (2.4, draft 8): every
\* entry of a voided branch has a period, the new keeper stamps the repair, members step their
\* path to it in steps of at most Cap periods and then open it. a key held at period q gives the
\* same key at any later period (ticks), never an earlier one; a wrap made at period p opens
\* only from its wrapping key at a period at or below p. the adversary ticks without a cap.
\*
\* PeriodRule picks the repair's period:
\*   "stamp": as 5.6 writes it for a new keeper's entries, max(clock, the start's period), the
\*            start at its base's period (0 here)
\*   "max":   the proposed rule (F5): also at least every voided rekey's period
EXTENDS KtkRepair

CONSTANTS
  PMax,        \* highest period of a voided entry and of the keeper's clock
  Cap,         \* the path step cap (2^15 in the spec), scaled
  PeriodRule,  \* "stamp" or "max"
  StepMode     \* "next": step by at most Cap and never past the entry (the binding rule);
               \* "fixed": mutant, always step by Cap

VARIABLES pa, pb, clk
tvars == <<a, b, pend, pa, pb, clk>>

Mono(n) == {s \in [1..n -> 0..PMax] : \A i \in 1..n : i > 1 => s[i - 1] <= s[i]}
Max2(x, y) == IF x >= y THEN x ELSE y
RECURSIVE MaxOf(_)
MaxOf(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN Max2(x, MaxOf(S \ {x}))

\* every tree state with the period a member holding it is at
TP == {[t |-> Base, p |-> 0]}
      \cup {[t |-> SA[i].tree, p |-> pa[i]] : i \in DOMAIN SA}
      \cup {[t |-> SB[i].tree, p |-> pb[i]] : i \in DOMAIN SB}
VoidedMax == MaxOf({pa[i] : i \in DOMAIN pa} \cup {pb[i] : i \in DOMAIN pb})
PR == IF PeriodRule = "max" THEN Max2(clk, VoidedMax) ELSE clk

\* wraps with the period they were made at
Timed(W, p) == {[k |-> w.k, u |-> w.u, p |-> p] : w \in W}
BranchWrapsT ==
  UNION {Timed(RekeyWraps(SA[i].before, SA[i].tree, SA[i].op), pa[i]) : i \in DOMAIN SA}
  \cup UNION {Timed(RekeyWraps(SB[i].before, SB[i].tree, SB[i].op), pb[i]) : i \in DOMAIN SB}
AllWrapsT == Timed(BaseWraps, 0) \cup BranchWrapsT \cup Timed(RepairWraps, PR)

\* held: a set of [k, p], the key k from period p on
RECURSIVE CloseT(_, _)
CloseT(H, W) ==
  LET H2 == H \cup {[k |-> w.k, p |-> w.p] : w \in {w \in W : \E h \in H : h.k = w.u /\ h.p <= w.p}}
  IN IF H2 = H THEN H ELSE CloseT(H2, W)

KnowT(who) ==
  IF who = "P" THEN {[k |-> x, p |-> 0] : x \in Know("P")}
  ELSE UNION {UNION {{[k |-> KeyIn(x.t, n), p |-> x.p] : n \in Path(j)} : j \in {j \in Leaves : x.t.occ[j] = who}} : x \in TP}

\* the binding's stepping on Period (20): at most Cap at a time, never past the entry
RECURSIVE Step(_, _)
Step(from, to) ==
  IF from > to THEN -1
  ELSE IF from = to THEN to
  ELSE IF StepMode = "next" /\ to - from <= Cap THEN to
  ELSE Step(from + Cap, to)

Init2 ==
  /\ Init
  /\ pa \in Mono(Len(a))
  /\ pb \in Mono(Len(b))
  /\ clk \in 0..PMax
Next2 == UNCHANGED tvars

\* ---------------------------------------------------------------- properties
\* F1 with ticks: nobody out opens a fresh key of the repair, at any period
NoReadmitT == \A x \in Out : {h.k : h \in CloseT(KnowT(x), AllWrapsT)} \cap {New(n) : n \in Fresh} = {}

\* the core's keeper check (repair_plan: every voided state's period at or below the repair's)
KeeperPeriodOK == \A x \in TP : x.p <= PR

\* every member after the repair, from any one state it held at that state's period, steps to the
\* repair's period without passing it and opens the new root there
MembersOpenT ==
  \A j \in After : \A x \in {x \in TP : x.t.occ[j] = BaseOcc[j]} :
    /\ Step(x.p, PR) = PR
    /\ [k |-> New(1), p |-> PR] \in CloseT({[k |-> KeyIn(x.t, n), p |-> PR] : n \in Path(j)}, Timed(RepairWraps, PR))

\* stepping alone: every gap up to 3 Cap + 1 ends at the entry
StepOK == \A f \in 0..(3 * Cap + 1) : Step(0, f) = f
=============================================================================
