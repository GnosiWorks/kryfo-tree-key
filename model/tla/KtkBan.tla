\* SPDX-License-Identifier: AGPL-3.0-only
------------------------------- MODULE KtkBan -------------------------------
\* the ban set with lifts (7.1 actions 4 and 10, 9.2, Amendments 11, 32, 33, 35) across a void:
\* the requests at or below the base, two voided branches, the restate of FK-5 in the order of
\* 7.1, the pending removals of the repair (8.2, Amendment 39), and what a device shut out by the
\* repair sends again (FK-7, 8.2). every scenario is one initial state; the invariants read it.
\* lines are line heads; a line that never rolled over has its head as its live key. the line
\* L1 may roll over in a voided branch (new key R<tag>). leaves and keys are not modelled (KtkRepair
\* shows a leaf the repair names opens nothing); here a line is out when its leaf is removed.
\*
\* where the spec is silent the reading is a constant:
\*   LiftedPending       a ban at or below the base, lifted there before its rekey, is still a
\*                       pending removal of the repair (8.2 "a removal, leave or ban")
\*   RestateNewcomerBan  a restated ban of a line that is no member at the base (a newcomer of a
\*                       voided branch) is applied (TRUE) or refused (FALSE)
\*   DoorChecksBans      the door refuses a join whose pseudonym key is in the ban set
\*   ReaskRollover       the new device of a voided rollover asks again with its rollover (TRUE)
\*                       or with a join of its new key (FALSE)
\*   RollRemovesKey      the restated removal of a voided rollover's old leaf puts the old key in
\*                       the removed set
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS MaxPre, MaxBr, LiftedPending, RestateNewcomerBan, DoorChecksBans, ReaskRollover, RollRemovesKey

VARIABLES pre, a, b
vars == <<pre, a, b>>

BaseLines == {"L1", "L2"}
R(act, h) == [act |-> act, h |-> h]
PreOps == {R(x, l) : x \in {"ban", "lift"}, l \in BaseLines} \cup {R("rekey", "")}
BrOps(tag) == {R(x, l) : x \in {"ban", "lift"}, l \in BaseLines \cup {"N" \o tag}}
              \cup {R("roll", "L1"), R("join", "N" \o tag)}
SeqsUpTo(S, n) == UNION {[1..m -> S] : m \in 0..n}

\* ---------------------------------------------------------------- at or below the base
\* st: bans (the ban set, kind 1), named (every line an applied ban named), owed (named, leaf not yet
\* removed), gone (lines whose leaf a rekey removed), removed (the removed set, keys)
St0 == [bans |-> {}, named |-> {}, owed |-> {}, gone |-> {}, removed |-> {}]
Ban(s, h) == [s EXCEPT !.bans = @ \cup {h}, !.named = @ \cup {h},
                       !.owed = IF h \in BaseLines /\ h \notin s.gone THEN @ \cup {h} ELSE @,
                       \* a line whose leaf is already out: its live key goes to the removed set now
                       !.removed = IF h \in BaseLines /\ h \in s.gone THEN @ \cup {h} ELSE @]
Lift(s, h) == IF h \in s.bans THEN [s EXCEPT !.bans = @ \ {h}] ELSE s
Rekey(s) == [s EXCEPT !.gone = @ \cup s.owed, !.removed = @ \cup s.owed, !.owed = {}]
StepPre(s, r) == CASE r.act = "ban" -> Ban(s, r.h)
                   [] r.act = "lift" -> Lift(s, r.h)
                   [] r.act = "rekey" -> Rekey(s)
RECURSIVE Fold(_, _, _)
Fold(s, ops, i) == IF i > Len(ops) THEN s ELSE Fold(StepPre(s, ops[i]), ops, i + 1)
AtBase == Fold(St0, pre, 1)

\* ---------------------------------------------------------------- the restate order (7.1, FK-5)
\* rows of both branches: entry i of a branch sits at position i; one request per entry here, so
\* the entry order is 0. port of days.py restate_order
Rows(ops, tag, bi) == {[act |-> ops[i].act, h |-> ops[i].h, br |-> tag, bi |-> bi, pos |-> ops[i].pos, i |-> ops[i].i] :
                         i \in {i \in DOMAIN ops : ops[i].act # "join"}}
Group(x) == CASE x.act \in {"rem", "leave", "roll"} -> 0 [] x.act \in {"ban", "lift"} -> 1 [] OTHER -> 2
Naming(rows, pos, h) == {x.br : x \in {x \in rows : x.act \in {"ban", "lift"} /\ x.pos = pos /\ x.h = h}}
Moved(rows, x) == x.act = "lift" /\ Cardinality(Naming(rows, x.pos, x.h)) > 1
Key(rows, x) == <<Group(x), x.pos, IF Moved(rows, x) THEN 0 ELSE 1, x.bi, x.i>>
RECURSIVE LexLess(_, _, _)
LexLess(u, v, k) == IF k > Len(u) THEN FALSE
                    ELSE IF u[k] < v[k] THEN TRUE ELSE IF u[k] > v[k] THEN FALSE ELSE LexLess(u, v, k + 1)
RECURSIVE SortRows(_, _)
SortRows(rows, S) == IF S = {} THEN <<>>
                     ELSE LET m == CHOOSE m \in S : \A y \in S : ~LexLess(Key(rows, y), Key(rows, m), 1)
                          IN <<m>> \o SortRows(rows, S \ {m})
Order(rows) == SortRows(rows, rows)

\* ---------------------------------------------------------------- restate, checked at the base
StepRe(s, r) ==
  CASE r.act = "roll" -> [s EXCEPT !.gone = @ \cup {r.h}, !.removed = IF RollRemovesKey THEN @ \cup {r.h} ELSE @]
    [] r.act = "ban" -> IF r.h \notin BaseLines /\ ~RestateNewcomerBan THEN s ELSE Ban(s, r.h)
    [] r.act = "lift" -> Lift(s, r.h)
    [] OTHER -> s
RECURSIVE Replay(_, _, _)
Replay(s, ord, i) == IF i > Len(ord) THEN s ELSE Replay(StepRe(s, ord[i]), ord, i + 1)

Tag(ops, i) == [act |-> ops[i].act, h |-> ops[i].h, pos |-> i, i |-> 0]
Posd(ops) == [i \in DOMAIN ops |-> Tag(ops, i)]
AllRows == Rows(Posd(a), "A", 0) \cup Rows(Posd(b), "B", 1)
Restated == Replay(AtBase, Order(AllRows), 1)

\* the repair (8.2, Amendment 39): pending are the lines owed a rekey at the base; with the
\* restated ones, every owed line loses its leaf, and its live key goes to the removed set
Pending == IF LiftedPending THEN AtBase.owed ELSE AtBase.owed \cap AtBase.bans
Owed == Pending \cup (Restated.owed \ AtBase.owed)
Final == [Restated EXCEPT !.gone = @ \cup Owed, !.removed = @ \cup Owed, !.owed = {}]

\* ---------------------------------------------------------------- what comes back through the door
Joined(ops, tag) == \E i \in DOMAIN ops : ops[i] = R("join", "N" \o tag)
Rolled == (\E i \in DOMAIN a : a[i] = R("roll", "L1")) \/ (\E k \in DOMAIN b : b[k] = R("roll", "L1"))
\* a newcomer's app sends its join request again (FK-7): same pseudonym key
NewcomerBack(tag) == ~(DoorChecksBans /\ ("N" \o tag) \in Final.bans)
\* the device of a voided rollover of L1 asks again: a rollover needs the old key live (10.3); a
\* join of its new key is a new line, and no ban names it
RollBack == IF ReaskRollover THEN "L1" \notin Final.removed ELSE TRUE

\* a branch's own last word on a line
LastBan(ops, h) == \E i \in DOMAIN ops : ops[i] = R("ban", h) /\ \A k \in DOMAIN ops : k > i => ops[k] # R("lift", h)

Valid(ops, tag) ==
  /\ \A i \in DOMAIN ops : ops[i].act \in {"ban", "lift"} /\ ops[i].h = "N" \o tag =>
       \E k \in DOMAIN ops : k < i /\ ops[k] = R("join", "N" \o tag)
  /\ Cardinality({i \in DOMAIN ops : ops[i].act \in {"roll", "join"}}) <= 1
  /\ \A i \in DOMAIN ops : ops[i].act = "roll" => "L1" \notin AtBase.gone

Init ==
  /\ pre \in SeqsUpTo(PreOps, MaxPre)
  /\ a \in {s \in SeqsUpTo(BrOps("A"), MaxBr) : Valid(s, "A")}
  /\ b \in {s \in SeqsUpTo(BrOps("B"), MaxBr) : Valid(s, "B")}
Next == UNCHANGED vars

\* ---------------------------------------------------------------- properties
\* the ban set is the set after the chain's requests in order (9.2): every line in it was named
\* by an applied ban, and the last applied ban or lift of each line decides it
SetIsFold == Final.bans \subseteq Final.named

\* Amendment 32 across a void: every base line an applied ban named, lifted or not, has lost its
\* leaf after the repair, and its live key is in the removed set
BannedOut == \A l \in Final.named \cap BaseLines : l \in Final.gone /\ l \in Final.removed

\* no stale path back: a line in the ban set, or named by an applied ban, gets no leaf through the
\* door again: not the voided rollover's device of L1, not a newcomer banned in its own branch
NoRejoinRoll == Rolled /\ "L1" \in Final.named => ~RollBack
NoRejoinNewcomer == \A tag \in {"A", "B"} :
  LET ops == IF tag = "A" THEN a ELSE b IN
  Joined(ops, tag) /\ LastBan(ops, "N" \o tag) => ~NewcomerBack(tag)

\* no lost member: a line no applied ban named and no removal touched, whose rollover was voided,
\* gets back through its re-ask
InnocentBack == Rolled /\ "L1" \notin Final.named /\ "L1" \notin AtBase.gone => RollBack

\* the four V52 cases with days.py's answers
V52Rows(c) ==
  CASE c = 1 -> {[act |-> "set", h |-> "", br |-> "A", bi |-> 0, pos |-> 1, i |-> 0],
                 [act |-> "ban", h |-> "L", br |-> "A", bi |-> 0, pos |-> 1, i |-> 1],
                 [act |-> "lift", h |-> "L", br |-> "A", bi |-> 0, pos |-> 1, i |-> 2],
                 [act |-> "ban", h |-> "L", br |-> "A", bi |-> 0, pos |-> 1, i |-> 3],
                 [act |-> "rem", h |-> "M", br |-> "A", bi |-> 0, pos |-> 1, i |-> 4]}
    [] c = 2 -> {[act |-> "ban", h |-> "L", br |-> "A", bi |-> 0, pos |-> 1, i |-> 0],
                 [act |-> "lift", h |-> "L", br |-> "B", bi |-> 1, pos |-> 1, i |-> 0]}
    [] c = 3 -> {[act |-> "lift", h |-> "L", br |-> "A", bi |-> 0, pos |-> 1, i |-> 0],
                 [act |-> "ban", h |-> "L", br |-> "A", bi |-> 0, pos |-> 2, i |-> 0],
                 [act |-> "lift", h |-> "L", br |-> "B", bi |-> 1, pos |-> 2, i |-> 0]}
    [] c = 4 -> {[act |-> "ban", h |-> "L1", br |-> "A", bi |-> 0, pos |-> 1, i |-> 0],
                 [act |-> "ban", h |-> "L2", br |-> "A", bi |-> 0, pos |-> 1, i |-> 1],
                 [act |-> "lift", h |-> "L1", br |-> "A", bi |-> 0, pos |-> 1, i |-> 2],
                 [act |-> "ban", h |-> "L3", br |-> "B", bi |-> 1, pos |-> 1, i |-> 0],
                 [act |-> "lift", h |-> "L2", br |-> "B", bi |-> 1, pos |-> 1, i |-> 1]}
V52Base(c) == IF c = 3 THEN {"L"} ELSE {}
Acts(ord) == [i \in DOMAIN ord |-> <<ord[i].act, ord[i].h, ord[i].br>>]
V52Order(c) ==
  CASE c = 1 -> <<<<"rem", "M", "A">>, <<"ban", "L", "A">>, <<"lift", "L", "A">>, <<"ban", "L", "A">>, <<"set", "", "A">>>>
    [] c = 2 -> <<<<"lift", "L", "B">>, <<"ban", "L", "A">>>>
    [] c = 3 -> <<<<"lift", "L", "A">>, <<"lift", "L", "B">>, <<"ban", "L", "A">>>>
    [] c = 4 -> <<<<"lift", "L2", "B">>, <<"ban", "L1", "A">>, <<"ban", "L2", "A">>, <<"lift", "L1", "A">>, <<"ban", "L3", "B">>>>
V52Bans(c) == CASE c = 1 -> {"L"} [] c = 2 -> {"L"} [] c = 3 -> {"L"} [] c = 4 -> {"L2", "L3"}
\* lifts refused, by their place in the order
V52Refused(c) == CASE c = 1 -> {} [] c = 2 -> {1} [] c = 3 -> {2} [] c = 4 -> {1}
RECURSIVE V52Run(_, _, _, _)
V52Run(bans, ord, i, ref) ==
  IF i > Len(ord) THEN [bans |-> bans, ref |-> ref]
  ELSE LET x == ord[i] IN
       CASE x.act = "ban" -> V52Run(bans \cup {x.h}, ord, i + 1, ref)
         [] x.act = "lift" /\ x.h \in bans -> V52Run(bans \ {x.h}, ord, i + 1, ref)
         [] x.act = "lift" -> V52Run(bans, ord, i + 1, ref \cup {i})
         [] OTHER -> V52Run(bans, ord, i + 1, ref)
V52OK == \A c \in 1..4 :
  LET ord == Order(V52Rows(c)) r == V52Run(V52Base(c), ord, 1, {}) IN
  Acts(ord) = V52Order(c) /\ r.bans = V52Bans(c) /\ r.ref = V52Refused(c)

\* witnesses (each should be violated)
NoPendingLift == ~(\E l \in AtBase.owed : l \notin AtBase.bans)
NoCrossTie == ~(\E x, y \in AllRows : x.br # y.br /\ x.pos = y.pos /\ x.h = y.h /\ {x.act, y.act} = {"ban", "lift"})
NoNewcomerBan == ~(\E i \in DOMAIN a : a[i] = R("ban", "NA"))
NoBannedRoll == ~(Rolled /\ "L1" \in Final.named /\ "L1" \notin AtBase.named)
=============================================================================
