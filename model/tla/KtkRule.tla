\* SPDX-License-Identifier: AGPL-3.0-only
------------------------------ MODULE KtkRule ------------------------------
\* the chain rule as pure operators over a held set of signed objects (spec 0.2
\* 4.2, 4.3, 6.1; outline 5.2, 5.3, 8.5 FK-0 to FK-4). a port of model/chain_toy.py
\* (variant "spec"). no state, no actions: modules that check things extend it.
\*
\* objects are records with one shape. ids are strings (tlc refuses to compare a
\* string with a tuple). "" is no id.
\*   typ    "start" | "entry" | "rot" | "xfer"
\*   rots   owner step count of a start or entry
\*   term, seq, prev
\*   signer the signing key's name; owner starts use "owner" (any count)
\*   owner  TRUE for an owner start
\*   votes  set of voter names in the trailer (quorum start)
\*   keeper the term key a start names
\*   vset   voter set an owner start names
\*   report "none" | "owner" | "admin" (lost report of a quorum start)
\*   void   <<term, seq>> at the count below for a rot or xfer, else <<>>
\*   count, pred, chain   owner step count, the step it rests on, the chain the
\*          revealed key comes from ("G" is the genesis chain)
\*   xbase  a transfer's base head id
\*   pin    {} or {start}: the pin in a transfer's trailer
\*   bare   TRUE for a transfer carried without its pin (evidence kind 3)
\*   okey   the step an owner start pins ("" means whatever the line holds)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANT MaxCount   \* owner steps the line reads (spec: 64)

NoId == ""

Obj(id, typ, rots, term, seq, prev, signer) ==
  [id |-> id, typ |-> typ, rots |-> rots, term |-> term, seq |-> seq, prev |-> prev,
   signer |-> signer, owner |-> FALSE, votes |-> {}, keeper |-> "", vset |-> {},
   report |-> "none", void |-> <<>>, count |-> 0, pred |-> "", chain |-> "G",
   xbase |-> "", pin |-> {}, bare |-> FALSE, okey |-> NoId, body |-> 0]

Entry(id, rots, term, seq, prev, signer) == Obj(id, "entry", rots, term, seq, prev, signer)

OwnerStart(id, rots, term, prev, keeper, vset, okey) ==
  [Obj(id, "start", rots, term, 0, prev, "owner") EXCEPT
     !.owner = TRUE, !.keeper = keeper, !.vset = vset, !.okey = okey]

QuorumStart(id, rots, term, prev, cand, votes, keeper, report) ==
  [Obj(id, "start", rots, term, 0, prev, cand) EXCEPT
     !.votes = votes, !.keeper = keeper, !.report = report]

Rot(id, count, pred, void, chain) ==
  [Obj(id, "rot", 0, -1, 0, NoId, "O") EXCEPT
     !.void = void, !.count = count, !.pred = pred, !.chain = chain]

Xfer(id, count, pred, chain, base, void, pins, bare) ==
  [Obj(id, "xfer", 0, -1, 0, NoId, "O") EXCEPT
     !.void = void, !.count = count, !.pred = pred, !.chain = chain,
     !.xbase = base, !.pin = pins, !.bare = bare]

G == OwnerStart("G", 0, 0, NoId, "K0", {"A", "B", "C"}, NoId)

\* ---------------------------------------------------------------- helpers
RECURSIVE LexLT(_, _)
LexLT(a, b) == \/ a[1] < b[1]
               \/ a[1] = b[1] /\ Len(a) > 1 /\ LexLT(Tail(a), Tail(b))
LexLE(a, b) == a = b \/ LexLT(a, b)

Pos(o) == <<o.rots, o.term, o.seq>>
RT(o) == <<o.rots, o.term>>

LexMax(S) == CHOOSE x \in S : \A y \in S : LexLE(y, x)
Min(S) == CHOOSE x \in S : \A y \in S : x <= y

\* the held set: the genesis, the objects, and the pins transfers carry
Held(H) == H \cup {G} \cup UNION {o.pin : o \in {x \in H : x.typ = "xfer"}}

Has(HH, i) == \E o \in HH : o.id = i
Get(HH, i) == CHOOSE o \in HH : o.id = i

RECURSIVE ChainOk(_, _)
ChainOk(o, HH) ==
  IF o.id = "G" THEN TRUE
  ELSE IF Has(HH, o.prev) THEN ChainOk(Get(HH, o.prev), HH) ELSE FALSE

RECURSIVE PathTo(_, _)
PathTo(i, HH) == IF i = NoId THEN <<>> ELSE Append(PathTo(Get(HH, i).prev, HH), i)

RECURSIVE TermStartOf(_, _)
TermStartOf(e, HH) == IF e.typ = "start" THEN e ELSE TermStartOf(Get(HH, e.prev), HH)

RECURSIVE VoterSet(_, _)
VoterSet(st, HH) ==
  IF st.owner THEN st.vset
  ELSE VoterSet(TermStartOf(Get(HH, st.prev), HH), HH) \ {st.signer}

\* ---------------------------------------------------------------- owner line (4.3)
Pinned(t) == \E p \in t.pin : p.typ = "start" /\ p.owner /\ p.rots = t.count
                               /\ p.prev = t.xbase /\ p.okey = t.id

\* one record: steps (a sequence of [kind, ids, void]) and dispute (the count, or 0)
RECURSIVE LineFrom(_, _, _, _, _)
LineFrom(HH, k, below, ch, acc) ==
  IF k > MaxCount THEN [steps |-> acc, dispute |-> 0] ELSE
  LET steps == {o \in HH : o.typ \in {"rot", "xfer"} /\ o.count = k /\ o.pred \in below /\ o.chain = ch}
      rots  == {o \in steps : o.typ = "rot"}
      xfs   == {o \in steps : o.typ = "xfer" /\ k < 64 /\ Pinned(o)}
      bares == {o \in steps : o.typ = "xfer" /\ k < 64 /\ o.bare}
      xids  == {o.id : o \in xfs \cup bares}
  IN IF xids # {} /\ (rots # {} \/ Cardinality(xids) > 1)
     THEN [steps |-> acc, dispute |-> k]
     ELSE IF xfs # {}
     THEN LET x == CHOOSE x \in xfs : TRUE
          IN LineFrom(HH, k + 1, {x.id}, x.id,
                      Append(acc, [kind |-> "xfer", ids |-> {x.id}, void |-> x.void]))
     ELSE IF rots # {}
     THEN LineFrom(HH, k + 1, {o.id : o \in rots}, ch,
                   Append(acc, [kind |-> "rot", ids |-> {o.id : o \in rots},
                                void |-> LexMax({o.void : o \in rots})]))
     ELSE [steps |-> acc, dispute |-> 0]

Line(HH) == LineFrom(HH, 1, {"G"}, "G", <<>>)
Frozen(HH) == Line(HH).dispute # 0
Newest(HH) == Len(Line(HH).steps)
\* the void position of the step at count r+1, if held (OW-3)
HasVoid(r, HH) == r < Newest(HH)
VoidOf(r, HH) == Line(HH).steps[r + 1].void

OnLine(st, HH) ==
  IF st.okey = NoId THEN TRUE
  ELSE IF st.rots = 0 THEN st.okey = "G"
  ELSE st.rots <= Newest(HH) /\ st.okey \in Line(HH).steps[st.rots].ids

\* an owner start, or a quorum start's owner-signed lost report, sits at the start's
\* own position (amendment 21)
OwnerVoided(st, HH) ==
  /\ HasVoid(st.rots, HH)
  /\ (st.owner \/ st.report = "owner")
  /\ LexLE(VoidOf(st.rots, HH), <<st.term, st.seq>>)

\* ---------------------------------------------------------------- FK-0, rank, dead terms
\* VARIANT switches in rejected draft rules (the toy's), so checks can show they fail
CONSTANT Variant   \* "spec" | "any-term" | "outranked-base" | "every-count" | "no-fork-stop"

RECURSIVE ValidStart(_, _), Dead(_, _)

Dead(parent, HH) ==
  /\ ~parent.owner
  /\ Variant # "outranked-base"
  /\ (Variant = "every-count" \/ parent.rots = Newest(HH))
  /\ \E o \in HH : o.id # "G" /\ o.typ = "start" /\ o.owner /\ RT(o) = RT(parent)
                   /\ ValidStart(o, HH)

ValidStart(st, HH) ==
  IF st.typ # "start" \/ ~ChainOk(st, HH) THEN FALSE
  ELSE IF st.id = "G" THEN TRUE
  ELSE IF OwnerVoided(st, HH) \/ st.rots > Newest(HH) \/ (st.owner /\ ~OnLine(st, HH)) THEN FALSE
  ELSE LET base == Get(HH, st.prev)
           parent == TermStartOf(base, HH)
       IN IF Dead(parent, HH) THEN FALSE
          ELSE IF ~ValidStart(parent, HH) \/ LexLE(Pos(st), Pos(base)) THEN FALSE
          ELSE IF st.owner THEN st.term > base.term
          ELSE LET vs == VoterSet(parent, HH)
               IN /\ st.rots = parent.rots
                  /\ (Variant = "any-term" \/ st.term = base.term + 1)
                  /\ st.signer \in vs
                  /\ Cardinality(st.votes \cap vs) * 2 > Cardinality(vs)

ValidStarts(HH) == {o \in HH : ValidStart(o, HH)}

\* the valid starts at the top (rotations, term); an owner start outranks quorum
\* starts there (amendment 17)
TopAt(HH) == LexMax({RT(s) : s \in ValidStarts(HH)})
Tops(HH) ==
  LET at == TopAt(HH)
      ts == {s \in ValidStarts(HH) : RT(s) = at}
      os == {s \in ts : s.owner}
  IN IF os # {} THEN os ELSE ts

CommonPrefix(S) ==
  LET m == Min({Len(p) : p \in S})
      ok(i) == \A p, q \in S : \A j \in 1..i : p[j] = q[j]
      n == CHOOSE i \in 0..m : ok(i) /\ (i = m \/ ~ok(i + 1))
  IN SubSeq(CHOOSE p \in S : TRUE, 1, n)

\* the entries of the top start's term signed by its term key
TermOps(st, HH) == {o \in HH : o.typ = "entry" /\ RT(o) = RT(st) /\ o.signer = st.keeper}

\* the lowest seq at which the term key signed two different entries (FK-1 step 2), or -1
TrueForkAt(st, HH) ==
  LET ops == TermOps(st, HH)
      bad == {s \in {o.seq : o \in ops} : Cardinality({o.id : o \in {x \in ops : x.seq = s}}) > 1}
  IN IF bad = {} THEN -1 ELSE Min(bad)
ForkAt(st, HH) == IF Variant = "no-fork-stop" THEN -1 ELSE TrueForkAt(st, HH)

RECURSIVE Walk(_, _, _, _)
Walk(cur, ops, fork, acc) ==
  LET nxt == {o \in ops : o.prev = cur.id /\ o.seq = cur.seq + 1}
  IN IF Cardinality(nxt) # 1 THEN acc
     ELSE LET n == CHOOSE o \in nxt : TRUE
          IN IF fork # -1 /\ n.seq >= fork THEN acc ELSE Walk(n, ops, fork, Append(acc, n.id))

\* FK-1: the state, a path of ids from the genesis
Resolve(H) ==
  LET HH == Held(H) IN
  IF Frozen(HH) THEN <<"G">>
  ELSE LET ts == Tops(HH) IN
       IF Cardinality(ts) > 1 THEN CommonPrefix({PathTo(s.prev, HH) : s \in ts})
       ELSE LET st == CHOOSE s \in ts : TRUE
            IN Walk(st, TermOps(st, HH), ForkAt(st, HH), PathTo(st.id, HH))

\* 5.3: entries at or below the base of the newest term, when that term has one valid start
Settled(H) ==
  LET HH == Held(H) IN
  IF Frozen(HH) THEN <<>>
  ELSE LET ts == Tops(HH) IN
       IF Cardinality(ts) # 1 THEN <<>>
       ELSE LET st == CHOOSE s \in ts : TRUE
            IN IF st.prev = NoId THEN <<>> ELSE PathTo(st.prev, HH)

\* the start in force, "frozen", or "none" for a disputed top term
TopStart(H) ==
  LET HH == Held(H) IN
  IF Frozen(HH) THEN "frozen"
  ELSE LET ts == Tops(HH) IN IF Cardinality(ts) = 1 THEN (CHOOSE s \in ts : TRUE).id ELSE "none"

IsPrefix(a, b) == Len(a) <= Len(b) /\ SubSeq(b, 1, Len(a)) = a
Range(s) == {s[i] : i \in DOMAIN s}
=============================================================================
