\* SPDX-License-Identifier: AGPL-3.0-only
------------------------------ MODULE KtkChain ------------------------------
\* signers make chain objects under their rules; one member takes them in any order
\* and any subset. checks the fork rule (FK-1 to FK-4), finality (5.3, CH-3), the
\* takeover quorum (TK-2, TK-4, TK-5, FK-0) and the starts per term (amendment 17)
\* on every reachable state within the bounds. rotations: count 0 and at most one
\* rotation (MaxRot). simulator invariant numbers in brackets.
\* the member takes objects only once no signer can sign more (gen FALSE): every member
\* property reads the member's held set alone, and every published set on the way is a
\* subset of a final one, so this loses no view and no order. a quorum start is made
\* with its votes in one step: a vote that never reaches a quorum only takes a voter's
\* vote away, which the model covers by that voter not voting. TK-5 (the base rule) and
\* TK-3 (silence) are local voter rules and are not modelled: a quorum may name any base,
\* which is the adversarial case for FK-0.
EXTENDS KtkRule

CONSTANTS
  Voters,        \* the genesis voter set, e.g. {"A", "B", "C"}
  VSets,         \* voter sets an owner start may name
  MaxTerm,       \* highest term a start may claim
  MaxSeq,        \* entries per term key
  FaultyK0,      \* TRUE: the term 0 key signs twice (stolen, or restored without AO-4)
  Byz,           \* voters that ignore TK-4 and TK-5
  OwnerTwice,    \* TRUE: the owner key signs two starts at one term
  VoteNoStore,   \* TRUE: mutant, a vote can be sent and lost before it is stored (breaks TK-4)
  MaxRot,        \* 0 or 1: rotation 1 with its void position (OW-3)
  StaleOwner,    \* TRUE: the retired key O_0 still signs after rotation 1
  Cands,         \* voters that may stand as candidate (bound)
  MaxOwner,      \* owner starts the owner signs (bound)
  MemberOn       \* FALSE: no member views (checks on everything published only, a smaller run)

VARIABLES
  pub,      \* every signed chain object ever published
  stored,   \* votes each voter stored: set of [v, t]
  lost,     \* voters whose vote a crash lost before the store (VoteNoStore)
  gen,      \* TRUE while signers sign
  mheld     \* the member's held objects

vars == <<pub, stored, lost, gen, mheld>>

Pub == Held(pub)
Ids == {o.id : o \in Pub}
Lookup(i) == Get(Pub, i)
Bases == {o \in Pub : o.typ \in {"entry", "start"}}
TermOf(o) == o.term
\* the start of an object's term in the published set
StartOf(o) == TermStartOf(o, Pub)

Init ==
  /\ pub = {}
  /\ stored = {}
  /\ lost = {}
  /\ gen = TRUE
  /\ mheld = {}

\* ---------------------------------------------------------------- keepers
\* a start's keeper appends at its next seq (AO-4: a crash republishes the same bytes, never signs a held seq again)
KeeperEntries(st) == {o \in Pub : o.typ = "entry" /\ RT(o) = RT(st) /\ o.signer = st.keeper}
EntryId(st, seq, body) == "e" \o ToString(<<st.rots, st.term, seq, st.keeper, body>>)

KAppend(st) ==
  LET mine == {o \in KeeperEntries(st) : o.body = 0}
      n == Cardinality(mine) + 1
      prev == IF n = 1 THEN st.id ELSE (CHOOSE o \in mine : o.seq = n - 1).id
  IN /\ n <= MaxSeq
     /\ pub' = pub \cup {[Entry(EntryId(st, n, 0), st.rots, st.term, n, prev, st.keeper) EXCEPT !.body = 0]}

\* the stolen or restored term 0 key: a second entry at a seq it already signed, on any
\* term 0 entry one seq below (so a second branch can grow, its prev not the first's)
Equivocate ==
  /\ FaultyK0
  /\ \E o \in KeeperEntries(G), p \in {G} \cup KeeperEntries(G) :
       /\ o.body = 0
       /\ p.seq = o.seq - 1
       /\ ~\E x \in KeeperEntries(G) : x.seq = o.seq /\ x.body = 1
       /\ pub' = pub \cup {[Entry(EntryId(G, o.seq, 1), 0, 0, o.seq, p.id, "K0") EXCEPT !.body = 1]}

Keep(st) == KAppend(st) \/ (st.id = "G" /\ Equivocate)

\* ---------------------------------------------------------------- owner
\* rots of the owner key in force for a new owner start: the newest step held
OwnerRots == Newest(Pub)
OwnerStartsAt(r, t) == {o \in Pub : o.typ = "start" /\ o.owner /\ o.id # "G" /\ RT(o) = <<r, t>>}

OwnerSigns ==
  \E b \in Bases, t \in 1..MaxTerm, vs \in VSets :
    LET r == OwnerRots
        id == "o" \o ToString(<<r, t, b.id, vs>>)
    IN /\ t > b.term
       /\ LexLT(Pos(b), <<r, t, 0>>)
       /\ (OwnerTwice \/ OwnerStartsAt(r, t) = {})
       /\ Cardinality({o \in Pub : o.typ = "start" /\ o.owner /\ o.id # "G"}) < MaxOwner
       /\ ~Has(Pub, id)
       /\ pub' = pub \cup {OwnerStart(id, r, t, b.id, "K" \o id, vs, NoId)}

\* rotation 1 (OW-3, amendments 16, 23): the void position is at or below the newest
\* start at count 0 the owner holds (its tooling's rule), published with an owner
\* start at count 1 on a base at or below that start's base
Rotate ==
  /\ MaxRot > 0
  /\ Newest(Pub) = 0
  /\ LET starts0 == {s \in Pub : s.typ = "start" /\ s.rots = 0}
         top == CHOOSE s \in starts0 : \A u \in starts0 : LexLE(Pos(u), Pos(s))
     IN \E vt \in 0..top.term, vq \in 0..MaxSeq, b \in Bases, vs \in VSets :
          \E t \in (b.term + 1)..MaxTerm :
          LET void == <<vt, vq>>
              rot == Rot("R1", 1, "G", void, "G")
              id == "o" \o ToString(<<1, t, b.id, vs>>)
          IN /\ LexLE(void, <<top.term, top.seq>>)
             /\ IF top.id = "G" THEN TRUE ELSE LexLE(Pos(b), Pos(Lookup(top.prev)))
             /\ pub' = pub \cup {rot, OwnerStart(id, 1, t, b.id, "K" \o id, vs, NoId)}

\* a thief with the retired key O_0 signs an owner start at count 0 after the rotation
\* (amendment 22), anywhere below the void position or above it
StaleSigns ==
  /\ StaleOwner
  /\ Newest(Pub) = 1
  /\ \E b \in Bases, t \in 1..MaxTerm :
       LET id == "o" \o ToString(<<0, t, b.id, Voters>>)
       IN /\ b.rots = 0 /\ t > b.term /\ ~Has(Pub, id)
          /\ pub' = pub \cup {OwnerStart(id, 0, t, b.id, "K" \o id, Voters, NoId)}

\* ---------------------------------------------------------------- voters
\* the candidate makes the quorum start with the votes of W (TK-4, TK-7, FK-0). W is a
\* smallest majority: more votes only add overlap between trailers, so this is the hard
\* case for [17]. an honest
\* voter votes once per term and stores the vote before sending it; with VoteNoStore one
\* vote per voter is lost in a crash before the store, so that voter votes again
QStart(c) ==
  \E b \in Bases, W \in SUBSET Voters :
    LET t == b.term + 1
        ps == StartOf(b)
        vs == VoterSet(ps, Pub)
        id == "q" \o ToString(<<ps.rots, t, c, b.id>>)
        again == {v \in W \ Byz : [v |-> v, t |-> t] \in stored}
    IN /\ t <= MaxTerm
       /\ ChainOk(b, Pub)
       /\ c \in vs /\ W \subseteq vs
       /\ Cardinality(W) = Cardinality(vs) \div 2 + 1
       /\ ~Has(Pub, id)
       /\ (c \in Byz \/ ~\E s \in Pub : s.typ = "start" /\ ~s.owner /\ s.signer = c /\ s.term = t)
       /\ \/ again = {} /\ UNCHANGED lost
          \/ VoteNoStore /\ again # {} /\ again \cap lost = {} /\ lost' = lost \cup again
       /\ stored' = stored \cup {[v |-> v, t |-> t] : v \in W}
       /\ pub' = pub \cup {QuorumStart(id, ps.rots, t, b.id, c, W, "K" \o id, "none")}

\* ---------------------------------------------------------------- the member
Receive == MemberOn /\ ~gen /\ \E o \in pub \ mheld : mheld' = mheld \cup {o} /\ UNCHANGED <<pub, stored, lost, gen>>

SignOne ==
  \/ (\/ \E st \in {s \in Pub : s.typ = "start"} : Keep(st)
      \/ OwnerSigns
      \/ Rotate
      \/ StaleSigns) /\ UNCHANGED <<stored, lost>>
  \/ \E c \in Cands : QStart(c)

Sign == gen /\ SignOne /\ UNCHANGED <<gen, mheld>>

\* nothing more can be signed: the member starts taking objects
Done == gen /\ ~ENABLED SignOne /\ gen' = FALSE /\ stored' = {} /\ lost' = {} /\ UNCHANGED <<pub, mheld>>

Next ==
  \/ Sign
  \/ Done
  \/ Receive

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------- properties
TypeOk == mheld \subseteq pub

\* two different entries at one seq under one term key
Twice(H) == \E a, b \in H : a.typ = "entry" /\ b.typ = "entry" /\ a.signer = b.signer
                            /\ RT(a) = RT(b) /\ a.seq = b.seq /\ a.id # b.id

\* [17] two valid quorum starts at one (rotations, term) need a voter that signed twice:
\* a voter in both trailers (that pair of votes is evidence kind 2)
QuorumStartsIn(H) ==
  LET HH == Held(H) IN
  \A a, b \in ValidStarts(HH) :
    (a.typ = "start" /\ b.typ = "start" /\ ~a.owner /\ ~b.owner /\ RT(a) = RT(b) /\ a.id # b.id)
      => a.votes \cap b.votes # {}
Inv17Pub == QuorumStartsIn(pub)
Inv17Member == QuorumStartsIn(mheld)

\* [17] read at the newest count held (as the dead-term rule of amendment 22 is): the
\* proposed wording for [17]
QuorumStartsNewest(H) ==
  LET HH == Held(H) IN
  \A a, b \in ValidStarts(HH) :
    (a.typ = "start" /\ b.typ = "start" /\ ~a.owner /\ ~b.owner /\ RT(a) = RT(b) /\ a.id # b.id
     /\ a.rots = Newest(HH))
      => a.votes \cap b.votes # {}
Inv17Newest == QuorumStartsNewest(pub) /\ QuorumStartsNewest(mheld)

\* TK-4: with honest voters that store before they send, no voter is in the trailers of
\* two quorum starts at one term (VoteNoStore must break this)
HonestOneQuorum ==
  Byz = {} =>
    \A a, b \in pub : (a.typ = "start" /\ b.typ = "start" /\ ~a.owner /\ ~b.owner /\ a.term = b.term /\ a.id # b.id)
                      => a.votes \cap b.votes = {}

\* [17] two valid owner starts at one (rotations, term) need the owner key to sign twice
\* (OwnerTwice, or the thief with the retired key: StaleOwner)
OwnerStartsIn(H) ==
  LET HH == Held(H) IN
  OwnerTwice \/ StaleOwner \/ \A a, b \in ValidStarts(HH) :
    (a.owner /\ b.owner /\ RT(a) = RT(b) /\ a.id # b.id) => FALSE
Inv17Owner == OwnerStartsIn(pub) /\ OwnerStartsIn(mheld)

\* honest signers publish no two objects at one position under one key (AO-4, TK-4)
NoEquivocation == ~FaultyK0 => ~Twice(pub)

\* FK-1 step 2, FK-4: in the term in force, an entry at or after a seq the term key
\* signed twice is in no state
ForkFree ==
  LET HH == Held(mheld) IN
  ~Frozen(HH) /\ Cardinality(Tops(HH)) = 1 =>
    LET st == CHOOSE s \in Tops(HH) : TRUE
        f == TrueForkAt(st, HH)
    IN f # -1 => \A i \in Range(Resolve(mheld)) :
                   LET o == Get(HH, i) IN ~(o.typ = "entry" /\ RT(o) = RT(st) /\ o.seq >= f)

\* FK-1 step 3: two starts at the top term, neither in the state
DisputeFree ==
  LET HH == Held(mheld) IN
  ~Frozen(HH) /\ Cardinality(Tops(HH)) > 1 => \A s \in Tops(HH) : s.id \notin Range(Resolve(mheld))

\* [16] fence: with one start on top, no entry of its base's term after the base is in the state
Fence ==
  LET HH == Held(mheld) IN
  ~Frozen(HH) /\ Cardinality(Tops(HH)) = 1 =>
    LET st == CHOOSE s \in Tops(HH) : TRUE IN
    st.id # "G" => LET b == Get(HH, st.prev) IN
      \A i \in Range(Resolve(mheld)) :
        LET o == Get(HH, i) IN ~(o.typ = "entry" /\ RT(o) = RT(b) /\ o.seq > b.seq)

Invariants == TypeOk /\ Inv17Pub /\ Inv17Member /\ Inv17Owner /\ NoEquivocation /\ ForkFree
              /\ DisputeFree /\ Fence

\* [3] the state stops extending the last one only on a start, a second entry at a
\* held seq, or an object that makes a held start checkable (a gap filled)
FillsGap(o) == \E h \in Held(mheld') : h.typ = "start" /\ ~ValidStart(h, Held(mheld)) /\ ValidStart(h, Held(mheld'))
SameSeq(o) == o.typ = "entry" /\ \E h \in mheld : h.typ = "entry" /\ RT(h) = RT(o) /\ h.seq = o.seq /\ h.id # o.id
NewObj == CHOOSE o \in mheld' \ mheld : TRUE

StepBack ==
  [][ (mheld' # mheld) =>
        LET o == NewObj IN
        IsPrefix(Resolve(mheld), Resolve(mheld')) \/ o.typ \in {"start", "rot"} \/ SameSeq(o) \/ FillsGap(o)
    ]_vars

\* [3], FK-3: settled entries leave the state only through a valid start (or a rotation
\* that makes one count, or a gap filled); never through a keeper entry
SettledMoves ==
  [][ (mheld' # mheld) =>
        LET o == NewObj IN
        (Range(Settled(mheld)) \subseteq Range(Resolve(mheld')))
          \/ (o.typ = "start" /\ ValidStart(o, Held(mheld'))) \/ o.typ = "rot" \/ FillsGap(o)
    ]_vars

\* ---------------------------------------------------------------- witnesses (each should be violated)
NoTakeover == ~\E q \in ValidStarts(Pub) : ~q.owner /\ q.id # "G"
NoMemberFork == ~Twice(mheld)
NoOwnerRace == ~\E a, b \in ValidStarts(Pub) : a.owner /\ ~b.owner /\ b.id # "G" /\ RT(a) = RT(b)
NoDeadTerm == ~\E q \in Pub : q.typ = "start" /\ ~q.owner /\ q.id # "G" /\ Dead(q, Pub)
NoRotation == Newest(Pub) = 0
NoSettledMove == [][ (mheld' # mheld) => Range(Settled(mheld)) \subseteq Range(Resolve(mheld')) ]_vars
=============================================================================
