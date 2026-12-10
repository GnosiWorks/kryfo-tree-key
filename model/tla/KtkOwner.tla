\* SPDX-License-Identifier: AGPL-3.0-only
------------------------------ MODULE KtkOwner ------------------------------
\* the owner line and owner disputes (spec 0.2 4.2, 4.3, section 12 kind 3). the honest
\* old owner rotates (and may sign a second version of its newest rotation, OW-3) or
\* hands over once (owner tooling rules of 4.3); the new owner rotates on its own
\* chain; with Leak, a thief holding the old seed S signs any rotation or transfer on
\* the old chain. once nothing more can be signed, a device takes the published steps
\* in any subset and order, and may drop objects under the keep rule (every published
\* set on the way is a subset of a final one, so no view is lost). the line is
\* KtkRule's. two devices agree or freeze once they share objects: that follows from
\* LineStable and Sticky on one device (merge one object at a time).
EXTENDS KtkRule

CONSTANTS
  Leak,        \* TRUE: the old seed signs too
  MaxAttack,   \* steps the thief signs
  Rank,        \* mutant: a pinned transfer wins over the other steps at its count (4.3 rejects this)
  KeepLine     \* TRUE: a device that drops objects keeps the evidence and the line below it

Devices == {"d1"}
Voids == {<<0, 1>>, <<0, 2>>}
Owners == {"N1", "N2"}
BaseIds == {"G", "b"}

VARIABLES pub, honest, xfered, attacks, gen, held
vars == <<pub, honest, xfered, attacks, gen, held>>

\* ---------------------------------------------------------------- objects
\* an entry id covers every field, so ids carry what differs between versions
RotId(ch, k, pred, v) == "r" \o ToString(<<ch, k, pred, v>>)
XId(ch, k, n, b, pred, v) == "x" \o ToString(<<ch, k, n, b, pred, v>>)
PinOf(xid, k, b) == OwnerStart("p" \o xid, k, 1, b, "Kp" \o xid, {"A"}, xid)
\* a transfer on the control stream (with its pin) and as a descriptor or kind 3 carries it
XPinned(ch, k, n, b, pred, v) ==
  Xfer(XId(ch, k, n, b, pred, v), k, pred, ch, b, v, {PinOf(XId(ch, k, n, b, pred, v), k, b)}, FALSE)
XBare(ch, k, n, b, pred, v) == Xfer(XId(ch, k, n, b, pred, v), k, pred, ch, b, v, {}, TRUE)

\* the line in a held set, with the Rank mutant
RECURSIVE RLineFrom(_, _, _, _, _)
RLineFrom(HH, k, below, ch, acc) ==
  IF k > MaxCount THEN [steps |-> acc, dispute |-> 0] ELSE
  LET steps == {o \in HH : o.typ \in {"rot", "xfer"} /\ o.count = k /\ o.pred \in below /\ o.chain = ch}
      rots  == {o \in steps : o.typ = "rot"}
      xfs   == {o \in steps : o.typ = "xfer" /\ Pinned(o)}
      bares == {o \in steps : o.typ = "xfer" /\ o.bare}
      xids  == {o.id : o \in xfs \cup bares}
  IN IF Rank /\ Cardinality({o.id : o \in xfs}) = 1
     THEN LET x == CHOOSE x \in xfs : TRUE
          IN RLineFrom(HH, k + 1, {x.id}, x.id, Append(acc, [kind |-> "xfer", ids |-> {x.id}, void |-> x.void]))
     ELSE IF xids # {} /\ (rots # {} \/ Cardinality(xids) > 1)
     THEN [steps |-> acc, dispute |-> k]
     ELSE IF xfs # {}
     THEN LET x == CHOOSE x \in xfs : TRUE
          IN RLineFrom(HH, k + 1, {x.id}, x.id, Append(acc, [kind |-> "xfer", ids |-> {x.id}, void |-> x.void]))
     ELSE IF rots # {}
     THEN RLineFrom(HH, k + 1, {o.id : o \in rots}, ch,
                    Append(acc, [kind |-> "rot", ids |-> {o.id : o \in rots}, void |-> LexMax({o.void : o \in rots})]))
     ELSE [steps |-> acc, dispute |-> 0]

L(H) == RLineFrom(Held(H), 1, {"G"}, "G", <<>>)
Fz(H) == L(H).dispute # 0
NewestOf(H) == Len(L(H).steps)
\* the chain in force and the ids of the line's step at count k (k = 0: the genesis)
RECURSIVE ChainAt(_, _)
ChainAt(H, k) == IF k = 0 THEN "G" ELSE LET s == L(H).steps[k] IN IF s.kind = "xfer" THEN CHOOSE i \in s.ids : TRUE ELSE ChainAt(H, k - 1)
IdsAt(H, k) == IF k = 0 THEN {"G"} ELSE L(H).steps[k].ids

Init == pub = {} /\ honest = {} /\ xfered = FALSE /\ attacks = 0 /\ gen = TRUE
        /\ held = [d \in Devices |-> {}]

\* ---------------------------------------------------------------- honest owners
\* the honest owner of the chain in force signs the next rotation, or a second version
\* of its newest rotation (only before any start pins one; the toy does not read pins)
HonestRot ==
  LET n == NewestOf(honest) IN
  \E v \in Voids, k \in {n, n + 1} :
    /\ 1 <= k /\ k <= MaxCount
    /\ k = n => L(honest).steps[n].kind = "rot"
    /\ LET ch == ChainAt(honest, k - 1)
           pred == CHOOSE i \in IdsAt(honest, k - 1) : TRUE
           o == Rot(RotId(ch, k, pred, v), k, pred, v, ch)
       IN /\ o \notin honest
          /\ honest' = honest \cup {o} /\ pub' = pub \cup {o}
    /\ UNCHANGED <<xfered, attacks>>

\* the old owner hands over once, at the count after its newest step, never at a count
\* it rotated; it publishes the transfer with its pin, and descriptors carry it bare
HonestXfer ==
  /\ ~xfered
  /\ LET n == NewestOf(honest) + 1 IN
     /\ n <= MaxCount /\ n <= 63
     /\ ChainAt(honest, n - 1) = "G"
     /\ LET pred == CHOOSE i \in IdsAt(honest, n - 1) : TRUE
            xp == XPinned("G", n, "N1", "G", pred, <<0, 1>>)
            xb == XBare("G", n, "N1", "G", pred, <<0, 1>>)
        IN /\ honest' = honest \cup {xp}
           /\ pub' = pub \cup {xp, xb}
  /\ xfered' = TRUE
  /\ UNCHANGED attacks

\* ---------------------------------------------------------------- the thief with the old seed
Attack ==
  /\ Leak /\ attacks < MaxAttack
  /\ \E k \in 1..MaxCount, pred \in {"G"} \cup {o.id : o \in pub}, v \in Voids, n \in Owners, b \in BaseIds :
       LET pk == IF pred = "G" THEN 0 ELSE (CHOOSE o \in pub : o.id = pred).count
           okpred == pk = k - 1 /\ IF pred = "G" THEN TRUE ELSE (CHOOSE o \in pub : o.id = pred).chain = "G"
       IN /\ okpred
          /\ \/ pub' = pub \cup {Rot(RotId("G", k, pred, v), k, pred, v, "G")}
             \/ k <= 63 /\ pub' = pub \cup {XPinned("G", k, n, b, pred, v)}
             \/ k <= 63 /\ pub' = pub \cup {XBare("G", k, n, b, pred, v)}
          /\ pub' # pub
  /\ attacks' = attacks + 1
  /\ UNCHANGED <<honest, xfered>>

\* ---------------------------------------------------------------- devices
Receive(d) == ~gen /\ \E o \in pub \ held[d] : held' = [held EXCEPT ![d] = held[d] \cup {o}]

\* the keep rule of 4.3: a frozen device keeps the two steps of its evidence (KeepLine:
\* and the line below them, which the evidence is checked against, section 12)
Protected(H) ==
  IF ~Fz(H) THEN {} ELSE
  LET k == L(H).dispute
      below == UNION {IdsAt(H, j) : j \in 0..(k - 1)}
      at == {o \in Held(H) : o.typ \in {"rot", "xfer"} /\ o.count = k /\ o.pred \in IdsAt(H, k - 1)
                             /\ o.chain = ChainAt(H, k - 1)}
  IN {o.id : o \in at} \cup (IF KeepLine THEN below ELSE {})

Drop(d) == ~gen /\ \E o \in held[d] :
  /\ o.id \notin Protected(held[d])
  /\ held' = [held EXCEPT ![d] = held[d] \ {o}]

SignOne == HonestRot \/ HonestXfer \/ Attack
Done == gen /\ ~ENABLED SignOne /\ gen' = FALSE /\ UNCHANGED <<pub, honest, xfered, attacks, held>>

Next ==
  \/ gen /\ SignOne /\ UNCHANGED <<gen, held>>
  \/ Done
  \/ \E d \in Devices : (Receive(d) \/ Drop(d)) /\ UNCHANGED <<pub, honest, xfered, attacks, gen>>

\* ---------------------------------------------------------------- properties
\* no theft, no dispute: an honest owner's rotations, versions and one hand-over never freeze
HonestNoFreeze == ~Leak => (~Fz(pub) /\ \A d \in Devices : ~Fz(held[d]))

\* any two steps at one count on the line, at least one a transfer, freeze (4.3 case 3)
AnyTwoFreeze ==
  \A d \in Devices : \A a, b \in held[d] :
    LET H == held[d] IN
    (/\ a.typ = "xfer" /\ b.typ \in {"rot", "xfer"} /\ a.id # b.id /\ a.count = b.count
     /\ a.count - 1 <= NewestOf(H)
     /\ a.pred \in IdsAt(H, a.count - 1) /\ b.pred \in IdsAt(H, a.count - 1)
     /\ a.chain = ChainAt(H, a.count - 1) /\ b.chain = ChainAt(H, a.count - 1)
     /\ (a.bare \/ Pinned(a)) /\ (b.typ = "rot" \/ b.bare \/ Pinned(b)))
    => Fz(H)

LinesAgree(H1, H2) ==
  LET a == L(H1).steps  b == L(H2).steps IN
  \A k \in 1..Min({Len(a), Len(b)}) : a[k].kind = b[k].kind /\ (a[k].kind = "xfer" => a[k].ids = b[k].ids)

\* the thief's steps never count at a count the honest owners signed, given everything
HonestIds == {o.id : o \in honest}
NoTakeback ==
  Fz(pub) \/ \A k \in 1..Min({NewestOf(pub), NewestOf(honest)}) :
    L(pub).steps[k].kind = L(honest).steps[k].kind
    /\ (L(pub).steps[k].kind = "xfer" => L(pub).steps[k].ids = L(honest).steps[k].ids)

\* a frozen community has no start in force
FrozenState == \A d \in Devices : Fz(held[d]) => Resolve(held[d]) = <<"G">>

Invariants == HonestNoFreeze /\ AnyTwoFreeze /\ NoTakeback /\ FrozenState

\* frozen for good: taking or dropping objects never unfreezes (4.3)
Sticky == [][\A d \in Devices : Fz(held[d]) => Fz(held'[d])]_vars

\* no fork of the owner line: a new object either keeps every step the line had, or freezes
LineStable == [][\A d \in Devices : held[d] \subseteq held'[d] => (LinesAgree(held[d], held'[d]) \/ Fz(held'[d]))]_vars

\* witnesses (each should be violated)
NoFreezeSeen == \A d \in Devices : ~Fz(held[d])
NoHandover == ~xfered
=============================================================================
