\* SPDX-License-Identifier: AGPL-3.0-only
------------------------------ MODULE KtkFloor ------------------------------
\* the keeper's floor (spec 5.6, amendment 30) and persist before publish (AO-4),
\* as the C ABI runs them (KEEPER-LOOP.md, ABI 2): prepare from the stored floor,
\* the app stores the new floor with a compare and swap, the app reads the stored
\* floor and the library signs only at it, the app stores the output (keeper blob and
\* object in one ktk_out transaction), then publishes from ktk_out. a crash can come
\* between any two steps and loses everything not stored. the clock can be wrong
\* and jump back. Tasks > 1 lets two signing tasks of one cid run at once.
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
  MaxP,          \* periods 0..MaxP
  MaxSeq,        \* entries 1..MaxSeq
  Tasks,         \* signing tasks of one cid that may run at once
  Bodies,        \* caller draws: two signatures at one seq can differ in body
  FloorVolatile, \* mutant: the floor is raised in memory only
  PublishEarly,  \* mutant: an object is published before it is stored
  MaxCrash,
  CommitChecks   \* TRUE: the ktk_out commit checks the floor and blob it read are still the
                 \* stored ones (KtkCycle.step in the Kryfo app); FALSE: only the seq
VARIABLES
  dfloor,   \* stored floor
  dseq,     \* stored keeper blob: the next seq
  dout,     \* stored ktk_out: signed objects
  mfloor,   \* the floor in memory (used only by the FloorVolatile mutant)
  task,     \* per task: phase and what it holds in memory
  pubd,     \* published objects
  hist,     \* every signature, in order (ghost)
  shist,    \* every stored object, in store order (ghost)
  crashes

vars == <<dfloor, dseq, dout, mfloor, task, pubd, hist, shist, crashes>>

Periods == 0..MaxP
Idle == [ph |-> "idle", given |-> 0, to |-> 0, read |-> 0, obj |-> [seq |-> 0, p |-> 0, body |-> 0]]

Init ==
  /\ dfloor = 0 /\ dseq = 1 /\ dout = {} /\ mfloor = 0
  /\ task = [t \in Tasks |-> Idle]
  /\ pubd = {} /\ hist = <<>> /\ shist = <<>> /\ crashes = 0

Floor == IF FloorVolatile THEN mfloor ELSE dfloor

\* ktk_keeper_prepare(floor, period): 20 below the floor, else (floor given, floor to store).
\* the clock is any period: a wrong clock is allowed
Prepare(t) ==
  /\ task[t].ph = "idle"
  /\ \E p \in Periods :
       /\ p >= Floor
       /\ task' = [task EXCEPT ![t] = [Idle EXCEPT !.ph = "prepared", !.given = Floor, !.to = p]]
  /\ UNCHANGED <<dfloor, dseq, dout, mfloor, pubd, hist, shist, crashes>>

\* the app's write: only where the floor is still the one given
StoreFloor(t) ==
  /\ task[t].ph = "prepared"
  /\ IF Floor = task[t].given
     THEN /\ IF FloorVolatile THEN mfloor' = task[t].to /\ UNCHANGED dfloor
                              ELSE dfloor' = task[t].to /\ mfloor' = task[t].to
          /\ task' = [task EXCEPT ![t].ph = "stored"]
     ELSE /\ task' = [task EXCEPT ![t] = Idle]     \* the swap fails: reserve again
          /\ UNCHANGED <<dfloor, mfloor>>
  /\ UNCHANGED <<dseq, dout, pubd, hist, shist, crashes>>

\* the app reads its stored floor to pass it to the signing call
ReadFloor(t) ==
  /\ task[t].ph = "stored"
  /\ task' = [task EXCEPT ![t].ph = "read", ![t].read = Floor]
  /\ UNCHANGED <<dfloor, dseq, dout, mfloor, pubd, hist, shist, crashes>>

\* the library signs only when the period equals the floor passed (20 below, 92 above);
\* the entry takes the next seq from the keeper blob as stored
Sign(t) ==
  /\ task[t].ph = "read"
  /\ dseq <= MaxSeq
  /\ IF task[t].to = task[t].read
     THEN \E b \in Bodies :
            LET o == [seq |-> dseq, p |-> task[t].to, body |-> b] IN
            /\ task' = [task EXCEPT ![t].ph = "signed", ![t].obj = o]
            /\ hist' = Append(hist, o)
     ELSE task' = [task EXCEPT ![t] = Idle] /\ UNCHANGED hist
  /\ UNCHANGED <<dfloor, dseq, dout, mfloor, pubd, shist, crashes>>

\* one ktk_out transaction: the keeper blob (next seq) and the object; the write checks the
\* blob it read is still the stored one, so two tasks never store two objects at one seq
StoreOut(t) ==
  /\ task[t].ph = "signed"
  /\ IF task[t].obj.seq = dseq /\ (CommitChecks => Floor = task[t].read)
     THEN dout' = dout \cup {task[t].obj} /\ dseq' = dseq + 1 /\ shist' = Append(shist, task[t].obj)
     ELSE UNCHANGED <<dout, dseq, shist>>
  /\ task' = [task EXCEPT ![t] = Idle]
  /\ UNCHANGED <<dfloor, mfloor, pubd, hist, crashes>>

Publish ==
  /\ \E o \in dout \cup (IF PublishEarly THEN {task[t].obj : t \in {u \in Tasks : task[u].ph = "signed"}} ELSE {}) :
       pubd' = pubd \cup {o}
  /\ UNCHANGED <<dfloor, dseq, dout, mfloor, task, hist, shist, crashes>>

\* everything in memory is lost; the stored floor, blob and ktk_out stay
Crash ==
  /\ crashes < MaxCrash
  /\ crashes' = crashes + 1
  /\ task' = [t \in Tasks |-> Idle]
  /\ mfloor' = dfloor
  /\ UNCHANGED <<dfloor, dseq, dout, pubd, hist, shist>>

Next ==
  \/ \E t \in Tasks : Prepare(t) \/ StoreFloor(t) \/ ReadFloor(t) \/ Sign(t) \/ StoreOut(t)
  \/ Publish
  \/ Crash

Spec == Init /\ [][Next]_vars

\* 5.6: never a lower period than one signed before, published or not
FloorMono == \A i, j \in DOMAIN hist : i < j => hist[i].p <= hist[j].p

\* 5.6 for what can leave the device: stored objects never go to a lower period
StoredMono == \A i, j \in DOMAIN shist : i < j => shist[i].p <= shist[j].p

\* AO-4: no two different published objects at one seq
OnePerSeq == \A a, b \in pubd : a.seq = b.seq => a = b

\* members' period never goes back along the chain: published entries by seq
PubMono == \A a, b \in pubd : a.seq < b.seq => a.p <= b.p

\* witnesses (each should be violated): a crash after a signature lost the output, then
\* the same seq signed again; two signatures at one seq
NoResign == ~\E i, j \in DOMAIN hist : i < j /\ hist[i].seq = hist[j].seq
NoCrashAfterStore == crashes = 0 \/ dfloor = 0
=============================================================================
