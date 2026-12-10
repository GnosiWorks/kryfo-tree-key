# Kryfo Tree Key chain model (TLA+)

A model of the parts of spec 0.2 that decide who writes the chain, which start counts, when a
community freezes, what a repair rekey gives to whom, and what a keeper may sign after a crash.
It is checked with TLC at small bounds. A bounded check is not a proof: it shows that no
counterexample exists up to the bounds listed below, nothing more. The key secrecy parts (removal,
repair, rebuild, pooling, grow) are meant to get a separate model by an outside group;
`KtkRepair` here is a small symbolic check of the repair wraps, not that model.

Tool: TLC from tla2tools.jar, TLA+ tools v1.7.4 (github.com/tlaplus/tlaplus release v1.7.4),
sha1 `bee4a54f3ee3d4afc347c3240ec2d9e93b075104` (matches the release page),
sha256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`. Java 21.

Run one config: `./run.sh <Module>.tla <Config>.cfg` (state files go to a temporary folder that is
removed after the run; `TLC_TMP` picks where, `TLC_WORKERS` the worker count). Safety only: every
check is an invariant or an action property, no liveness.

Numbers in brackets are invariant numbers of the simulator (crates/kryfo-ktk-sim).

## Modules

| module | what it is |
| :- | :- |
| KtkRule.tla | the chain rule as pure operators over a held set: owner line (4.3), FK-0 validity, rank at one term (Amendment 17), dead terms at the newest count (Amendments 20, 22), lost report void (Amendment 21), FK-1 resolve, the settled line (5.3). A port of model/chain_toy.py |
| KtkRuleSets.tla | the toy's named sets (dead term, void, newest count, owner base, transfer, Amendment 17 case 2, small fork) with the toy's answers |
| KtkChain.tla | signers make objects under their rules (keepers, owner, quorums, an optional stolen term key, double voters, a lost vote, rotation 1 and a thief with the retired owner key); a member takes them in any subset and order |
| KtkOwner.tla | the owner line and owner disputes: honest rotations, versions, one hand-over with its pin and bare copies, the new owner's rotations, a thief with the old seed; a device takes and drops steps |
| KtkFloor.tla | the keeper's floor (5.6) and persist before publish (AO-4) as the C ABI and the binding run them: prepare, compare and swap store, read, sign at the stored floor, ktk_out commit, publish; a crash between any two steps; any clock |
| KtkRepair.tla | the repair rekey (FK-5 to FK-7, 8.2, decisions S3 and S4) on a 4 leaf tree, symbolic keys and wraps, every scenario of two voided branches of up to two path rekeys |

## Properties in plain words

| module | property | plain words |
| :- | :- | :- |
| KtkRuleSets | ToyAgrees, Case2Prefix, SmallFork | the TLA+ rule gives the same start in force as chain_toy.py on all 38 named sets, and the same state on the two fixed sets |
| KtkChain | Inv17Pub, Inv17Member [17] | two valid quorum starts at one (rotations, term), in everything published or in any view a member holds, always have a voter in both trailers (that voter signed twice: evidence kind 2) |
| KtkChain | Inv17Newest | [17] read only at the newest count held (the wording proposed for finding F4) |
| KtkChain | Inv17Owner [17] | two valid owner starts at one (rotations, term) only exist if the owner key signed twice |
| KtkChain | NoEquivocation | an honest term key (AO-4) never has two entries at one seq |
| KtkChain | HonestOneQuorum | TK-4: honest voters that store their vote before sending it are never in the trailers of two quorum starts at one term |
| KtkChain | ForkFree [11] | in the term in force, nothing at or after a seq the term key signed twice is in a member's state (FK-1 step 2, FK-4) |
| KtkChain | DisputeFree | two starts at the top term: neither is in the state (FK-1 step 3) |
| KtkChain | Fence [16] | with one start on top, no entry of its base's term after the base is in the state (TK-8) |
| KtkChain | StepBack [3] | a member's state stops extending the last one only when the new object is a start, a rotation, a second entry at a held seq, or something that makes a held start checkable |
| KtkChain | SettledMoves [3], FK-3 | settled entries leave the state only through a valid start, a rotation or a filled gap, never through a keeper entry |
| KtkOwner | HonestNoFreeze | with no stolen seed, rotations, versions of a rotation, one hand-over (pinned and bare copies) and the new owner's rotations never freeze |
| KtkOwner | AnyTwoFreeze | a device that holds two different steps at one count on its line, one of them a transfer (pinned or bare), is frozen |
| KtkOwner | LineStable | a new object either keeps every step of the device's owner line or freezes the device: no device ever swaps one owner for another. With Sticky this gives: two devices agree on the owner line or freeze once they share objects |
| KtkOwner | Sticky | frozen for good: taking objects, and dropping objects under the keep rule, never unfreezes |
| KtkOwner | NoTakeback | with everything published, a thief with the old seed never makes its step count at a count the honest owners signed |
| KtkOwner | FrozenState | a frozen device has no start in force (state = genesis) |
| KtkFloor | FloorMono | no signature at a lower period than an earlier one, stored or not (5.6 as written) |
| KtkFloor | StoredMono | no object stored to ktk_out at a lower period than an earlier stored one |
| KtkFloor | OnePerSeq | never two different published objects at one seq |
| KtkFloor | PubMono | published entries never go to a lower period along the chain |
| KtkRepair | NoReadmit [5], [19] | nobody shut out by the repair, no newcomer of a voided branch, nobody removed before the base, and nobody whose removal is decided at or below the base opens any fresh key of the repair, from every key it held and every wrap ever published |
| KtkRepair | NoLaterKey [5] | the plain case: a member removed by a path rekey in a voided branch opens no key that branch made at or after its removal, from everything it ever held and every wrap ever published |
| KtkRepair | MembersOpen [19] | every member after the repair reaches the new root from the keys of any one tree it was in (base or any branch state), with the repair's wraps alone |

## What was checked, and at which bounds

Results (states = distinct states).

| config | bounds | result |
| :- | :- | :- |
| KtkRuleSets.cfg | 38 named sets + 2 fixed sets, MaxCount 3 | pass |
| KtkChain.cfg | voters A, B, C; candidates A, B; terms to 2; 1 entry per term key; 1 owner start; honest signers; quorum trailers are smallest majorities | pass, 59,150 states, depth 16, 49 s |
| KtkChain_faulty.cfg | the same with the term 0 key signing twice, voter B ignoring TK-4, the owner signing 2 starts (2 owner starts allowed) | not finished (stopped at 2.4 M states, no violation): not a pass |
| KtkChain_faulty_pub.cfg | the same over the published set only | not finished (stopped at 1.3 M states, no violation): not a pass |
| KtkChain_vsets.cfg | voter D, owner voter sets ABC or {D}, candidates A, B, D, no rotation, with [17] | pass, 123,488 states, depth 20, 3 min |
| KtkChain_fork2.cfg | the term 0 key signs twice and grows a second branch; one term, 2 entries per term key | pass, 313,445 states, depth 22, 7 min 48 s |
| KtkChain_rot.cfg | rotation 1 (void position by the tooling rule, with its count 1 start), owner voter sets ABC or {D}, candidates A, B, D, [17] read at the newest count | not finished (stopped near 1 M states, no violation): not a pass |
| KtkChain_rot_pub.cfg | the same over the published set only | not finished in 8 min: not a pass |
| KtkOwner_honest.cfg | MaxCount 3, no thief | pass, 842 states, depth 14 |
| KtkOwner.cfg | MaxCount 2, thief signs 2 steps (any count, rotation, pinned or bare transfer, 2 new owners, 2 bases) | pass, 383,007 states, depth 14, 2 min |
| KtkFloor.cfg | 1 task, periods 0..3, 3 seqs, 2 bodies, 2 crashes, binding commit check | pass, 897,449 states, depth 32 |
| KtkFloor_lib.cfg | the same without the commit check | pass, 897,449 states |
| KtkFloor_twotasks.cfg | 2 tasks, periods 0..2, 2 seqs, 1 crash, commit check | StoredMono, OnePerSeq, PubMono pass, 17,401,125 states, depth 48, 2 min 42 s |
| KtkRepair.cfg | 4 leaves, 2 voided branches of up to 2 path rekeys each (removals, joins), every pending choice, keeper names pending removals | pass, 1,212 scenarios, 1 min 44 s |
| KtkRepair_allversions.cfg | the same with S4 option (b) | pass, 1,212 scenarios |
| KtkChain_rot_small.cfg | rotation 1, owner voter sets ABC or {D}, candidates A, B, D, terms to 2, no keeper entries, published set only; [17] read at the newest count (Amendment 40) | pass, 6,259 states, depth 7 |
| KtkChain_rot_small_members.cfg | the same with member views (ForkFree, DisputeFree, Fence too) | pass, 90,625 states, depth 13, 31 s |
| KtkChain_rot_pub.cfg | as above with 1 entry per term key | not finished in 20 min: 1,161,893 states, depth 11, no violation; not a pass |

## Configs that must fail (the checks are not empty)

| config | what it changes | fails |
| :- | :- | :- |
| KtkRuleSets with Variant "outranked-base" or "every-count" | the toy's rejected draft rules | ToyAgrees |
| KtkOwner_mut_rank.cfg | a pinned transfer wins over the other steps at its count | NoTakeback, LineStable |
| KtkOwner_mut_keep.cfg | a frozen device keeps only the two evidence steps, not the line below | Sticky |
| KtkOwner_wit.cfg | witness: a device freezes | NoFreezeSeen |
| KtkFloor_mut_volatile.cfg | the floor raised in memory only | FloorMono |
| KtkFloor_mut_early.cfg | an object published before the ktk_out store | OnePerSeq |
| KtkFloor_wit.cfg | witness: an output lost in a crash, the seq signed again | NoResign |
| KtkFloor_twotasks_nocheck.cfg | two tasks, no commit check | StoredMono (finding F2) |
| KtkFloor_twotasks_signed.cfg | two tasks, commit check | FloorMono (finding F2) |
| KtkRepair_mut_hot.cfg | repair wraps under held versions on a shut out path too | NoReadmit |
| KtkRepair_restatedonly.cfg | the repair shuts out only restated removals (FK-6 as written) | NoReadmit (finding F1) |
| KtkRepair_wit.cfg | witness: a removal in one branch only | NoSplitRemoval |
| KtkChain_mut_novote.cfg | a vote sent and lost in a crash before its store | HonestOneQuorum |
| KtkChain_rot17.cfg | the rotation config with [17] | Inv17Pub (finding F4) |
| KtkChain_rot17_small.cfg | KtkChain_rot_small with [17] at every count | Inv17Pub (the same trace, 3,777 states) |
| KtkChain_wit_*.cfg | witnesses: takeover, member fork, owner and quorum race, dead term, settled line moved | NoTakeover, NoMemberFork, NoOwnerRace, NoDeadTerm, NoSettledMove |
| KtkChain_mut_fork.cfg | resolve ignores a second entry at one seq (Variant "no-fork-stop") | ForkFree |
| KtkRepair_mut_old.cfg | a path rekey also wraps under the old key of its child on the path | NoLaterKey |

## Findings

F1 to F4 in short: F1 the repair
re-admits a removal decided at or below the base whose rekey was only in a voided branch, when it
shuts out restated removals only; F2 the floor alone does not order periods across two signing tasks
of one cid (the binding's commit check does); F3 the dispute keep rule should keep the owner line
below the evidence; F4 after a rotation, two quorum starts at an old count can both be valid with no
shared voter (invariant 17 as worded).

Gaps in the checks themselves: Variant "any-term" breaks nothing here (the generator only makes quorum
starts one term above their base, and the named sets do not catch it); the toy's "walk-lower" variant and
its S8 check (voters the owner replaced never win) are not ported; no mutant breaks StepBack or
SettledMoves (their allowed reasons are broad, any start counts as one).

## Not covered

The F4 grow and its renumbering, the F2 ban set with lifts and the FK-5 restate order, the line
dispute of 10.7 (two claims for one pseudonym line), digests and the 9.4 cover and pooling,
rebuilds, the history links, ticks, relays (RL-1 to RL-7) as separate parties, liveness (takeover
completes, joins answered), TK-3 (silence) and TK-5 (the base rule) as voter-local rules, and the
key secrecy model.

## Round 2

| module | what it is |
| :- | :- |
| KtkRepairTick.tla | KtkRepair with periods and the 2^15 path step cap (scaled): voided entries at periods, the repair's period by rule, members stepping |
| KtkBan.tla | the ban set with lifts across a void: requests at or below the base, two voided branches, the FK-5 order (port of days.py restate_order, V52), pending removals, what a shut out device sends again |
| KtkGrow.tla | the grow rekey, history off, public or private: renumbering, path rekeys, public joins under the two 8.2 rules, ticks, digests; members behind replayed as MemberPath |

| config | result |
| :- | :- |
| KtkRepairTick.cfg (Cap 2, periods 0..1, period rule "max") | pass (NoReadmitT, KeeperPeriodOK, MembersOpenT, StepOK), 18,804 scenarios, 17 min |
| KtkRepairTick_restatedonly / _stamp / _fixed | NoReadmitT (F1) / MembersOpenT (F5) / StepOK fail, as they must |
| KtkBan.cfg | pass (V52OK, SetIsFold, BannedOut, NoRejoinRoll, NoRejoinNewcomer, InnocentBack), 253,038 scenarios, 6 min 40 s |
| KtkBan_liftedpending / _reaskjoin / _rollkey / _newcomerrefused / _nodoor | fail: F6, F7, F7, F8, F8 |
| KtkBan_wit_* | each reached |
| KtkGrow.cfg / _private.cfg / _d3.cfg | pass: 354,726 / 235,542 / 309,531 states |
| KtkGrow_noleftedge / _noperiod / _stale | JoinerNoOld / JoinerNoOld / MembersDigest fail, as they must |
| KtkGrow_wit_* | each reached |

## Late member keys

| module | what it is |
| :- | :- |
| KtkLate.tla | a copy of KtkGrow with the groups move's late member keys (spec 18 O-5, C1 to C3): the cut as Init, an outstanding late set, late joins with a list of past roots, the live-root check failing closed |

| config | result |
| :- | :- |
| KtkLate_off / _offpriv | 354,726 / 235,542 states (equal to KtkGrow / _private) |
| KtkLate_private / KtkLate / _d36 | pass (LateNoAfter, LateOpensAll, JoinerNoOldL, NoLaterKey, MembersReplay, MembersDigest, RenumberOK): 3,431,956 / 4,798,368 / 433,531 distinct states |
| KtkLate_sized5 | pass, 222,633 distinct states |
| KtkLate_sized6 | stopped unfinished at 2.1 M states: not a pass |
| KtkLate_mut_c2 / _mut_c2live / _mut_c1drop / _mut_c1keyed | LateNoKeyAfter / LateNoLiveRoot / LateNoKeyAfter / LateNoKeyAfter fail, as they must |
| KtkLate_wit_* | each reached |
| KtkLate_sized.cfg, KtkLate_d3.cfg (7 steps) | not finished (stopped at about 0.7 M states): not a pass |
