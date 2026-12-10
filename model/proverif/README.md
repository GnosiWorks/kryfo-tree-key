# Kryfo Tree Key late member keys model (ProVerif)

A symbolic model of the late member keys of a group moved onto a tree (spec 18 O-5, checks C1 to C5 and the
LateNoAfter property of C10), on two small trees: `base.m.pv` (a late join into a sized first keying) and
`grow.m.pv` (a full tree that grows at once before the late join). `ktk.pvh` holds the primitives, the wraps, the
rekey header, term start, join request, join packet and the `tl` object.

Run: `PV=/path/to/proverif ./run.sh [variant...]` with ProVerif 2.05. Each variant is a cpp build of a template
with the flags listed in run.sh; output goes to out/. Without names it runs every variant but the slow phased
grow runs (about 15 minutes).

Results: every secrecy and authentication query holds for the rules modelled, and every mutant that drops one of
those rules (`mut_*`) fails as it must. No new attack found. Bounded: two small trees, one late member, one rekey
per period, perfect primitives, time as phases. Not modelled: the 14-day drops (C6, C7), the pairwise-only
transport (C8, weakened on purpose: `tp` and `tl` go on the open network and the results hold without it), and
member drops after reading (C9). Replay across two sessions of one late member is argument only.

A bounded symbolic model is not a proof of the protocol. The key reachability half of C10 (tree states, cover
wraps, digests) is the TLA+ model KtkLate in ../tla.
