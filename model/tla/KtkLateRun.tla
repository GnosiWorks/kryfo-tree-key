\* SPDX-License-Identifier: AGPL-3.0-only
------------------------------ MODULE KtkLateRun ------------------------------
\* KtkLate (unchanged) with a state constraint for the bigger runs. with C1 "on" a late person that is
\* dropped ("gone") never joins, and one that expired ("norm") later joins exactly as JoinRekey does (no
\* list, same tree, same handed keys): every state after either is, in all variables but lt, a state
\* reachable with that person still "out", where the same invariants are checked. so those states are
\* checked but not expanded. not for C1 mutants or the late witnesses.
EXTENDS KtkLate
LatePrune == \A L \in LP : lt[L].st \notin {"gone", "norm"}
=============================================================================
