package relaycheck

import (
	"bytes"
	"slices"
)

// StartStatus is what a relay does with a held term start; door answers under its write key are taken
// only while it is in force (Amendment 25)
type StartStatus int

const (
	// does not count: not valid, voided, outranked, of an older term than a valid start held, or in
	// dispute
	StartRefused StartStatus = iota
	// on a dead term while its rotation count is the newest held: a rotation can revive it, so the start
	// and its term's objects are kept and served, but not acted on (6.1, Amendment 22)
	StartKept
	// the start of the term in force
	StartInForce
)

func (s StartStatus) String() string {
	return [...]string{"refused", "kept", "in force"}[s]
}

// ObjectStatus is what the judgement says of a held entry
type ObjectStatus int

const (
	// nothing checks it yet: its prev, base or signer is not held, or it fails where it sits
	Unchecked ObjectStatus = iota
	// signed by the term key of a valid start at its term but not on a valid chain: a fork twin, an entry
	// after a fork or of an outranked term. kept and served as evidence (RL-4, RL-7)
	Signed
	// valid only once a rotation revives a dead term (6.1): kept, not counted
	Kept
	// valid on a valid chain back to the genesis
	Valid
)

func (s ObjectStatus) String() string {
	return [...]string{"unchecked", "signed", "kept", "valid"}[s]
}

// Judgement is the state of a held set (FK-1) and what the relay does with each object in it
type Judgement struct {
	Genesis [32]byte
	// entry ids from the genesis to the head
	Path    [][32]byte
	Head    [32]byte
	HeadPos Pos
	// the term start in force; none before the first term or while the newest term is disputed
	TermStart *[32]byte
	TermKey   *[32]byte
	// entries at or below this are settled (5.3): the base of the newest unique start
	Settled *[32]byte
	// the term key signed two entries at this seq of the newest term
	ForkAt *uint64
	// two or more valid starts of the counting kind at the newest (rotations, term)
	Disputed bool
	Dispute  [][32]byte
	// an entry of a type below 0x80 this version does not know sits on the chain
	UpdateNeeded bool
	// held objects more than 3 hours after the caller's clock (5.6)
	HeldAhead int
	// an owner dispute (4.3): no term start counts, at any count; path and head are the genesis
	Frozen bool
	// the two owner steps of the dispute, as fork evidence kind 3 (12); empty unless frozen
	OwnerEvidence []byte
	// the steps at the frozen count a relay keeps and serves: the dispute, then the lowest ids, four in all
	// as the core keeps them (4.3, RL-7); any further step there is held only within the pending budget
	FrozenSteps [][32]byte
	// held starts whose base is not held and transfers whose base head is not held, in arrival order: kept
	// pending within PendingCap ids and PendingBytes, judged when the base arrives (6.1, 4.3)
	Pending      [][32]byte
	PendingBytes int
	// newest rotation count held
	Rotations uint16
	Starts    map[[32]byte]StartStatus
	Objects   map[[32]byte]ObjectStatus

	c *Chain
	o *owners
	// the caller's clock plus D: objects after it are held (5.6)
	limit    uint64
	ev       *eval
	termKeys map[uint64][][32]byte
	// the start that names each term key, index for index
	termStarts map[uint64][][32]byte
	writes     map[[32]byte]StartStatus
	// keys of the voter lists and keepers of valid starts, by term start
	keeperCapable map[[32]byte][][32]byte
}

// Judge computes the state of the held set at the caller's corrected clock and the relay's verdict on
// each start and entry. It is none until a valid genesis for the community is held
func (c *Chain) Judge(now uint64) *Judgement {
	limit := now + clockAhead
	if limit < now {
		limit = ^uint64(0)
	}
	ahead := func(e *Entry) bool { return e.Header.Time > limit }
	gid, g, ok := c.findGenesis()
	if !ok {
		return nil
	}
	sigs := map[string]bool{}
	ev, o := c.resolve(gid, g, ahead, sigs, true)
	j := &Judgement{Genesis: gid, Rotations: o.newest, c: c, o: o, ev: ev, limit: limit, Starts: map[[32]byte]StartStatus{},
		Objects: map[[32]byte]ObjectStatus{}, termKeys: map[uint64][][32]byte{}, termStarts: map[uint64][][32]byte{}, writes: map[[32]byte]StartStatus{},
		keeperCapable: map[[32]byte][][32]byte{}}
	for _, id := range c.order {
		if ahead(c.entries[id][0]) {
			j.HeldAhead++
		}
		if c.waits(c.entries[id][0]) {
			j.Pending = append(j.Pending, id)
			for _, e := range c.entries[id] {
				j.PendingBytes += len(e.Wire)
			}
		}
	}
	j.finish(ahead)
	if o.frozen != nil {
		// an owner dispute: no term start counts, at any count, and the chain is the genesis alone
		j.Frozen = true
		j.Path, j.Head, j.HeadPos = [][32]byte{gid}, gid, Pos{}
		j.TermStart, j.TermKey, j.Settled, j.ForkAt = nil, nil, nil, nil
		j.Disputed, j.Dispute = false, nil
		j.OwnerEvidence = evidenceBytes(EvidenceSteps, c.cid, o.disputeWires[0], o.disputeWires[1])
		j.FrozenSteps = o.frozenSteps
	}
	// what a rotation would revive: valid with the dead-term test off, not valid with it on
	rev, _ := c.resolve(gid, g, ahead, sigs, false)
	for _, id := range c.order {
		e := c.entries[id][0]
		_, valid := ev.nodes[id]
		_, revived := rev.nodes[id]
		switch {
		case valid:
			j.Objects[id] = Valid
		case revived:
			j.Objects[id] = Kept
		case j.signedInTerm(id, e):
			j.Objects[id] = Signed
		default:
			j.Objects[id] = Unchecked
		}
		if e.Type() != TypeTermStart || e.Pos().Seq != 0 {
			continue
		}
		st := StartRefused
		switch {
		case j.TermStart != nil && *j.TermStart == id:
			st = StartInForce
		case !valid && revived && e.Pos().Rotations >= o.newest:
			st = StartKept
		}
		j.Starts[id] = st
		// copies of one id share the body, so one write key
		if s, err := ParseStartBody(e.Body); err == nil {
			j.writes[s.WriteKey] = max(j.writes[s.WriteKey], st)
		}
	}
	for id, n := range ev.nodes {
		if n.start == id {
			list := ev.lists[n.listOf]
			ks := [][32]byte{n.keeperAdmin}
			for _, i := range n.inSet {
				if i < len(list) {
					ks = append(ks, list[i])
				}
			}
			j.keeperCapable[id] = ks
		}
	}
	return j
}

// signedInTerm: an entry above seq 0 whose signature verifies under the term key of a valid start at its
// (rotations, term) that its kid names
func (j *Judgement) signedInTerm(id [32]byte, e *Entry) bool {
	h := &e.Header
	if h.Pos.Seq == 0 || h.Type == TypeGenesis || h.Type == TypeRotation {
		return false
	}
	for _, k := range j.termKeys[h.Pos.rt()] {
		if Kid(k[:]) != h.Signer {
			continue
		}
		for _, cp := range j.c.entries[id] {
			if j.ev.sigOK(id, cp, k) {
				return true
			}
		}
	}
	return false
}

func (j *Judgement) finish(ahead func(*Entry) bool) {
	ev, c := j.ev, j.c
	gid := j.Genesis
	var starts [][32]byte
	for id, n := range ev.nodes {
		if n.start == id {
			starts = append(starts, id)
			j.termKeys[n.pos.rt()] = append(j.termKeys[n.pos.rt()], n.termKey)
			j.termStarts[n.pos.rt()] = append(j.termStarts[n.pos.rt()], id)
		}
	}
	slices.SortFunc(starts, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	j.Path, j.Head, j.UpdateNeeded = [][32]byte{gid}, gid, ev.unknownBase
	if len(starts) == 0 {
		return
	}
	top := uint64(0)
	for _, id := range starts {
		top = max(top, ev.nodes[id].pos.rt())
	}
	var tops, ownerTops [][32]byte
	for _, id := range starts {
		n := ev.nodes[id]
		if n.pos.rt() == top {
			tops = append(tops, id)
			if n.listOf == id {
				ownerTops = append(ownerTops, id)
			}
		}
	}
	// an owner start outranks the quorum starts at its term (Amendment 17): one owner start is the term's
	// start, two or more are a dispute among themselves
	if len(ownerTops) > 0 {
		tops = ownerTops
	}
	if len(tops) > 1 {
		// no start counts; stay at the longest common prefix of their bases (FK-1 step 3)
		j.Disputed, j.Dispute = true, tops
		var paths [][][32]byte
		for _, id := range tops {
			paths = append(paths, ev.pathTo(ev.nodes[id].prev, gid))
		}
		var common [][32]byte
		for i := 0; i < len(paths[0]); i++ {
			x := paths[0][i]
			all := true
			for _, p := range paths {
				if i >= len(p) || p[i] != x {
					all = false
				}
			}
			if !all {
				break
			}
			common = append(common, x)
		}
		head := gid
		if len(common) > 0 {
			head = common[len(common)-1]
		}
		j.Path, j.Head, j.HeadPos = common, head, ev.nodes[head].pos
		return
	}
	sid := tops[0]
	sn := ev.nodes[sid]
	tk := Kid(sn.termKey[:])
	// the first seq at which the term key signed two different headers, wherever their prev points. an
	// entry held back by the clock is evidence all the same
	atSeq := map[uint64]map[[headerLen]byte]bool{}
	add := func(seq uint64, h [headerLen]byte) {
		if atSeq[seq] == nil {
			atSeq[seq] = map[[headerLen]byte]bool{}
		}
		atSeq[seq][h] = true
	}
	for _, id := range c.order {
		copies := c.entries[id]
		p := &copies[0].Header
		if p.Pos.Rotations != sn.pos.Rotations || p.Pos.Term != sn.pos.Term || p.Pos.Seq == 0 || p.Signer != tk {
			continue
		}
		var ok *Entry
		if n, in := ev.nodes[id]; in && n.start == sid {
			ok = copies[n.copy]
		} else {
			for _, cp := range copies {
				if ev.sigOK(id, cp, sn.termKey) {
					ok = cp
					break
				}
			}
		}
		if ok != nil {
			add(p.Pos.Seq, ok.Header.raw)
		}
	}
	for _, m := range c.marks {
		fe, err := ParseEvidence(m)
		if err != nil {
			continue
		}
		ha, hb, _, _, err := fe.entryPair()
		if err != nil || ha.Pos.Rotations != sn.pos.Rotations || ha.Pos.Term != sn.pos.Term || ha.Signer != tk {
			continue
		}
		if fe.checkEntries(sn.termKey[:]) == nil {
			add(ha.Pos.Seq, ha.raw)
			add(ha.Pos.Seq, hb.raw)
		}
	}
	var seqs []uint64
	for s, hs := range atSeq {
		if len(hs) > 1 {
			seqs = append(seqs, s)
		}
	}
	if len(seqs) > 0 {
		f := slices.Min(seqs)
		j.ForkAt = &f
	}
	next := map[[32]byte][][32]byte{}
	for id, n := range ev.nodes {
		if n.start == sid && id != sid {
			next[n.prev] = append(next[n.prev], id)
		}
	}
	path := ev.pathTo(sid, gid)
	cur := sid
	for {
		cs := ev.nodes[cur].pos.Seq
		var nx [][32]byte
		for _, id := range next[cur] {
			if ev.nodes[id].pos.Seq == cs+1 {
				nx = append(nx, id)
			}
		}
		if len(nx) != 1 {
			break
		}
		nn := ev.nodes[nx[0]]
		if j.ForkAt != nil && nn.pos.Seq >= *j.ForkAt {
			break
		}
		if nn.unknown {
			j.UpdateNeeded = true
			break
		}
		path = append(path, nx[0])
		cur = nx[0]
	}
	s, tkey, base := sid, sn.termKey, sn.prev
	j.Path, j.Head, j.HeadPos = path, cur, ev.nodes[cur].pos
	j.TermStart, j.TermKey, j.Settled = &s, &tkey, &base
}

// WriteVerdict is what the relay does with a door answer under a relay write key. Since Amendment 25 the
// write key gates door answers only: every chain object is taken on its own checks, and Objects says what
// is kept and served
type WriteVerdict int

const (
	// no start in force names the key, or the community is frozen: no door answer under it
	WriteRefuse WriteVerdict = iota
	// the key of the start in force: the keeper's door answer
	WriteAct
)

func (w WriteVerdict) String() string { return [...]string{"refuse", "act"}[w] }

// Write says whether the relay takes a door answer under this relay write key (TK-8, 6.1, Amendment 25). a
// key named by several held starts takes the verdict of the one that counts
func (j *Judgement) Write(key [32]byte) WriteVerdict {
	if !j.Frozen && j.writes[key] == StartInForce {
		return WriteAct
	}
	return WriteRefuse
}

// CheckHeartbeat checks a heartbeat against the state: the community, and a signature by the term key in
// force or a keeper-capable admin key of the start in force (AO-7). a heartbeat under an older term is
// ignored once a newer start is held (TK-8)
func (j *Judgement) CheckHeartbeat(b []byte) error {
	x, err := ParseHeartbeat(b)
	if err != nil {
		return err
	}
	if x.Cid != j.c.cid {
		return Cid
	}
	if j.TermStart == nil {
		return NotHeld
	}
	for _, k := range append([][32]byte{*j.TermKey}, j.keeperCapable[*j.TermStart]...) {
		if Kid(k[:]) == x.Signer {
			return x.verify(k[:])
		}
	}
	return Signer
}

// the pending bound per community, the core's (fork.rs PENDING, PENDING_BYTES)
const (
	PendingCap   = 512
	PendingBytes = 8 << 20
)

// waits: a start whose base is not held, or a transfer whose base head is not held
func (c *Chain) waits(e *Entry) bool {
	switch {
	case e.Type() == TypeTermStart && e.Pos().Seq == 0:
		_, ok := c.entries[e.Header.Prev]
		return !ok
	case e.Type() == TypeTransfer:
		// a descriptor's transfer is on the line already; its base is the joiner's to fetch (JN-1)
		if c.seeded[e.ID()] {
			return false
		}
		x, err := ParseTransfer(e.Body)
		if err != nil {
			return false
		}
		_, ok := c.entries[x.BaseID]
		return !ok
	}
	return false
}

// PendingFits says whether the relay may keep a wire entry that would wait for its base: NotHeld when the
// pending bound is full (a fetch hint), nil when it fits or does not wait at all
func (j *Judgement) PendingFits(wire []byte) error {
	e, err := ParseEntry(wire)
	if err != nil {
		return err
	}
	if err := j.c.precheck(e); err != nil {
		return err
	}
	if !j.c.waits(e) {
		return nil
	}
	known := slices.Contains(j.Pending, e.ID())
	if (!known && len(j.Pending) >= PendingCap) || j.PendingBytes+len(wire) > PendingBytes {
		return NotHeld
	}
	return nil
}

// ahead says whether a digest or heartbeat is more than D after the relay's clock (5.6): its time, or with
// history off the start of its period (P x period), whichever is later
func (j *Judgement) ahead(t uint64, period uint32) bool {
	if g := j.ev.g; !g.HistoryOn && g.Period != 0 {
		t = max(t, uint64(g.Period)*uint64(period))
	}
	return t > j.limit
}

// HeartbeatReplaces checks a heartbeat as CheckHeartbeat does and says whether it replaces the newest one the
// relay keeps (held, nil for none): a heartbeat more than D after the relay's clock is kept and served but
// replaces nothing until the clock is within D of its time (5.6)
func (j *Judgement) HeartbeatReplaces(b, held []byte) (bool, error) {
	if err := j.CheckHeartbeat(b); err != nil {
		return false, err
	}
	x, _ := ParseHeartbeat(b)
	if j.ahead(x.Time, x.ERPeriod) {
		return false, nil
	}
	if held != nil {
		h, err := ParseHeartbeat(held)
		if err == nil && h.Time >= x.Time {
			return false, nil
		}
	}
	return true, nil
}

// DigestReplaces checks a running digest's top part 0 as CheckPart does and says whether the digest replaces
// the newest running digest the relay keeps (held, its top part 0, nil for none): only when its window ends
// later, and not while its end, or with history off the start of its end ER's period, is more than D after
// the relay's clock (5.6). a daily digest is refused here (Value). a held top part that does not parse is
// the relay's own store gone bad and counts as none
func (j *Judgement) DigestReplaces(top0, held []byte) (bool, error) {
	p, err := j.CheckPart(top0)
	if err != nil {
		return false, err
	}
	if !p.isTop0() || p.Type != PartRunning {
		return false, Value
	}
	x, err := digestOf(p)
	if err != nil {
		return false, err
	}
	var newest *DigestHeader
	if held != nil {
		if hp, err := ParsePart(held); err == nil {
			if h, err := digestOf(hp); err == nil {
				if h.Type != 2 {
					return false, Value
				}
				newest = h
			}
		}
	}
	if j.ahead(x.End, x.EndPeriod) {
		return false, nil
	}
	return newest == nil || x.End > newest.End, nil
}

// CheckEvidence checks standalone fork evidence (12) against the state. kind 1 above seq 0: both
// signatures under the term key of a valid start at their term. kind 1 at seq 0: two valid starts of one
// kind. kind 2: two votes under a voter key of a held owner start's list. An owner start and a quorum start
// at one term are no evidence; the relay keeps and serves both starts all the same (RL-7)
func (j *Judgement) CheckEvidence(b []byte) error {
	fe, err := ParseEvidence(b)
	if err != nil {
		return err
	}
	if fe.Cid != j.c.cid {
		return Cid
	}
	if fe.Kind == EvidenceSteps {
		a, _, err := fe.ownerSteps()
		if err != nil {
			return err
		}
		commitment, versions, key, ok := j.o.below(a.Pos().Rotations)
		if !ok {
			return NotHeld
		}
		return fe.checkOwnerSteps(commitment, versions, key)
	}
	if fe.Kind == EvidenceVotes {
		a, err := ParseVote(fe.A)
		if err != nil {
			return err
		}
		for _, list := range j.ev.lists {
			for _, k := range list {
				if Kid(k[:]) == a.Voter {
					return fe.checkVotes(k[:])
				}
			}
		}
		return NotHeld
	}
	// two whole entries at seq 0 are judged as starts
	if a, err := ParseEntry(fe.A); err == nil && a.Pos().Seq == 0 {
		a, bb, err := fe.startPair()
		if err != nil {
			return err
		}
		ca, oka := j.c.entries[a.ID()]
		cb, okb := j.c.entries[bb.ID()]
		if !oka || !okb || len(ca) == 0 || len(cb) == 0 {
			return NotHeld
		}
		if j.Objects[a.ID()] != Valid || j.Objects[bb.ID()] != Valid {
			return TermStart
		}
		return nil
	}
	ha, _, _, _, err := fe.entryPair()
	if err != nil {
		return err
	}
	for _, k := range j.termKeys[ha.Pos.rt()] {
		if Kid(k[:]) == ha.Signer {
			return fe.checkEntries(k[:])
		}
	}
	return NotHeld
}

// CheckStart checks a term start on arrival against the held state (RL-6): its base held and valid, its
// signer the owner key of its count or a voter of its base's term, its votes and trigger proof. NotHeld
// means the base or the owner key is not held yet: a fetch hint, not a refusal
func (j *Judgement) CheckStart(wire []byte) error {
	e, err := ParseEntry(wire)
	if err != nil {
		return err
	}
	if err := j.c.precheck(e); err != nil {
		return err
	}
	h := &e.Header
	if h.Type != TypeTermStart {
		return Position
	}
	base, ok := j.ev.nodes[h.Prev]
	if !ok {
		return NotHeld
	}
	s, err := ParseStartBody(e.Body)
	if err != nil {
		return err
	}
	r := h.Pos.Rotations
	if s.Owner {
		key, versions, ok := j.o.at(r)
		if !ok {
			return NotHeld
		}
		if j.o.voided(r, h.Pos) {
			return TermStart
		}
		_, err := checkOwnerStart(e, ownerCtx{cid: j.c.cid, ownerKey: key[:], baseTerm: int64(base.pos.Term),
			pinnedOK: func(x [32]byte) bool { return slices.Contains(versions, x) }})
		return err
	}
	if base.isGenesis() {
		return TermStart
	}
	ownerKey, ok := j.o.key(base.pos.Rotations)
	if !ok {
		return NotHeld
	}
	if ownerSignedReport(e, ownerKey[:]) && j.o.voided(r, h.Pos) {
		return Trigger
	}
	_, err = checkQuorumStart(e, parent{cid: j.c.cid, rotations: base.pos.Rotations, term: base.pos.Term,
		termKey: base.termKey, keeperAdmin: base.keeperAdmin, list: j.ev.lists[base.listOf], inSet: base.inSet,
		ownerKey: ownerKey})
	return err
}
