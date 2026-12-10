package relaycheck

import (
	"bytes"
	"slices"
	"sort"
)

// Chain is the set of chain objects a relay holds for one community, given by the caller. The state comes
// from the held set and the caller's clock only (FK-1, FK-2): arrival order and relays never decide
type Chain struct {
	cid     [32]byte
	entries map[[32]byte][]*Entry
	order   [][32]byte
	// standalone fork evidence above seq 0: two headers and signatures at one position (12)
	marks [][]byte
	// two votes by one voter: kept and served, they change no chain state
	votes [][]byte
	// transfers a checked descriptor carried: steps of the line without their pin (11.2)
	seeded map[[32]byte]bool
}

func NewChain(cid [32]byte) *Chain {
	return &Chain{cid: cid, entries: map[[32]byte][]*Entry{}}
}

// Add parses and keeps one wire entry. Structure, community, the trailer the type allows and the signature
// of self-signed objects (genesis, rotation, a quorum start's candidate) are checked here, everything
// else when the chain is judged. It reports whether the bytes were new
func (c *Chain) Add(wire []byte) (bool, error) {
	e, err := ParseEntry(bytes.Clone(wire))
	if err != nil {
		return false, err
	}
	if err := c.precheck(e); err != nil {
		return false, err
	}
	n := c.put(e)
	// the pin is a start of its own on the chain; it is held with the transfer that carries it
	if p := e.Trailer.Pin; p != nil && e.Type() == TypeTransfer && c.precheck(p) == nil {
		c.put(p)
	}
	return n, nil
}

func (c *Chain) put(e *Entry) bool {
	id := e.ID()
	for _, x := range c.entries[id] {
		if bytes.Equal(x.Wire, e.Wire) {
			return false
		}
	}
	if _, ok := c.entries[id]; !ok {
		c.order = append(c.order, id)
	}
	c.entries[id] = append(c.entries[id], e)
	return true
}

// what Add checks without any other object
func (c *Chain) precheck(e *Entry) error {
	return c.precheckAs(e, false)
}

// bare: a transfer without its pin is taken, as kind 3 carries it
func (c *Chain) precheckAs(e *Entry, bare bool) error {
	t := e.Type()
	if ClassOf(t) == Refused {
		return RefusedType
	}
	// term 0 holds only the genesis and the rotations; term starts are seq 0, every other entry seq 1 and up
	p := e.Pos()
	placed := p.Term > 0 && p.Seq > 0
	switch t {
	case TypeGenesis, TypeRotation, TypeTransfer:
		placed = true
	case TypeTermStart:
		placed = p.Term > 0 && p.Seq == 0
	}
	if !placed {
		return Position
	}
	if t == TypeGenesis {
		g, err := ParseGenesis(e.Body)
		if err != nil {
			return err
		}
		if g.Cid() != c.cid {
			return Cid
		}
		_, err = checkGenesis(e)
		return err
	}
	if e.Header.Cid != c.cid {
		return Cid
	}
	switch {
	case t == TypeRotation:
		if !e.Trailer.Empty() {
			return Trailer
		}
		x, err := ParseRotation(e.Body)
		if err != nil {
			return err
		}
		return e.verifySig(x.OwnerKey[:])
	case t == TypeTransfer:
		// self-signed under the key it reveals, its pin under the key it names: both checkable now, and the
		// control stream never carries a transfer without its pin (4.3); only kind 3 does
		if e.Trailer.Pin == nil && !bare {
			return Trailer
		}
		_, err := checkTransferAlone(e, c.cid)
		return err
	case t == TypeTermStart:
		s, err := ParseStartBody(e.Body)
		if err != nil {
			return err
		}
		if s.Owner {
			if !e.Trailer.Empty() {
				return Trailer
			}
			return nil
		}
		if err := quorumTrailer(e, s); err != nil {
			return err
		}
		return e.verifySig(s.KeeperAdmin[:])
	case ClassOf(t) == Known:
		if !e.Trailer.Empty() {
			return Trailer
		}
	}
	// unknown and skippable types: their trailer is not this version's to judge
	return nil
}

// a quorum start's trailer: votes always, a trigger proof exactly for reasons 3 and 4, no co-signature
// while the flags are zero
func quorumTrailer(e *Entry, s *StartBody) error {
	t := &e.Trailer
	if (t.HasCosig && e.Header.Flags == 0) || t.Pin != nil {
		return Trailer
	}
	if len(t.Votes) == 0 {
		return Votes
	}
	switch {
	case (s.Reason == ReasonSilence || s.Reason == ReasonFork) && t.TriggerKind == 0,
		s.Reason == ReasonLost && t.TriggerKind == triggerLost,
		s.Reason == ReasonHandOff && t.TriggerKind == triggerHandOff:
		return nil
	}
	return Trigger
}

// AddEvidence keeps standalone fork evidence (12). two starts at one term are kept as entries, two
// headers above seq 0 as a marker the judgement reads, two votes as they are
func (c *Chain) AddEvidence(b []byte) error {
	ev, err := ParseEvidence(b)
	if err != nil {
		return err
	}
	if ev.Cid != c.cid {
		return Cid
	}
	if ev.Kind == EvidenceSteps {
		ev.A, ev.B = bytes.Clone(ev.A), bytes.Clone(ev.B)
		a, b, err := ev.ownerSteps()
		if err != nil {
			return err
		}
		for _, e := range []*Entry{a, b} {
			if e.Type() == TypeTransfer && e.Trailer.Pin == nil {
				// a step of the dispute only: held here, never through Add
				if err := c.precheckAs(e, true); err != nil {
					return err
				}
				c.put(e)
				continue
			}
			if _, err := c.Add(e.Wire); err != nil {
				return err
			}
		}
		return nil
	}
	if ev.Kind == EvidenceVotes {
		if _, err := ParseVote(ev.A); err != nil {
			return err
		}
		if _, err := ParseVote(ev.B); err != nil {
			return err
		}
		c.votes = append(c.votes, bytes.Clone(b))
		return nil
	}
	// two whole starts: both are kept and served even when they are no evidence, an owner start and a
	// quorum start at one term (RL-7, section 12)
	if a, err := ParseEntry(bytes.Clone(ev.A)); err == nil && a.Pos().Seq == 0 {
		bb, err := ParseEntry(bytes.Clone(ev.B))
		if err != nil {
			return err
		}
		for _, e := range []*Entry{a, bb} {
			if err := c.precheck(e); err != nil {
				return err
			}
		}
		c.put(a)
		c.put(bb)
		_, _, err = ev.startPair()
		return err
	}
	if _, _, _, _, err := ev.entryPair(); err != nil {
		return err
	}
	w := bytes.Clone(b)
	for _, m := range c.marks {
		if bytes.Equal(m, w) {
			return nil
		}
	}
	c.marks = append(c.marks, w)
	return nil
}

// owners is the owner line as held (4.3): rotations and transfers, one step per count
type owners struct {
	newest uint16
	// O(0) to O(newest): the key a rotation reveals or the new owner key a transfer names
	keys     [][32]byte
	versions [][][32]byte
	// void position of step k at index k, for objects signed by O(k-1)
	voids []*Pos
	// step k is a transfer, and the base head it names
	bases []*headRef
	// the count of an owner dispute: a transfer and another step there, the community is frozen
	frozen *uint16
	// the two steps of the dispute in id order, and their wires
	dispute      [][32]byte
	disputeWires [][]byte
	// the steps at the frozen count that stay checked: the dispute, then the lowest ids, frozenSteps in all
	frozenSteps [][32]byte
	// the commitment step k+1 opens, at index k: c_1 from the genesis, then a rotation's next or a
	// transfer's new chain head
	commits [][32]byte
}

// headRef is a position and the entry id there (1.4)
type headRef struct {
	pos Pos
	id  [32]byte
}

// steps kept checked at the frozen count: the dispute pair and the next lowest ids (4.3)
const frozenSteps = 4

func (o *owners) key(r uint16) ([32]byte, bool) {
	if int(r) < len(o.keys) {
		return o.keys[r], true
	}
	return [32]byte{}, false
}

// at is the key and the versions of step r, false where the line does not reach r
func (o *owners) at(r uint16) ([32]byte, [][32]byte, bool) {
	if int(r) >= len(o.keys) || int(r) >= len(o.versions) {
		return [32]byte{}, nil, false
	}
	return o.keys[r], o.versions[r], true
}

// below is what kind 3 at count n is checked on: the commitment, the versions and the key of step n-1
func (o *owners) below(n uint16) ([32]byte, [][32]byte, [32]byte, bool) {
	k := int(n) - 1
	if k < 0 || k >= len(o.commits) || k >= len(o.versions) || k >= len(o.keys) {
		return [32]byte{}, nil, [32]byte{}, false
	}
	return o.commits[k], o.versions[k], o.keys[k], true
}

// owner-signed objects at rotations r and at or after the void position of rotation r+1 are void
func (o *owners) voided(r uint16, p Pos) bool {
	i := int(r) + 1
	return i < len(o.voids) && o.voids[i] != nil && !p.Less(*o.voids[i])
}

// step is one version of an owner step at a count: a rotation or a transfer
type step struct {
	id [32]byte
	r  *Rotation
	t  *Transfer
	w  []byte
}

func (x step) key() [32]byte {
	if x.t != nil {
		return x.t.NewOwner
	}
	return x.r.OwnerKey
}

// next is the commitment the next step opens: the chain in force goes on, or the transfer's new chain
func (x step) next() [32]byte {
	if x.t != nil {
		return x.t.NewHead
	}
	return x.r.Next
}

func (x step) predecessor() [32]byte {
	if x.t != nil {
		return x.t.Predecessor
	}
	return x.r.Predecessor
}

func (x step) voidPos(k uint16) Pos {
	if x.t != nil {
		return x.t.voidPos()
	}
	return x.r.voidPos(k)
}

// node is one entry that is valid on a valid chain back to the genesis
type node struct {
	pos  Pos
	prev [32]byte
	// the term start of its term, itself for a start, zero for the genesis
	start       [32]byte
	termKey     [32]byte
	keeperAdmin [32]byte
	writeKey    [32]byte
	// the owner start whose voter list the votes of this term index into
	listOf     [32]byte
	inSet      []int
	epochAfter [32]byte
	period     uint32
	// an unknown type at or before this node
	unknown bool
	copy    int
}

func (n *node) isGenesis() bool { return n.start == [32]byte{} }

type eval struct {
	c       *Chain
	g       *Genesis
	o       *owners
	sigs    map[string]bool
	nodes   map[[32]byte]*node
	lists   map[[32]byte][][32]byte
	ownerRT map[uint64]bool
	// a validly signed start whose base path holds an unknown type
	unknownBase bool
	// the dead-term test is on; off, the evaluation says what a rotation would revive
	deadTest bool
}

func (ev *eval) sigOK(id [32]byte, e *Entry, key [32]byte) bool {
	k := string(id[:]) + string(e.Sig[:]) + string(key[:])
	if x, ok := ev.sigs[k]; ok {
		return x
	}
	x := e.verifySig(key[:]) == nil
	ev.sigs[k] = x
	return x
}

// dead: the base is the outranked quorum start of its term or an entry of that term, and the term lost to
// an owner start at its (rotations, term), but only at the newest rotation count held (Amendments 20, 22)
func (ev *eval) dead(base *node) bool {
	if !ev.deadTest {
		return false
	}
	st, ok := ev.nodes[base.start]
	return ok && st.listOf != base.start && st.pos.Rotations >= ev.o.newest && ev.ownerRT[st.pos.rt()]
}

// the period is the clock period of the time and never drops along the chain, across a start included
func (ev *eval) periodOK(e *Entry, prev *node) bool {
	h := &e.Header
	return h.Period == ev.g.periodOf(h.Time) && h.Period >= prev.period
}

func (ev *eval) entry(id [32]byte, copies []*Entry) {
	e0 := copies[0]
	h := &e0.Header
	prev, ok := ev.nodes[h.Prev]
	if !ok || prev.isGenesis() || prev.pos.Rotations != h.Pos.Rotations || prev.pos.Term != h.Pos.Term ||
		prev.pos.Seq == ^uint64(0) || prev.pos.Seq+1 != h.Pos.Seq {
		return
	}
	if h.Type == TypeGenesis || h.Type == TypeRotation || h.Type == TypeTransfer || h.Type == TypeTermStart {
		return
	}
	if h.Flags != 0 || h.Epoch != prev.epochAfter || !ev.periodOK(e0, prev) {
		return
	}
	if isSealed(h.Type) && len(e0.Body) < saltLen+tagLen {
		return
	}
	cp := -1
	for i, e := range copies {
		if ev.sigOK(id, e, prev.termKey) {
			cp = i
			break
		}
	}
	if cp < 0 {
		return
	}
	n := *prev
	n.pos, n.prev, n.period, n.copy = h.Pos, h.Prev, h.Period, cp
	if h.Type == TypeRekey {
		n.epochAfter = id
	}
	n.unknown = prev.unknown || ClassOf(h.Type) == Unknown
	ev.nodes[id] = &n
}

func (ev *eval) start(id [32]byte, copies []*Entry) {
	e0 := copies[0]
	h := &e0.Header
	base, ok := ev.nodes[h.Prev]
	if !ok || !base.pos.Less(h.Pos) || h.Epoch != base.epochAfter || !ev.periodOK(e0, base) {
		return
	}
	r := h.Pos.Rotations
	if r > ev.o.newest {
		return
	}
	s0, err := ParseStartBody(e0.Body)
	if err != nil || ev.dead(base) {
		return
	}
	if base.unknown {
		// this version cannot follow the base path: a signed start there says an update is needed
		signer := s0.KeeperAdmin
		if s0.Owner {
			signer, _ = ev.o.key(r)
		}
		for _, e := range copies {
			if ev.sigOK(id, e, signer) {
				ev.unknownBase = true
				break
			}
		}
		return
	}
	cp := -1
	var s *StartBody
	if s0.Owner {
		ownerKey, versions, okKey := ev.o.at(r)
		if !okKey || ev.o.voided(r, h.Pos) {
			return
		}
		// the pin rests on the head its transfer names, at the position named
		if int(r) < len(ev.o.bases) {
			if bh := ev.o.bases[r]; bh != nil && bh.id == h.Prev && bh.pos != base.pos {
				return
			}
		}
		c := ownerCtx{cid: ev.c.cid, ownerKey: ownerKey[:], baseTerm: int64(base.pos.Term),
			pinnedOK: func(x [32]byte) bool { return slices.Contains(versions, x) }}
		for i, e := range copies {
			if x, err := checkOwnerStart(e, c); err == nil {
				cp, s = i, x
				break
			}
		}
	} else {
		if base.isGenesis() {
			return
		}
		list, okList := ev.lists[base.listOf]
		ownerKey, okKey := ev.o.key(base.pos.Rotations)
		if !okList || !okKey {
			return
		}
		// a quorum start stays valid after a newer rotation: positions decide, and the void position says
		// which owner-signed reports survive
		p := parent{cid: ev.c.cid, rotations: base.pos.Rotations, term: base.pos.Term, termKey: base.termKey,
			keeperAdmin: base.keeperAdmin, list: list, inSet: base.inSet, ownerKey: ownerKey}
		best := 2
		for i, e := range copies {
			owned := ownerSignedReport(e, ownerKey[:])
			// a report by the owner key of the start's count is void from the start's own position
			if owned && ev.o.voided(r, h.Pos) {
				continue
			}
			x, err := checkQuorumStart(e, p)
			if err != nil {
				continue
			}
			// of two passing copies the one whose report cannot be voided is kept
			rank := 0
			if owned {
				rank = 1
			}
			if rank < best {
				best, cp, s = rank, i, x
			}
		}
	}
	if cp < 0 {
		return
	}
	n := &node{pos: h.Pos, prev: h.Prev, start: id, termKey: s.TermKey, keeperAdmin: s.KeeperAdmin,
		writeKey: s.WriteKey, epochAfter: base.epochAfter, period: h.Period, copy: cp}
	if s.Owner {
		ev.ownerRT[h.Pos.rt()] = true
		ev.lists[id] = s.VoterKeys
		n.listOf = id
		n.inSet = setAfter(nil, nil, s)
	} else {
		n.listOf = base.listOf
		n.inSet = setAfter(ev.lists[base.listOf], base.inSet, s)
	}
	ev.nodes[id] = n
}

func (ev *eval) isStart(id [32]byte) bool {
	n, ok := ev.nodes[id]
	return ok && n.start == id
}

func (ev *eval) pathTo(id, gid [32]byte) [][32]byte {
	var out [][32]byte
	cur := id
	for {
		out = append(out, cur)
		if cur == gid {
			break
		}
		cur = ev.nodes[cur].prev
	}
	slices.Reverse(out)
	return out
}

// pin: of the owner starts at count k, the pinned rotation of the top one, none when two at the top disagree
func (ev *eval) pin(k uint16) ([32]byte, bool) {
	var top *Pos
	for id, n := range ev.nodes {
		if n.start == id && n.listOf == id && n.pos.Rotations == k && (top == nil || top.Less(n.pos)) {
			p := n.pos
			top = &p
		}
	}
	if top == nil {
		return [32]byte{}, false
	}
	pins := map[[32]byte]bool{}
	for id, n := range ev.nodes {
		if n.start == id && n.listOf == id && n.pos == *top {
			if s, err := ParseStartBody(ev.c.entries[id][n.copy].Body); err == nil {
				pins[s.Pinned] = true
			}
		}
	}
	// no hash tie-break (CH-2): two pins at one position keep the later void position
	if len(pins) != 1 {
		return [32]byte{}, false
	}
	for p := range pins {
		return p, true
	}
	return [32]byte{}, false
}

func (c *Chain) findGenesis() ([32]byte, *Genesis, bool) {
	for _, id := range c.sortedIDs() {
		for _, e := range c.entries[id] {
			if e.Type() != TypeGenesis {
				continue
			}
			if g, err := checkGenesis(e); err == nil && g.Cid() == c.cid {
				return id, g, true
			}
		}
	}
	return [32]byte{}, nil, false
}

func (c *Chain) sortedIDs() [][32]byte {
	ids := slices.Clone(c.order)
	slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// ownerChain is the owner line (4.3): at each count the steps on the line's step below, under the
// commitment in force. versions of one rotation are one step, one transfer alone is one step, a transfer
// and any other step are an owner dispute and the line ends below them. a transfer is a step by itself and
// the step below it, never by what else is held, so adding objects can only keep or add a dispute. a transfer
// without its pin (from kind 3) counts in a dispute only, unless a checked descriptor carried it
func (c *Chain) ownerChain(gid [32]byte, g *Genesis, ahead func(*Entry) bool) (*owners, [][]step) {
	var levels [][]step
	o := &owners{keys: [][32]byte{g.OwnerKey}, versions: [][][32]byte{{gid}}, bases: []*headRef{nil},
		commits: [][32]byte{g.ChainHead}}
	commitment := g.ChainHead
	prevIDs := map[[32]byte]bool{gid: true}
	ids := c.sortedIDs()
	for k := uint16(1); k <= capRotations; k++ {
		var rots, xfers, bares []step
		below := o.keys[k-1]
		for _, id := range ids {
			copies := c.entries[id]
			e0 := copies[0]
			if (e0.Type() != TypeRotation && e0.Type() != TypeTransfer) || e0.Pos().Rotations != k || ahead(e0) ||
				!prevIDs[e0.Header.Prev] {
				continue
			}
			// a pinned copy first: a bare one counts only where no copy carries the pin
			var bare *step
			found := false
			for _, e := range copies {
				if e.Type() == TypeRotation {
					if x, err := checkRotation(e, c.cid, commitment, e.Header.Prev); err == nil {
						rots = append(rots, step{id: id, r: x, w: e.Wire})
						found = true
						break
					}
				} else if x, err := checkTransferPinned(e, c.cid, commitment, e.Header.Prev, below); err == nil {
					xfers = append(xfers, step{id: id, t: x, w: e.Wire})
					found = true
					break
				} else if e.Trailer.Pin == nil && c.seeded[id] {
					if x, err := checkTransfer(e, c.cid, commitment, e.Header.Prev, below); err == nil {
						xfers = append(xfers, step{id: id, t: x, w: e.Wire})
						found = true
						break
					}
				} else if bare == nil && e.Trailer.Pin == nil {
					if x, err := checkTransfer(e, c.cid, commitment, e.Header.Prev, below); err == nil {
						bare = &step{id: id, t: x, w: e.Wire}
					}
				}
			}
			if !found && bare != nil {
				bares = append(bares, *bare)
			}
		}
		if n := len(xfers) + len(bares); n > 0 && (len(rots) > 0 || n > 1) {
			// the first transfer by id and the first other step by id: any two show it
			xfers = append(xfers, bares...)
			slices.SortFunc(xfers, func(x, y step) int { return bytes.Compare(x.id[:], y.id[:]) })
			a := xfers[0]
			rest := append(slices.Clone(xfers[1:]), rots...)
			slices.SortFunc(rest, func(x, y step) int { return bytes.Compare(x.id[:], y.id[:]) })
			b := rest[0]
			kk := k
			o.frozen = &kk
			o.frozenSteps = [][32]byte{a.id, b.id}
			var all [][32]byte
			for _, x := range append(slices.Clone(xfers), rots...) {
				if x.id != a.id && x.id != b.id {
					all = append(all, x.id)
				}
			}
			slices.SortFunc(all, func(x, y [32]byte) int { return bytes.Compare(x[:], y[:]) })
			o.frozenSteps = append(o.frozenSteps, all...)
			if len(o.frozenSteps) > frozenSteps {
				o.frozenSteps = o.frozenSteps[:frozenSteps]
			}
			pair := []step{a, b}
			slices.SortFunc(pair, func(x, y step) int { return bytes.Compare(x.id[:], y.id[:]) })
			o.dispute = [][32]byte{pair[0].id, pair[1].id}
			o.disputeWires = [][]byte{pair[0].w, pair[1].w}
			break
		}
		lvl := rots
		if len(xfers) > 0 {
			lvl = xfers
		}
		if len(lvl) == 0 {
			break
		}
		commitment = lvl[0].next()
		o.commits = append(o.commits, commitment)
		o.keys = append(o.keys, lvl[0].key())
		if t := lvl[0].t; t != nil {
			o.bases = append(o.bases, &headRef{t.BasePos, t.BaseID})
		} else {
			o.bases = append(o.bases, nil)
		}
		prevIDs = map[[32]byte]bool{}
		var vs [][32]byte
		for _, x := range lvl {
			prevIDs[x.id] = true
			vs = append(vs, x.id)
		}
		o.versions = append(o.versions, vs)
		levels = append(levels, lvl)
	}
	o.newest = uint16(len(levels))
	o.voids = make([]*Pos, len(levels)+1)
	for k := 1; k <= len(levels); k++ {
		// below the newest, step k is fixed by the predecessors step k+1 names
		var pinning []step
		if k < len(levels) {
			named := map[[32]byte]bool{}
			for _, x := range levels[k] {
				named[x.predecessor()] = true
			}
			for _, x := range levels[k-1] {
				if named[x.id] {
					pinning = append(pinning, x)
				}
			}
		} else {
			pinning = levels[k-1]
		}
		// two versions: the later void position counts, it voids less (OW-3)
		for _, x := range pinning {
			v := x.voidPos(uint16(k))
			if o.voids[k] == nil || o.voids[k].Less(v) {
				o.voids[k] = &v
			}
		}
	}
	return o, levels
}

func (c *Chain) evaluate(gid [32]byte, g *Genesis, o *owners, ids [][32]byte, sigs map[string]bool, deadTest bool) *eval {
	ev := &eval{c: c, g: g, o: o, sigs: sigs, nodes: map[[32]byte]*node{}, lists: map[[32]byte][][32]byte{},
		ownerRT: map[uint64]bool{}, deadTest: deadTest}
	ev.nodes[gid] = &node{}
	for _, id := range ids {
		copies := c.entries[id]
		if copies[0].Type() == TypeTermStart && copies[0].Pos().Seq == 0 {
			ev.start(id, copies)
		} else {
			ev.entry(id, copies)
		}
	}
	return ev
}

// resolve runs the evaluation once with the pin of the newest rotation where two versions are held
func (c *Chain) resolve(gid [32]byte, g *Genesis, ahead func(*Entry) bool, sigs map[string]bool, deadTest bool) (*eval, *owners) {
	o, levels := c.ownerChain(gid, g, ahead)
	var ids [][32]byte
	for _, id := range c.sortedIDs() {
		e := c.entries[id][0]
		if !ahead(e) && e.Type() != TypeGenesis && e.Type() != TypeRotation && e.Type() != TypeTransfer {
			ids = append(ids, id)
		}
	}
	sort.SliceStable(ids, func(i, j int) bool { return c.entries[ids[i]][0].Pos().Less(c.entries[ids[j]][0].Pos()) })
	ev := c.evaluate(gid, g, o, ids, sigs, deadTest)
	// two versions of the newest rotation: a valid owner start at that count pins one (OW-3)
	k := o.newest
	if k > 0 && len(o.versions[k]) > 1 {
		if pin, ok := ev.pin(k); ok {
			for _, x := range levels[k-1] {
				if x.id != pin {
					continue
				}
				o2 := *o
				o2.voids = slices.Clone(o.voids)
				v := x.voidPos(k)
				o2.voids[k] = &v
				ev2 := c.evaluate(gid, g, &o2, ids, sigs, deadTest)
				// a pin that would void the pinning start itself is not taken
				still := false
				for id, n := range ev2.nodes {
					if n.start == id && n.listOf == id && n.pos.Rotations == k {
						still = true
					}
				}
				if still {
					ev, o = ev2, &o2
				}
			}
		}
	}
	return ev, o
}
