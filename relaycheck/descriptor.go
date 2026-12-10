package relaycheck

import (
	"bytes"
	"slices"
)

// descriptor (11.2): the one object a joiner and the relay read before they hold any key

const (
	doorKeyLen = 1294
	xwingPK    = 1216
	kemXWing   = 0x647a
)

type DoorKey struct {
	Day    uint32
	Kem    uint16
	Public []byte
	Sig    [64]byte
}

func readDoorKey(r *reader) (*DoorKey, error) {
	k := r.a8()
	d := &DoorKey{Day: r.u32(), Kem: r.u16(), Public: r.take(xwingPK), Sig: r.a64()}
	if r.err != nil {
		return nil, r.err
	}
	if d.Kem != kemXWing {
		return nil, Value
	}
	if Kid(d.Public) != k {
		return nil, Signer
	}
	return d, nil
}

func (d *DoorKey) verify(termKey []byte, cid [32]byte) error {
	m := append([]byte{}, cid[:]...)
	m = put32(m, d.Day)
	m = put16(m, d.Kem)
	m = append(m, d.Public...)
	return verify(termKey, "door key", m, d.Sig[:])
}

type Descriptor struct {
	Cid       [32]byte
	Seq       uint64
	Genesis   *Entry
	Rotations []*Entry
	Starts    []*Entry
	DoorKeys  [3]*DoorKey
	ReadAuth  [64]byte
	Members   uint32
	PowAlone  byte
	PowToken  byte
	DoorRate  uint16
	MinProto  byte
	Entitle   []byte
	// the write key of the current term's start: the key the relay gates door answers on (TK-8, Amendment 25)
	WriteKey [32]byte
	TermKey  [32]byte
	// O(r) at the steps carried, set only by ParseDescriptor
	ownerCount uint16
	ownerKey   [32]byte
	checked    bool
}

// roundCount is two significant digits rounded down, exact below 100 (11.2)
func roundCount(n uint32) uint32 {
	if n < 100 {
		return n
	}
	step := uint32(1)
	for x := n; x >= 100; x /= 10 {
		step *= 10
	}
	return n / step * step
}

// ParseDescriptor parses in order with every length checked against its cap, then checks every signature
// and chain rule of 11.2: the starts at one count c at most the rotations carried, the owner start under
// O_c pinning rotation c, the void position of rotation c+1 applied, each quorum start against the one
// before
func ParseDescriptor(b []byte) (*Descriptor, error) {
	if len(b) > capDescriptor {
		return nil, Cap
	}
	if len(b) < 64 || sizeClass(len(b)) != len(b) {
		return nil, Padding
	}
	r := newReader(b[:len(b)-64])
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	d := &Descriptor{Cid: r.a32(), Seq: r.u64()}
	if r.err != nil {
		return nil, r.err
	}
	if d.Seq == 0 {
		return nil, Value
	}
	gw := r.take(genesisWire)
	if r.err != nil {
		return nil, r.err
	}
	ge, err := readEntry(newReader(gw))
	if err != nil {
		return nil, err
	}
	g, err := checkGenesis(ge)
	if err != nil {
		return nil, err
	}
	if g.Cid() != d.Cid {
		return nil, Cid
	}
	d.Genesis = ge
	rc := int(r.u8())
	if r.err != nil {
		return nil, r.err
	}
	if rc > capRotations {
		return nil, Cap
	}
	l := newLine(d.Cid, g, ge.ID())
	for range rc {
		// self-delimited by the header's body length and an empty trailer
		e, err := readEntry(r)
		if err != nil {
			return nil, err
		}
		if err := l.add(e); err != nil {
			return nil, err
		}
		d.Rotations = append(d.Rotations, e)
	}
	keys, pins, voids, newestTransfer := l.keys, l.pins, l.voids, l.newestTransfer
	sc := int(r.u8())
	if r.err != nil {
		return nil, r.err
	}
	if sc == 0 || sc > capStarts {
		return nil, Cap
	}
	var bodies []*StartBody
	var list [][32]byte
	var inSet []int
	count := 0
	for i := range sc {
		n, err := r.lenU16(capBody + capTrailer + overhead)
		if err != nil {
			return nil, err
		}
		w := r.take(n)
		if r.err != nil {
			return nil, r.err
		}
		e, err := ParseEntry(w)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			count = int(e.Pos().Rotations)
		}
		if count > rc || int(e.Pos().Rotations) != count {
			return nil, Position
		}
		owner := keys[count]
		var void *Pos
		if count+1 < len(voids) {
			void = voids[count+1]
		}
		voided := func(e *Entry) bool { return void != nil && !e.Pos().Less(*void) }
		var s *StartBody
		if i == 0 {
			pinned := pins[count]
			s, err = checkOwnerStart(e, ownerCtx{cid: d.Cid, ownerKey: owner[:], baseTerm: -1,
				pinnedOK: func(x [32]byte) bool { return x == pinned }})
			if err != nil {
				return nil, err
			}
			if voided(e) {
				return nil, TermStart
			}
			// a transfer newest: the owner start is its pin, at its count (4.3, 11.2)
			if newestTransfer != nil {
				if _, err := checkPin(newestTransfer, pins[rc], d.Cid, uint16(rc), e); err != nil {
					return nil, err
				}
			}
			list = s.VoterKeys
		} else {
			pe, pb := d.Starts[i-1], bodies[i-1]
			s, err = checkQuorumStart(e, parent{cid: d.Cid, rotations: pe.Pos().Rotations, term: pe.Pos().Term,
				termKey: pb.TermKey, keeperAdmin: pb.KeeperAdmin, list: list, inSet: inSet, ownerKey: owner})
			if err != nil {
				return nil, err
			}
			if ownerSignedReport(e, owner[:]) && voided(e) {
				return nil, TermStart
			}
		}
		inSet = setAfter(list, inSet, s)
		d.Starts = append(d.Starts, e)
		bodies = append(bodies, s)
	}
	cur := bodies[len(bodies)-1]
	d.TermKey, d.WriteKey = cur.TermKey, cur.WriteKey
	for i := range 3 {
		if d.DoorKeys[i], err = readDoorKey(r); err != nil {
			return nil, err
		}
	}
	if d.DoorKeys[0].Day+1 != d.DoorKeys[1].Day || d.DoorKeys[1].Day+1 != d.DoorKeys[2].Day ||
		d.DoorKeys[0].Day == ^uint32(0) || d.DoorKeys[1].Day == ^uint32(0) {
		return nil, Value
	}
	for _, k := range d.DoorKeys {
		if err := k.verify(d.TermKey[:], d.Cid); err != nil {
			return nil, err
		}
	}
	copy(d.ReadAuth[:], r.take(64))
	d.Members = r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if roundCount(d.Members) != d.Members {
		return nil, Value
	}
	d.PowAlone, d.PowToken, d.DoorRate, d.MinProto = r.u8(), r.u8(), r.u16(), r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if d.MinProto == 0 {
		return nil, Value
	}
	en, err := r.lenU16(capEntitlement)
	if err != nil {
		return nil, err
	}
	d.Entitle = r.take(en)
	signer := r.a8()
	if r.err != nil {
		return nil, r.err
	}
	if signer != Kid(d.TermKey[:]) {
		return nil, Signer
	}
	// one descriptor, one encoding: the smallest size class that fits
	if sizeClass(r.at+64) != len(b) {
		return nil, Padding
	}
	if err := r.zeros(r.left()); err != nil {
		return nil, err
	}
	if err := verify(d.TermKey[:], "descriptor", b[:len(b)-64], b[len(b)-64:]); err != nil {
		return nil, err
	}
	d.ownerCount, d.ownerKey, d.checked = uint16(rc), keys[rc], true
	return d, nil
}

// line is the owner line of a descriptor, checked step by step oldest first (4.2, 4.3, 11.2): O(0) to O(k),
// the id each count pins, the void position of step k at index k
type line struct {
	cid            [32]byte
	keys, pins     [][32]byte
	voids          []*Pos
	commitment     [32]byte
	newestTransfer *Transfer
}

func newLine(cid [32]byte, g *Genesis, gid [32]byte) *line {
	return &line{cid: cid, keys: [][32]byte{g.OwnerKey}, pins: [][32]byte{gid}, voids: []*Pos{nil},
		commitment: g.ChainHead}
}

// add checks the next step on the one before it
func (l *line) add(e *Entry) error {
	k := len(l.keys)
	if k > capRotations {
		return Cap
	}
	if int(e.Pos().Rotations) != k {
		return Position
	}
	if !e.Trailer.Empty() {
		return Trailer
	}
	l.newestTransfer = nil
	var vp Pos
	switch e.Type() {
	case TypeRotation:
		x, err := checkRotation(e, l.cid, l.commitment, l.pins[k-1])
		if err != nil {
			return err
		}
		l.keys = append(l.keys, x.OwnerKey)
		l.commitment = x.Next
		vp = x.voidPos(uint16(k))
	case TypeTransfer:
		x, err := checkTransfer(e, l.cid, l.commitment, l.pins[k-1], l.keys[k-1])
		if err != nil {
			return err
		}
		l.keys = append(l.keys, x.NewOwner)
		l.commitment = x.NewHead
		vp = x.voidPos()
		l.newestTransfer = x
	default:
		return Value
	}
	l.pins = append(l.pins, e.ID())
	l.voids = append(l.voids, &vp)
	return nil
}

type orderKey struct {
	rotations int
	at        Pos
	seq       uint64
}

func (a orderKey) less(b orderKey) bool {
	if a.rotations != b.rotations {
		return a.rotations < b.rotations
	}
	if a.at.Rotations != b.at.Rotations || a.at.Term != b.at.Term {
		return a.at.rt() < b.at.rt()
	}
	return a.seq < b.seq
}

// order is (rotations carried, the rotations and term of the current start, sequence), never a relay
// timestamp: a start at a newer count may sit at a lower term than one at an older count
func (d *Descriptor) order() orderKey {
	return orderKey{len(d.Rotations), d.Starts[len(d.Starts)-1].Pos(), d.Seq}
}

// NewerThan says whether d may replace the held descriptor: it carries the held steps as a prefix, by entry
// id below the newest held one, the newest by revealed key and commitment if a rotation, by entry id if a
// transfer (a rotation and a transfer are never the same step), and its order is higher
func (d *Descriptor) NewerThan(held *Descriptor) error {
	if d.Cid != held.Cid {
		return Cid
	}
	n := len(held.Rotations)
	if len(d.Rotations) < n || len(d.Starts) == 0 || len(held.Starts) == 0 {
		return NotNewer
	}
	for i := range n {
		a, b := d.Rotations[i], held.Rotations[i]
		same := a.ID() == b.ID()
		if i+1 == n && b.Type() != TypeTransfer {
			same = a.Type() == TypeRotation && len(a.Body) >= 96 && len(b.Body) >= 96 && bytes.Equal(a.Body[:96], b.Body[:96])
		}
		if !same {
			return NotNewer
		}
	}
	if !held.order().less(d.order()) {
		return NotNewer
	}
	return nil
}

// OwnerDispute is the count where two descriptors' lines split with a transfer there: neither is newer,
// and the two steps are an owner dispute the reader holds as evidence (4.3, 11.2)
func (d *Descriptor) OwnerDispute(other *Descriptor) (uint16, bool) {
	if d.Cid != other.Cid {
		return 0, false
	}
	for i := range min(len(d.Rotations), len(other.Rotations)) {
		a, b := d.Rotations[i], other.Rotations[i]
		if a.ID() == b.ID() {
			continue
		}
		if a.Type() == TypeTransfer || b.Type() == TypeTransfer {
			return a.Pos().Rotations, true
		}
		return 0, false
	}
	return 0, false
}

// Time is the newest header time of the steps and starts a descriptor carries: the time the relay's clock
// hold reads, as a descriptor has none of its own (5.6)
func (d *Descriptor) Time() uint64 {
	var t uint64
	for _, e := range append(slices.Clone(d.Rotations), d.Starts...) {
		t = max(t, e.Header.Time)
	}
	return t
}

// NewerAt is NewerThan at the relay's clock: a descriptor whose time is more than D after it is kept and
// served but replaces no held descriptor until the clock is within D of its time (5.6)
func (d *Descriptor) NewerAt(held *Descriptor, now uint64) error {
	limit := now + clockAhead
	if limit < now {
		limit = ^uint64(0)
	}
	if d.Time() > limit {
		return NotNewer
	}
	return d.NewerThan(held)
}
