package relaycheck

// community identity and the owner chain (4)

const (
	genesisBodyLen  = 115
	rotationBodyLen = 140
	genesisWire     = 350
	rotationWire    = 375
)

type Genesis struct {
	OwnerKey      [32]byte
	ChainHead     [32]byte
	Salt          [16]byte
	CommunityType byte
	HistoryOn     bool
	// clock period P in seconds, zero with history on
	Period uint16
	body   []byte
}

// ParseGenesis reads a genesis body (4.1)
func ParseGenesis(b []byte) (*Genesis, error) {
	r := newReader(b)
	g := &Genesis{OwnerKey: r.a32(), ChainHead: r.a32()}
	copy(g.Salt[:], r.take(16))
	g.CommunityType = r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if g.CommunityType < 1 || g.CommunityType > 3 {
		return nil, Value
	}
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	h := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if h > 1 {
		return nil, Value
	}
	g.HistoryOn = h == 1
	g.Period = r.u16()
	if err := r.zeros(30); err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := CheckKey(g.OwnerKey[:]); err != nil {
		return nil, err
	}
	if g.ChainHead == [32]byte{} {
		return nil, Commitment
	}
	ok := g.Period == 0
	if !g.HistoryOn {
		ok = g.Period == 300 || g.Period == 900 || g.Period == 3600
	}
	if !ok {
		return nil, Period
	}
	g.body = b
	return g, nil
}

// Cid is H(LBL("genesis") || genesis body)
func (g *Genesis) Cid() [32]byte { return hl("genesis", g.body) }

// periodOf is floor(t / P) with history off, 0 with history on
func (g *Genesis) periodOf(t uint64) uint32 {
	if g.HistoryOn || g.Period == 0 {
		return 0
	}
	return uint32(t / uint64(g.Period))
}

// checkGenesis checks a genesis entry on its own: its header is fixed, so one body gives one entry id
func checkGenesis(e *Entry) (*Genesis, error) {
	if e.Type() != TypeGenesis {
		return nil, Value
	}
	g, err := ParseGenesis(e.Body)
	if err != nil {
		return nil, err
	}
	h := &e.Header
	if h.Flags != 0 || h.Cid != [32]byte{} || h.Pos != (Pos{}) || h.Prev != [32]byte{} || h.Time != 0 ||
		h.Epoch != [32]byte{} || h.Period != 0 || h.Signer != Kid(g.OwnerKey[:]) {
		return nil, Position
	}
	if !e.Trailer.Empty() {
		return nil, Trailer
	}
	if err := e.verifySig(g.OwnerKey[:]); err != nil {
		return nil, err
	}
	return g, nil
}

type Rotation struct {
	OwnerKey    [32]byte
	PQ          [32]byte
	Next        [32]byte
	VoidTerm    uint32
	VoidSeq     uint64
	Predecessor [32]byte
}

// ParseRotation reads a rotation body (4.2)
func ParseRotation(b []byte) (*Rotation, error) {
	r := newReader(b)
	x := &Rotation{OwnerKey: r.a32(), PQ: r.a32(), Next: r.a32(), VoidTerm: r.u32(), VoidSeq: r.u64(), Predecessor: r.a32()}
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := CheckKey(x.OwnerKey[:]); err != nil {
		return nil, err
	}
	return x, nil
}

func (x *Rotation) commitment() [32]byte { return hl("owner chain", x.OwnerKey[:], x.PQ[:], x.Next[:]) }

// voidPos of rotation k: objects O_k-1 signed at or after it are void (OW-3)
func (x *Rotation) voidPos(k uint16) Pos { return Pos{k - 1, x.VoidTerm, x.VoidSeq} }

// checkRotation checks rotation k against the commitment c_k it opens and the version before it
func checkRotation(e *Entry, cid, commitment, predecessor [32]byte) (*Rotation, error) {
	h := &e.Header
	if h.Type != TypeRotation || h.Flags != 0 {
		return nil, Value
	}
	k := h.Pos.Rotations
	if k == 0 || k > capRotations || h.Pos.Term != 0 || h.Pos.Seq != 0 {
		return nil, Position
	}
	if h.Cid != cid {
		return nil, Cid
	}
	if h.Epoch != [32]byte{} || h.Period != 0 {
		return nil, Epoch
	}
	x, err := ParseRotation(e.Body)
	if err != nil {
		return nil, err
	}
	if h.Prev != x.Predecessor || x.Predecessor != predecessor {
		return nil, Predecessor
	}
	if x.commitment() != commitment {
		return nil, Commitment
	}
	if k == capRotations && x.Next != [32]byte{} {
		return nil, Commitment
	}
	if !e.Trailer.Empty() {
		return nil, Trailer
	}
	if err := e.verifySig(x.OwnerKey[:]); err != nil {
		return nil, err
	}
	return x, nil
}

const transferBodyLen = 254

// Transfer is an owner transfer at count n (4.3): it reveals O_n of the chain in force, names the new
// owner's key, chain head and salt, and the head the hand-over rests on
type Transfer struct {
	Revealed [32]byte
	PQ       [32]byte
	// the old chain's next commitment, used only to check c_n
	Next [32]byte
	// the entry the pin rests on, at count n-1; what O(n-1) signs after it is void
	BasePos     Pos
	BaseID      [32]byte
	Predecessor [32]byte
	NewOwner    [32]byte
	NewHead     [32]byte
	NewSalt     [16]byte
}

// ParseTransfer reads a transfer body (4.3)
func ParseTransfer(b []byte) (*Transfer, error) {
	r := newReader(b)
	x := &Transfer{Revealed: r.a32(), PQ: r.a32(), Next: r.a32()}
	x.BasePos = Pos{r.u16(), r.u32(), r.u64()}
	x.BaseID, x.Predecessor, x.NewOwner, x.NewHead = r.a32(), r.a32(), r.a32(), r.a32()
	copy(x.NewSalt[:], r.take(16))
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := CheckKey(x.Revealed[:]); err != nil {
		return nil, err
	}
	if err := CheckKey(x.NewOwner[:]); err != nil {
		return nil, err
	}
	// a base at the last seq would leave the step without a void position
	if x.BasePos.Seq == ^uint64(0) {
		return nil, Position
	}
	if x.Next == [32]byte{} || x.NewHead == [32]byte{} {
		return nil, Commitment
	}
	if x.NewOwner == x.Revealed {
		return nil, Value
	}
	return x, nil
}

func (x *Transfer) commitment() [32]byte { return hl("owner chain", x.Revealed[:], x.PQ[:], x.Next[:]) }

// voidPos is one past the base head: what O(n-1) signs from there on is void (OW-3)
func (x *Transfer) voidPos() Pos { return Pos{x.BasePos.Rotations, x.BasePos.Term, x.BasePos.Seq + 1} }

// checkPin: an owner start at the transfer's count under the new owner key, naming the transfer and
// resting on its base head, term above the base's. a later void of the start does not unpin it
func checkPin(x *Transfer, tid, cid [32]byte, n uint16, pin *Entry) (*StartBody, error) {
	if pin.Pos().Rotations != n || pin.Header.Prev != x.BaseID {
		return nil, TermStart
	}
	return checkOwnerStart(pin, ownerCtx{cid: cid, ownerKey: x.NewOwner[:], baseTerm: int64(x.BasePos.Term),
		pinnedOK: func(p [32]byte) bool { return p == tid }})
}

// checkTransferAlone checks a transfer on its own: structure, the base head at the count below, the
// signature under the key it reveals, a trailer of the pin alone, and the pin where it is carried
func checkTransferAlone(e *Entry, cid [32]byte) (*Transfer, error) {
	h := &e.Header
	if h.Type != TypeTransfer || h.Flags != 0 {
		return nil, Value
	}
	n := h.Pos.Rotations
	if n == 0 || n >= capRotations || h.Pos.Term != 0 || h.Pos.Seq != 0 {
		return nil, Position
	}
	if h.Cid != cid {
		return nil, Cid
	}
	if h.Epoch != [32]byte{} || h.Period != 0 {
		return nil, Epoch
	}
	x, err := ParseTransfer(e.Body)
	if err != nil {
		return nil, err
	}
	// the base is at the count below; at term 0 only the genesis, so a transfer above count 1 never rests
	// on a rotation, which no start can rest on
	if x.BasePos.Rotations != n-1 ||
		(x.BasePos.Term == 0 && (n > 1 || x.BasePos != (Pos{}) || x.BaseID != x.Predecessor)) {
		return nil, Position
	}
	if h.Prev != x.Predecessor {
		return nil, Predecessor
	}
	t := &e.Trailer
	if t.HasCosig || len(t.Votes) > 0 || t.TriggerKind != 0 {
		return nil, Trailer
	}
	if err := e.verifySig(x.Revealed[:]); err != nil {
		return nil, err
	}
	if t.Pin != nil {
		if _, err := checkPin(x, e.ID(), cid, n, t.Pin); err != nil {
			return nil, err
		}
	}
	return x, nil
}

// checkTransfer checks transfer n on the step before it: the commitment in force, the predecessor id and
// O(n-1), which its new owner key must differ from. one in a descriptor carries no pin
func checkTransfer(e *Entry, cid, commitment, predecessor, prevOwner [32]byte) (*Transfer, error) {
	x, err := checkTransferAlone(e, cid)
	if err != nil {
		return nil, err
	}
	if x.Predecessor != predecessor {
		return nil, Predecessor
	}
	if x.commitment() != commitment {
		return nil, Commitment
	}
	if x.NewOwner == prevOwner {
		return nil, Value
	}
	return x, nil
}

// checkTransferPinned is a transfer as the control stream carries it: with its pin (4.3, 5.2)
func checkTransferPinned(e *Entry, cid, commitment, predecessor, prevOwner [32]byte) (*Transfer, error) {
	if e.Trailer.Pin == nil {
		return nil, Trailer
	}
	return checkTransfer(e, cid, commitment, predecessor, prevOwner)
}
