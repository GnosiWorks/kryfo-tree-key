package relaycheck

import "bytes"

// the chain entry (5): 169 B header, wire form, trailer, entry id (SIG-2)
const (
	headerLen = 169
	prefixLen = 133
	sigLen    = 64
	// header, signature and the trailer length
	overhead = headerLen + sigLen + 2
	saltLen  = 16
	tagLen   = 16
)

// entry types (5.4)
const (
	TypeGenesis          = 0x01
	TypeRotation         = 0x02
	TypeTermStart        = 0x03
	TypeRequests         = 0x04
	TypeCheckpoint       = 0x05
	TypeContinuity       = 0x06
	TypeDispute          = 0x07
	TypeTransfer         = 0x08
	TypeRekey            = 0x0A
	TypeOwnerVoid        = 0x0D
	TypePeriodCorrection = 0x0E
	TypeNoticeKey        = 0x80
)

// TypeClass is what a version 1 device does with an entry type (5.4, outline 12)
type TypeClass int

const (
	Known TypeClass = iota
	// 0x80 and up: kept in order, body not read
	Skippable
	// reserved and refused, 0x0D to 0x0F
	Refused
	// unknown below 0x80: update needed
	Unknown
)

func ClassOf(t byte) TypeClass {
	switch {
	case t >= 0x01 && t <= 0x08 || t == 0x0A:
		return Known
	case t >= 0x0D && t <= 0x0F:
		return Refused
	case t >= 0x80:
		return Skippable
	}
	return Unknown
}

func isSealed(t byte) bool {
	return t == TypeRequests || t == TypeCheckpoint || t == TypeContinuity || t == TypeDispute
}

// Pos is a chain position, ordered by (rotations, term, seq) as numbers
type Pos struct {
	Rotations uint16
	Term      uint32
	Seq       uint64
}

func (a Pos) Less(b Pos) bool {
	if a.Rotations != b.Rotations {
		return a.Rotations < b.Rotations
	}
	if a.Term != b.Term {
		return a.Term < b.Term
	}
	return a.Seq < b.Seq
}

// rt is (rotations, term) as one ordered number
func (a Pos) rt() uint64 { return uint64(a.Rotations)<<32 | uint64(a.Term) }

type Header struct {
	Type     byte
	Flags    byte
	Cid      [32]byte
	Pos      Pos
	Prev     [32]byte
	Time     uint64
	Epoch    [32]byte
	Period   uint32
	Signer   [8]byte
	BodyLen  uint32
	BodyHash [32]byte
	raw      [headerLen]byte
}

func readHeader(r *reader) (Header, error) {
	var h Header
	start := r.at
	v := r.u8()
	if r.err != nil {
		return h, r.err
	}
	if v != 1 {
		return h, Version
	}
	h.Type = r.u8()
	h.Flags = r.u8()
	if r.err != nil {
		return h, r.err
	}
	if h.Flags&^1 != 0 {
		return h, Reserved
	}
	h.Cid = r.a32()
	h.Pos.Rotations = r.u16()
	h.Pos.Term = r.u32()
	h.Pos.Seq = r.u64()
	h.Prev = r.a32()
	h.Time = r.u64()
	h.Epoch = r.a32()
	h.Period = r.u32()
	h.Signer = r.a8()
	h.BodyLen = r.u32()
	if r.err != nil {
		return h, r.err
	}
	if h.BodyLen > capBody {
		return h, Cap
	}
	h.BodyHash = r.a32()
	if r.err != nil {
		return h, r.err
	}
	copy(h.raw[:], r.b[start:r.at])
	return h, nil
}

// ParseHeader reads exactly one 169 B header
func ParseHeader(b []byte) (Header, error) {
	if len(b) < headerLen {
		return Header{}, Truncated
	}
	if len(b) > headerLen {
		return Header{}, Trailing
	}
	return readHeader(newReader(b))
}

func (h *Header) Bytes() []byte { return h.raw[:] }

func (h *Header) prefix() []byte { return h.raw[:prefixLen] }

// trigger kinds in trailer tag 3
const (
	triggerHandOff = 1
	triggerLost    = 2
)

type Vote struct {
	Index byte
	Sig   [64]byte
}

// EntryTrailer holds the signed objects that prove an entry valid but are outside its id (5.2)
type EntryTrailer struct {
	HasCosig    bool
	CosigKid    [8]byte
	CosigSig    [64]byte
	Votes       []Vote
	TriggerKind byte // 0 none
	// hand-off signature, or the lost report's signature
	TriggerSig [64]byte
	// a lost report's time and signer kid
	LostTime   uint64
	LostSigner [8]byte
	// an owner transfer's pin (tag 4): the new owner's first start, with an empty trailer (4.3)
	Pin *Entry
}

func (t *EntryTrailer) Empty() bool {
	return !t.HasCosig && len(t.Votes) == 0 && t.TriggerKind == 0 && t.Pin == nil
}

func (t *EntryTrailer) encode() []byte {
	var v []byte
	if t.HasCosig {
		v = append(v, 1)
		v = put16(v, 72)
		v = append(v, t.CosigKid[:]...)
		v = append(v, t.CosigSig[:]...)
	}
	if len(t.Votes) > 0 {
		v = append(v, 2)
		v = put16(v, uint16(1+65*len(t.Votes)))
		v = append(v, byte(len(t.Votes)))
		for _, x := range t.Votes {
			v = append(v, x.Index)
			v = append(v, x.Sig[:]...)
		}
	}
	switch t.TriggerKind {
	case triggerHandOff:
		v = append(v, 3)
		v = put16(v, 65)
		v = append(v, triggerHandOff)
		v = append(v, t.TriggerSig[:]...)
	case triggerLost:
		// bytes 39 to 118 of the standalone report as they are: time, signer kid, signature
		v = append(v, 3)
		v = put16(v, 81)
		v = append(v, triggerLost)
		v = put64(v, t.LostTime)
		v = append(v, t.LostSigner[:]...)
		v = append(v, t.TriggerSig[:]...)
	}
	if t.Pin != nil {
		v = append(v, 4)
		v = put16(v, uint16(len(t.Pin.Wire)))
		v = append(v, t.Pin.Wire...)
	}
	return v
}

// ParseTrailer reads the items in ascending tag order, each tag once, every one known (5.2). vote indices
// are ascending without repeats (1.1)
func ParseTrailer(b []byte) (EntryTrailer, error) {
	var t EntryTrailer
	if len(b) > capTrailer {
		return t, Cap
	}
	r := newReader(b)
	last := byte(0)
	for r.left() > 0 {
		tag := r.u8()
		if tag <= last {
			return t, Tag
		}
		last = tag
		n := int(r.u16())
		body := r.take(n)
		if r.err != nil {
			return t, r.err
		}
		it := newReader(body)
		switch tag {
		case 1:
			t.HasCosig = true
			t.CosigKid = it.a8()
			t.CosigSig = it.a64()
		case 2:
			count := int(it.u8())
			if it.err != nil {
				return t, it.err
			}
			if count == 0 || count > capVoters {
				return t, Votes
			}
			for range count {
				i := it.u8()
				if it.err != nil {
					return t, it.err
				}
				if int(i) >= capVoters {
					return t, Votes
				}
				if len(t.Votes) > 0 && t.Votes[len(t.Votes)-1].Index >= i {
					return t, Order
				}
				s := it.a64()
				if it.err != nil {
					return t, it.err
				}
				t.Votes = append(t.Votes, Vote{Index: i, Sig: s})
			}
		case 3:
			k := it.u8()
			if it.err != nil {
				return t, it.err
			}
			switch k {
			case triggerHandOff:
				t.TriggerSig = it.a64()
			case triggerLost:
				// time before the signer kid, a plain slice of the standalone report (6.6)
				t.LostTime = it.u64()
				t.LostSigner = it.a8()
				t.TriggerSig = it.a64()
			default:
				return t, Trigger
			}
			t.TriggerKind = k
		case 4:
			pin, err := readEntry(it)
			if err != nil {
				return t, err
			}
			// the pin travels alone: a trailer inside a trailer is refused
			if !pin.Trailer.Empty() {
				return t, Trailer
			}
			t.Pin = pin
		default:
			return t, Tag
		}
		if err := it.finish(); err != nil {
			return t, err
		}
	}
	return t, nil
}

// Entry is one entry in wire form: header || body || signature || trailer length u16 || trailer
type Entry struct {
	Header  Header
	Body    []byte
	Sig     [64]byte
	Trailer EntryTrailer
	// the bytes it was read from
	Wire []byte
	id   [32]byte
}

func readEntry(r *reader) (*Entry, error) {
	start := r.at
	h, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	body := r.take(int(h.BodyLen))
	if r.err != nil {
		return nil, r.err
	}
	if hl("body", body) != h.BodyHash {
		return nil, Body
	}
	sig := r.a64()
	n, err := r.lenU16(capTrailer)
	if err != nil {
		return nil, err
	}
	tb := r.take(n)
	if r.err != nil {
		return nil, r.err
	}
	t, err := ParseTrailer(tb)
	if err != nil {
		return nil, err
	}
	// one meaning, one encoding: the trailer re-encodes to the bytes it came from
	if !bytes.Equal(t.encode(), tb) {
		return nil, Trailer
	}
	e := &Entry{Header: h, Body: body, Sig: sig, Trailer: t, Wire: r.b[start:r.at]}
	e.id = hl("entry", h.raw[:], body)
	return e, nil
}

// ParseEntry reads one wire entry with nothing left over
func ParseEntry(b []byte) (*Entry, error) {
	r := newReader(b)
	e, err := readEntry(r)
	if err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return e, nil
}

// ID is H(LBL("entry") || header || body); signature and trailer are not in it (SIG-2)
func (e *Entry) ID() [32]byte { return e.id }

func (e *Entry) Pos() Pos { return e.Header.Pos }

func (e *Entry) Type() byte { return e.Header.Type }

// verifySig checks the signer kid and the entry signature under 2.1
func (e *Entry) verifySig(pub []byte) error {
	if Kid(pub) != e.Header.Signer {
		return Signer
	}
	return verify(pub, "entry sig", e.Header.raw[:], e.Sig[:])
}
