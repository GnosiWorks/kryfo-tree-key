package relaycheck

// the other clear objects a relay reads: heartbeat (11.1), rekey header (8.1), part envelope (8.4)

const heartbeatLen = 211

type Heartbeat struct {
	Cid       [32]byte
	HeadPos   Pos
	HeadID    [32]byte
	EREpoch   [32]byte
	ERPeriod  uint32
	Time      uint64
	KCV       [16]byte
	Signer    [8]byte
	Sig       [64]byte
	signedLen int
	raw       []byte
}

func ParseHeartbeat(b []byte) (*Heartbeat, error) {
	r := newReader(b)
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	x := &Heartbeat{Cid: r.a32()}
	x.HeadPos = Pos{r.u16(), r.u32(), r.u64()}
	x.HeadID = r.a32()
	x.EREpoch = r.a32()
	x.ERPeriod = r.u32()
	x.Time = r.u64()
	copy(x.KCV[:], r.take(16))
	x.Signer = r.a8()
	x.signedLen = r.at
	x.Sig = r.a64()
	if err := r.finish(); err != nil {
		return nil, err
	}
	x.raw = b
	return x, nil
}

func (x *Heartbeat) verify(pub []byte) error {
	if Kid(pub) != x.Signer {
		return Signer
	}
	return verify(pub, "heartbeat", x.raw[:x.signedLen], x.Sig[:])
}

// rekey kinds (8.1)
const (
	RekeyPath    = 1
	RekeyRepair  = 2
	RekeyRebuild = 3
	RekeyGrow    = 4
	maxDepth     = 18
	linkLen      = 80
)

type RekeyHeader struct {
	Salt         [16]byte
	Kind         byte
	DisplayEpoch uint32
	Depth        byte
	WrapCount    uint32
	PartCount    uint16
	PartsRoot    [32]byte
	ReadAuth     [32]byte
	KCV          [16]byte
	HasLink      bool
	Link         [linkLen]byte
}

// ParseRekeyHeader reads a rekey body (8.1) with the rust core's checks on depth and counts
func ParseRekeyHeader(b []byte) (*RekeyHeader, error) {
	if len(b) > 109+linkLen {
		return nil, Trailing
	}
	r := newReader(b)
	x := &RekeyHeader{}
	copy(x.Salt[:], r.take(16))
	x.Kind = r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if x.Kind < RekeyPath || x.Kind > RekeyGrow {
		return nil, Value
	}
	x.DisplayEpoch = r.u32()
	x.Depth = r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if x.Depth == 0 || x.Depth > maxDepth {
		return nil, Value
	}
	x.WrapCount = r.u32()
	x.PartCount = r.u16()
	if r.err != nil {
		return nil, r.err
	}
	// a repair's voided epoch link parts hold no wraps, so only the other kinds tie the two counts
	if x.Kind != RekeyRepair && ((x.WrapCount == 0) != (x.PartCount == 0) || uint32(x.PartCount) > x.WrapCount) {
		return nil, Value
	}
	if x.Kind == RekeyGrow && (x.WrapCount != 2 || x.PartCount != 1) {
		return nil, Value
	}
	// a repair wraps for at least one member, in parts of one wrap or more, beside at most one type 7 part
	if x.Kind == RekeyRepair && (x.WrapCount == 0 || x.PartCount == 0 || uint64(x.PartCount) > uint64(x.WrapCount)+1) {
		return nil, Value
	}
	x.PartsRoot = r.a32()
	x.ReadAuth = r.a32()
	copy(x.KCV[:], r.take(16))
	n := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	switch n {
	case 0:
	case linkLen:
		x.HasLink = true
		copy(x.Link[:], r.take(linkLen))
	default:
		return nil, Value
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return x, nil
}

// part types (8.4)
const (
	PartRekey   = 1
	PartDaily   = 2
	PartRunning = 3
	PartMissed  = 4
	PartCover   = 5
	PartRebuild = 6
	PartLinks   = 7
)

type Part struct {
	Type      byte
	Cid       [32]byte
	Object    [32]byte
	WindowEnd uint64
	Bucket    byte
	Index     byte
	Count     byte
	ItemCount uint16
	Prefix    []byte
	// items and padding: where the items end is the part type's to say
	Rest []byte
	Sig  [64]byte
	// set by CheckPartWith only when the part passed every check, its place under the parts root included (a
	// rebuild seal is not under it); false for a part without its top part 0, which a relay keeps pending
	Full bool
	raw  []byte
}

// ParsePart reads a part envelope (8.4): one size class, at most 64 KB, the bucket its type allows. the
// items are not read here: their sizes come from the part type
func ParsePart(b []byte) (*Part, error) {
	if len(b) > capPart {
		return nil, Cap
	}
	if len(b) < 81+sigLen || sizeClass(len(b)) != len(b) {
		return nil, Padding
	}
	r := newReader(b[:len(b)-sigLen])
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	p := &Part{Type: r.u8(), raw: b}
	if p.Type < PartRekey || p.Type > PartLinks {
		return nil, Value
	}
	p.Cid = r.a32()
	p.Object = r.a32()
	p.WindowEnd = r.u64()
	p.Bucket = r.u8()
	p.Index = r.u8()
	p.Count = r.u8()
	p.ItemCount = r.u16()
	if r.err != nil {
		return nil, r.err
	}
	if !bucketOK(p) || p.Count == 0 || p.Index >= p.Count {
		return nil, Value
	}
	// a rekey's wrap and link parts carry no window end (8.4)
	if (p.Type == PartRekey || p.Type == PartLinks) && p.WindowEnd != 0 {
		return nil, Value
	}
	m := int(r.u16())
	p.Prefix = r.take(m)
	if r.err != nil {
		return nil, r.err
	}
	// only top part 0 of the first group has a prefix
	top0 := p.Bucket == 0xFF && p.Index == 0 && p.Type <= PartRunning
	if m > 0 && !top0 {
		return nil, Value
	}
	p.Rest = b[r.at : len(b)-sigLen]
	copy(p.Sig[:], b[len(b)-sigLen:])
	return p, nil
}

func bucketOK(p *Part) bool {
	switch p.Type {
	case PartMissed:
		return p.Bucket == 0xFD
	case PartRebuild:
		return p.Bucket == 0xFE && p.Index == 0 && p.Count == 1 && p.ItemCount == 1
	case PartLinks:
		return p.Bucket == 0xFF && p.Index == 0 && p.Count == 1
	}
	return p.Bucket <= 63 || p.Bucket == 0xFF
}

// Items splits the items where the part type and the rekey kind fix their size and checks that the padding
// after them is zero (8.7). a list part's item size comes from its digest header: ListItem
func (p *Part) Items(rekeyKind byte) ([][]byte, error) {
	if p.Type == PartMissed {
		return nil, Unsupported
	}
	n, err := p.ItemSize(rekeyKind, 0)
	if err != nil {
		return nil, err
	}
	return p.itemsOf(n)
}

// Verify checks the part's signature under the term key of its object's term
func (p *Part) Verify(termKey []byte) error {
	// a part not read by ParsePart has no signed bytes
	if len(p.raw) < sigLen {
		return Truncated
	}
	return verify(termKey, "part", p.raw[:len(p.raw)-sigLen], p.Sig[:])
}

// door event content (10.1), 3,584 B: the relay reads its clear part only
const (
	doorContentLen = 3584
	encLen         = 1120
	tokenLen       = 354
	GateWork       = 1
	GateToken      = 2
)

type DoorContent struct {
	DoorKid [8]byte
	Day     uint32
	Gate    byte
	// nonce and difficulty, or the RFC 9578 token, as bytes
	GateBytes []byte
	Enc       []byte
	// the HPKE ciphertext, zero-padded inside the seal to the end of the content
	Sealed []byte
}

// work is w = H(LBL("door pow") || cid || door key id || day u32 || H(LBL("door sealed") || enc ||
// ciphertext) || nonce) of a gate type 1 content (10.1)
func (d *DoorContent) work(cid [32]byte) [32]byte {
	sealed := hl("door sealed", d.Enc, d.Sealed)
	return hl("door pow", cid[:], d.DoorKid[:], put32(nil, d.Day), sealed[:], d.GateBytes[:16])
}

// zeroBits counts the leading zero bits from the top bit of byte 0
func zeroBits(w [32]byte) int {
	n := 0
	for _, b := range w {
		if b != 0 {
			for b&0x80 == 0 {
				n++
				b <<= 1
			}
			return n
		}
		n += 8
	}
	return n
}

// ParseDoorContent reads the clear part of a door event in the core's order
func ParseDoorContent(b []byte) (*DoorContent, error) {
	if len(b) < doorContentLen {
		return nil, Truncated
	}
	if len(b) > doorContentLen {
		return nil, Trailing
	}
	r := newReader(b)
	if r.u8() != 1 {
		return nil, Version
	}
	d := &DoorContent{DoorKid: r.a8(), Day: r.u32(), Gate: r.u8()}
	switch d.Gate {
	case GateWork:
		d.GateBytes = r.take(17)
	case GateToken:
		d.GateBytes = r.take(tokenLen)
	default:
		return nil, RefusedType
	}
	d.Enc = r.take(encLen)
	d.Sealed = r.b[r.at:]
	return d, r.err
}

// CheckDoor checks a door event against the descriptor before the relay stores it: it names one of the
// three door keys and that key's day, and a proof of work gate holds its work (10.1): a difficulty byte at
// least the descriptor's for proof of work alone, and that many leading zero bits. a token is the profile's
func (d *Descriptor) CheckDoor(b []byte) (*DoorContent, error) {
	c, err := ParseDoorContent(b)
	if err != nil {
		return nil, err
	}
	named := false
	for _, k := range d.DoorKeys {
		if Kid(k.Public) == c.DoorKid {
			named = true
			if k.Day != c.Day {
				continue
			}
			if c.Gate == GateWork {
				diff := c.GateBytes[16]
				if diff < d.PowAlone || zeroBits(c.work(d.Cid)) < int(diff) {
					return c, Value
				}
			}
			return c, nil
		}
	}
	if named {
		return c, Value
	}
	return c, NotHeld
}

// mention wrap content (8.8), 1,280 B, and the clear post header (8.6), 85 B: the relay can check only their
// size and version. who may write to an address is the profile's posting rule
const (
	mentionWrapLen = 1280
	postHeaderLen  = 85
)

type MentionWrap struct {
	Address [16]byte
	Day     uint32
}

func ParseMentionWrap(b []byte) (*MentionWrap, error) {
	if len(b) < mentionWrapLen {
		return nil, Truncated
	}
	if len(b) > mentionWrapLen {
		return nil, Trailing
	}
	if b[0] != 1 {
		return nil, Version
	}
	m := &MentionWrap{Day: uint32(b[17])<<24 | uint32(b[18])<<16 | uint32(b[19])<<8 | uint32(b[20])}
	copy(m.Address[:], b[1:17])
	return m, nil
}

type PostHeader struct {
	EREpoch    [32]byte
	ERPeriod   uint32
	PostID     [16]byte
	Commitment [32]byte
}

func ParsePostHeader(b []byte) (*PostHeader, error) {
	r := newReader(b)
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	p := &PostHeader{EREpoch: r.a32(), ERPeriod: r.u32()}
	copy(p.PostID[:], r.take(16))
	p.Commitment = r.a32()
	if err := r.finish(); err != nil {
		return nil, err
	}
	return p, nil
}
