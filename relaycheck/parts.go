package relaycheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// what a relay checks of a part beyond its envelope (8.4): item sizes, the leaf list of top part 0, the
// digest header a digest's top part 0 carries (9.1), and the leaf a rebuild seal names (10.6)

const (
	digestHeaderLen = 428
	digestSigned    = 364
	leafItemLen     = 35
	wrapLen         = 52
	repairWrapLen   = 56
	sealItemLen     = 1466
	linkItemLen     = 112
	listEntryLen    = 68
	listPartMax     = 961
	listParts       = 16
	linksMax        = 64
	day             = 86400
)

// DigestHeader is the daily or running digest header in the prefix of top part 0 (9.1)
type DigestHeader struct {
	Type      byte
	Cid       [32]byte
	Rotations uint16
	Term      uint32
	Start     uint64
	End       uint64
	// the end ER's period
	EndPeriod uint32
	PartsRoot [32]byte
	List      bool
	Depth     byte
	ListLen   uint32
	Signer    [8]byte
	raw       []byte
}

// ParseDigestHeader reads a digest header: its window times as 9.1 fixes them, the list fields as 9.4
func ParseDigestHeader(b []byte) (*DigestHeader, error) {
	r := newReader(b)
	if v := r.u8(); r.err == nil && v != 1 {
		return nil, Version
	}
	x := &DigestHeader{Type: r.u8(), Cid: r.a32(), Rotations: r.u16(), Term: r.u32()}
	r.take(32)
	startPeriod := r.u32()
	r.take(32)
	endPeriod := r.u32()
	x.Start, x.End, x.EndPeriod = r.u64(), r.u64(), endPeriod
	headRot, headTerm := r.u16(), r.u32()
	r.take(8 + 32 + 16)
	x.PartsRoot = r.a32()
	r.take(16 + 112)
	list, depth := r.u8(), r.u8()
	x.ListLen = r.u32()
	x.Signer = r.a8()
	r.take(sigLen)
	if err := r.finish(); err != nil {
		return nil, err
	}
	if x.Type != 1 && x.Type != 2 {
		return nil, Value
	}
	// windows are UTC days; a running digest ends on a whole hour of its day, 01:00 to 23:00
	ok := x.Start%day == 0 && x.End > x.Start
	if x.Type == 1 {
		ok = ok && x.End == x.Start+day
	} else {
		ok = ok && x.End%3600 == 0 && x.End-x.Start >= 3600 && x.End-x.Start <= 23*3600
		// a running digest carries the list only at 03:00, 06:00 and so on to 21:00 (9.4)
		ok = ok && (list == 0 || (x.End%day/3600)%3 == 0)
	}
	// the window runs forward, and the keeper of the end head's term signs it
	ok = ok && startPeriod <= endPeriod && headRot == x.Rotations && headTerm == x.Term
	// a list present with no entries (a day without a rekey) is not refused: 9.4 leaves it open
	if !ok || list > 1 || depth == 0 || depth > maxDepth || (list == 0 && x.ListLen != 0) ||
		x.ListLen > listPartMax*listParts {
		return nil, Value
	}
	x.List, x.Depth = list == 1, depth
	x.raw = b
	return x, nil
}

// digestOf reads the digest header at the front of a top part 0's prefix
func digestOf(tp *Part) (*DigestHeader, error) {
	if len(tp.Prefix) < digestHeaderLen {
		return nil, Value
	}
	return ParseDigestHeader(tp.Prefix[:digestHeaderLen])
}

// ID is H(LBL("digest id") || bytes 0 to 363), without the signature (SIG-2)
func (x *DigestHeader) ID() [32]byte { return hl("digest id", x.raw[:digestSigned]) }

func (x *DigestHeader) verify(termKey []byte) error {
	if Kid(termKey) != x.Signer {
		return Signer
	}
	return verify(termKey, "digest", x.raw[:digestSigned], x.raw[digestSigned:])
}

// LeafEntry is one item of top part 0's leaf list: part type, bucket, index and the leaf hash of that part's
// items
type LeafEntry struct {
	Type, Bucket, Index byte
	Hash                [32]byte
}

// group of a part type under a parts root: wraps, voided epoch links, cover wraps, the missed-epoch list.
// rebuild seals are not under it
func partGroup(t byte) int {
	switch t {
	case PartRekey, PartDaily, PartRunning:
		return 0
	case PartLinks:
		return 1
	case PartCover:
		return 2
	case PartMissed:
		return 3
	}
	return -1
}

// the order of 8.4: by group, then the top bucket first, the other buckets ascending, each by index
func leafKey(e LeafEntry) [3]int {
	b := int(e.Bucket)
	if e.Bucket == 0xFF {
		b = -1
	}
	return [3]int{partGroup(e.Type), b, int(e.Index)}
}

func leafLess(a, b LeafEntry) bool {
	ka, kb := leafKey(a), leafKey(b)
	for i := range ka {
		if ka[i] != kb[i] {
			return ka[i] < kb[i]
		}
	}
	return false
}

// leafHash is the RFC 6962 leaf hash of a part's items
func leafHash(items []byte) [32]byte { return sha256.Sum256(append([]byte{0}, items...)) }

// treeOf is the RFC 6962 tree hash over leaf hashes
func treeOf(hs [][32]byte) [32]byte {
	switch len(hs) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return hs[0]
	}
	k := 1
	for k*2 < len(hs) {
		k *= 2
	}
	l, r := treeOf(hs[:k]), treeOf(hs[k:])
	return sha256.Sum256(append(append([]byte{1}, l[:]...), r[:]...))
}

// ParseLeafList reads a leaf list and checks it against the parts root: two or more items, in the order of
// 8.4, the parts of one (type, bucket) at indexes 0 to count - 1, and a tree hash equal to the root. want
// is the part count for a rekey, 0 where nothing fixes it (a digest)
func ParseLeafList(b []byte, root [32]byte, want int) ([]LeafEntry, error) {
	if len(b)%leafItemLen != 0 {
		return nil, Value
	}
	n := len(b) / leafItemLen
	if n < 2 || (want > 0 && n != want) {
		return nil, Value
	}
	out := make([]LeafEntry, n)
	hs := make([][32]byte, n)
	for i := range out {
		x := b[i*leafItemLen:]
		e := LeafEntry{Type: x[0], Bucket: x[1], Index: x[2]}
		copy(e.Hash[:], x[3:leafItemLen])
		if partGroup(e.Type) < 0 {
			return nil, Value
		}
		if i > 0 {
			p := out[i-1]
			if !leafLess(p, e) {
				return nil, Order
			}
			// a new (type, bucket) starts at index 0, and one goes on without a gap
			same := p.Type == e.Type && p.Bucket == e.Bucket
			if (same && e.Index != p.Index+1) || (!same && e.Index != 0) {
				return nil, Order
			}
		} else if e.Index != 0 {
			return nil, Order
		}
		out[i], hs[i] = e, e.Hash
	}
	if treeOf(hs) != root {
		return nil, Value
	}
	return out, nil
}

// ItemSize is the item size of a part of a rekey of this kind or a digest: every wrap of a repair is kind 4
// (8.2), a list part's one item is 18 + 68 n_i bytes with n_i = min(961, L - 961 i) (9.4)
func (p *Part) ItemSize(rekeyKind byte, listLen uint32) (int, error) {
	switch p.Type {
	case PartRekey:
		if rekeyKind == RekeyRepair {
			return repairWrapLen, nil
		}
		return wrapLen, nil
	case PartDaily, PartRunning, PartCover:
		return wrapLen, nil
	case PartRebuild:
		return sealItemLen, nil
	case PartLinks:
		return linkItemLen, nil
	case PartMissed:
		// list part i holds n_i entries; with an empty list part 0 holds none
		done := uint32(p.Index) * listPartMax
		if p.ItemCount != 1 || (done > 0 && listLen <= done) {
			return 0, Value
		}
		return 18 + listEntryLen*int(min(listPartMax, listLen-done)), nil
	}
	return 0, Value
}

// itemsOf splits the items at a fixed size and checks that the padding after them is zero and the part is
// the smallest size class that fits (8.7)
func (p *Part) itemsOf(n int) ([][]byte, error) {
	need := n * int(p.ItemCount)
	if need > len(p.Rest) {
		return nil, Truncated
	}
	if !allZero(p.Rest[need:]) {
		return nil, Padding
	}
	if sizeClass(len(p.raw)-len(p.Rest)+need) != len(p.raw) {
		return nil, Padding
	}
	out := make([][]byte, p.ItemCount)
	for i := range out {
		out[i] = p.Rest[i*n : (i+1)*n]
	}
	return out, nil
}

// ListItem is the one item of a list part (type 4) of a digest whose header says L list entries
func (p *Part) ListItem(listLen uint32) ([]byte, error) {
	if p.Type != PartMissed {
		return nil, Value
	}
	n, err := p.ItemSize(0, listLen)
	if err != nil {
		return nil, err
	}
	it, err := p.itemsOf(n)
	if err != nil {
		return nil, err
	}
	return it[0], nil
}

// isTop0 is top part 0: the part of the first group at bucket 0xFF, index 0, the one with a prefix
func (p *Part) isTop0() bool { return p.Bucket == 0xFF && p.Index == 0 && partGroup(p.Type) == 0 }

// partObject is what a part's object gives the checks: the parts root, the rekey part count (0 for a digest),
// the rekey kind, the list length, and the term key that signs the object's parts
type partObject struct {
	root    [32]byte
	parts   int
	kind    byte
	listLen uint32
	end     uint64
	digest  bool
	termKey [32]byte
}

// CheckPartWith checks a part as a member does without opening anything (8.4): the envelope, an object the
// relay holds that is valid or signed in its term, the signature under that term's key, the item sizes and
// zero padding, and, once it holds top part 0 (top, nil for none yet), the part's entry in its leaf list.
// a digest part needs its top part 0, which carries the digest header. a rebuild seal (type 6) is for a held
// kind 3 rekey and names in its window end the leaf its item starts with
func (j *Judgement) CheckPartWith(b, top []byte) (*Part, error) {
	p, err := ParsePart(b)
	if err != nil {
		return nil, err
	}
	if p.Cid != j.c.cid {
		return nil, Cid
	}
	var tp *Part
	if p.isTop0() {
		tp = p
	} else if top != nil {
		if tp, err = ParsePart(top); err != nil {
			return p, err
		}
		if !tp.isTop0() || tp.Object != p.Object || tp.Cid != p.Cid {
			return p, Value
		}
	}
	o, err := j.partObject(p, tp)
	if err != nil {
		return p, err
	}
	if err := p.Verify(o.termKey[:]); err != nil {
		return p, err
	}
	// a top part 0 handed in beside the part is checked as itself: its list labels are signed only there
	if tp != nil && tp != p {
		if err := tp.Verify(o.termKey[:]); err != nil {
			return p, err
		}
	}
	if o.digest && p.WindowEnd != o.end {
		return p, Value
	}
	n, err := p.ItemSize(o.kind, o.listLen)
	if err != nil {
		return p, err
	}
	items, err := p.itemsOf(n)
	if err != nil {
		return p, err
	}
	if p.Type == PartRebuild {
		if o.kind != RekeyRebuild || p.WindowEnd != uint64(binary.BigEndian.Uint32(items[0][:4])) {
			return p, Value
		}
		// not under the parts root (Amendment 9)
		p.Full = true
		return p, nil
	}
	// voided epoch links come with a repair only, at most 64 (8.1, 8.4)
	if p.Type == PartLinks && (o.kind != RekeyRepair || len(items) > linksMax) {
		return p, Value
	}
	// the wrap parts of one object are of one type: a digest is daily or running
	if tp != nil && partGroup(p.Type) == 0 && p.Type != tp.Type {
		return p, Value
	}
	if tp == nil {
		// checked without its place under the parts root: a relay keeps it, a member must not use it
		return p, nil
	}
	if err := checkLeaf(p, tp, o, bytes.Join(items, nil)); err != nil {
		return p, err
	}
	p.Full = true
	return p, nil
}

// CheckPart is CheckPartWith before the relay holds top part 0
func (j *Judgement) CheckPart(b []byte) (*Part, error) { return j.CheckPartWith(b, nil) }

// checkLeaf checks top part 0's leaf list against the root and finds the part's own entry in it
func checkLeaf(p, tp *Part, o partObject, items []byte) error {
	list := tp.Prefix
	if o.digest {
		if len(list) < digestHeaderLen {
			return Value
		}
		list = list[digestHeaderLen:]
	}
	if len(list) == 0 {
		// one part: the root is its own leaf hash, and it is top part 0. a rekey counts it, a digest counts none
		one := 1
		if o.digest {
			one = 0
		}
		if o.parts != one || p != tp || leafHash(items) != o.root {
			return Value
		}
		return nil
	}
	entries, err := ParseLeafList(list, o.root, o.parts)
	if err != nil {
		return err
	}
	// the list starts at top part 0 itself and names only the types of its object
	types := []byte{PartRekey, PartLinks}
	if o.digest {
		types = []byte{tp.Type, PartCover, PartMissed}
	}
	if f := entries[0]; f.Type != tp.Type || f.Bucket != 0xFF || f.Index != 0 {
		return Value
	}
	for _, e := range entries {
		if !bytes.Contains(types, []byte{e.Type}) {
			return Value
		}
	}
	count := 0
	var mine *LeafEntry
	for i, e := range entries {
		if e.Type == p.Type && e.Bucket == p.Bucket {
			count++
			if e.Index == p.Index {
				mine = &entries[i]
			}
		}
	}
	if mine == nil || int(p.Count) != count || mine.Hash != leafHash(items) {
		return Value
	}
	return nil
}

// partObject finds the object of a part: a held rekey for types 1, 6 and 7, the digest header top part 0
// carries for types 2 to 5
func (j *Judgement) partObject(p, tp *Part) (partObject, error) {
	var o partObject
	// valid: a digest's key must come from a start on the path (an earlier keeper's too) or kept, never a
	// refused or disputed one
	termKey := func(rt uint64, signer [8]byte, valid bool) bool {
		for i, k := range j.termKeys[rt] {
			sid := j.termStarts[rt][i]
			st := j.Starts[sid]
			ok := st == StartInForce || st == StartKept || slices.Contains(j.Path, sid)
			if Kid(k[:]) == signer && (!valid || ok) {
				o.termKey = k
				return true
			}
		}
		return false
	}
	switch p.Type {
	case PartRekey, PartRebuild, PartLinks:
		copies, ok := j.c.entries[p.Object]
		if !ok || copies[0].Type() != TypeRekey {
			return o, NotHeld
		}
		st := j.Objects[p.Object]
		if st != Valid && st != Kept && st != Signed {
			return o, NotHeld
		}
		h := &copies[0].Header
		rh, err := ParseRekeyHeader(copies[0].Body)
		if err != nil {
			return o, err
		}
		o.root, o.parts, o.kind = rh.PartsRoot, int(rh.PartCount), rh.Kind
		if !termKey(h.Pos.rt(), h.Signer, false) {
			return o, NotHeld
		}
		if tp != nil && rh.PartCount <= 1 && len(tp.Prefix) != 0 {
			return o, Value
		}
		return o, nil
	}
	// a digest part: the header is in the prefix of its top part 0
	if tp == nil {
		return o, NotHeld
	}
	dh, err := digestOf(tp)
	if err != nil {
		return o, err
	}
	if dh.Cid != j.c.cid {
		return o, Cid
	}
	// a digest's top part 0 is type 2 for a daily digest, 3 for a running one, never a rekey part
	if dh.ID() != p.Object || tp.Type != dh.Type+1 {
		return o, Value
	}
	if !termKey(Pos{dh.Rotations, dh.Term, 0}.rt(), dh.Signer, true) {
		return o, NotHeld
	}
	if err := dh.verify(o.termKey[:]); err != nil {
		return o, err
	}
	o.root, o.listLen, o.end, o.digest = dh.PartsRoot, dh.ListLen, dh.End, true
	if p.Type == PartMissed && !dh.List {
		return o, Value
	}
	return o, nil
}
