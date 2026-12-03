package relaycheck

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// parts beyond the envelope (8.4): repair items of 56 B, list part item sizes (9.4), the leaf list of top
// part 0, digest parts under their header (9.1), and the leaf of a rebuild seal (10.6)

type partSpec struct {
	typ                  byte
	object               [32]byte
	end                  uint64
	bucket, index, count byte
	n                    uint16
	prefix, items        []byte
}

func makePart(cid [32]byte, s partSpec, k keypair) []byte {
	v := append([]byte{1, s.typ}, cid[:]...)
	v = append(v, s.object[:]...)
	v = put64(v, s.end)
	v = append(v, s.bucket, s.index, s.count)
	v = put16(v, s.n)
	v = put16(v, uint16(len(s.prefix)))
	v = append(append(v, s.prefix...), s.items...)
	v = append(v, make([]byte, sizeClass(len(v)+sigLen)-sigLen-len(v))...)
	return append(v, k.sign("part", v)...)
}

func rekeyBody(kind, depth byte, wraps uint32, parts uint16, root [32]byte) []byte {
	v := append(bytes.Repeat([]byte{0x5A}, 16), kind)
	v = put32(v, 2)
	v = append(v, depth)
	v = put32(v, wraps)
	v = put16(v, parts)
	v = append(v, root[:]...)
	v = append(v, make([]byte, 48)...)
	return append(append(v, linkLen), make([]byte, linkLen)...)
}

type partWorld struct {
	b   base
	tk1 keypair
	c   *Chain
	j   *Judgement
	// the entry the next rekey rests on, and the epoch in force after it
	at    *Entry
	epoch [32]byte
}

func newPartWorld(t *testing.T) *partWorld {
	b := baseChain(t)
	w := &partWorld{b: b, tk1: keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["term key 1 seed"]))}
	w.c = chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs)
	w.at = mustEntry(t, b.reqs)
	w.epoch = w.at.Header.Epoch
	return w
}

// rekey adds a rekey of this body after the head and judges the chain
func (w *partWorld) rekey(t *testing.T, body []byte) [32]byte {
	rk := build(hdr{typ: TypeRekey, cid: w.b.cid, pos: Pos{0, 1, w.at.Pos().Seq + 1}, prev: w.at.ID(),
		time: w.at.Header.Time + 60, epoch: w.epoch}, body, w.tk1, nil)
	if _, err := w.c.Add(rk); err != nil {
		t.Fatal(err)
	}
	w.j = w.c.Judge(1_796_000_000)
	if w.j.Head != idOf(rk) {
		t.Fatal("rekey not on the chain")
	}
	w.at, w.epoch = mustEntry(t, rk), idOf(rk)
	return idOf(rk)
}

func junk(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }

// a path rekey of three parts: top part 0 with the leaf list, one part each in buckets 16 and 50
func TestLeafListOfTopPart0(t *testing.T) {
	w := newPartWorld(t)
	top, b16, b50 := junk(2*wrapLen, 1), junk(wrapLen, 2), junk(3*wrapLen, 3)
	root := treeOf([][32]byte{leafHash(top), leafHash(b16), leafHash(b50)})
	id := w.rekey(t, rekeyBody(RekeyPath, 8, 6, 3, root))
	list := func(es ...LeafEntry) []byte {
		var v []byte
		for _, e := range es {
			v = append(append(v, e.Type, e.Bucket, e.Index), e.Hash[:]...)
		}
		return v
	}
	good := list(LeafEntry{PartRekey, 0xFF, 0, leafHash(top)}, LeafEntry{PartRekey, 16, 0, leafHash(b16)},
		LeafEntry{PartRekey, 50, 0, leafHash(b50)})
	cid := w.b.cid
	tp := makePart(cid, partSpec{PartRekey, id, 0, 0xFF, 0, 1, 2, good, top}, w.tk1)
	p16 := makePart(cid, partSpec{PartRekey, id, 0, 16, 0, 1, 1, nil, b16}, w.tk1)
	p50 := makePart(cid, partSpec{PartRekey, id, 0, 50, 0, 1, 3, nil, b50}, w.tk1)
	for i, p := range [][]byte{tp, p16, p50} {
		if _, err := w.j.CheckPartWith(p, tp); err != nil {
			t.Fatalf("part %d: %v", i, err)
		}
	}
	// before top part 0 arrives a bucket part passes on its envelope, items and signature
	if _, err := w.j.CheckPart(p16); err != nil {
		t.Fatal(err)
	}
	bad := slices.Clone(p16)
	bad[81] ^= 1
	bad = append(bad[:len(bad)-sigLen], w.tk1.sign("part", bad[:len(bad)-sigLen])...)
	if _, err := w.j.CheckPartWith(bad, tp); err != Value {
		t.Fatalf("an item byte changed: %v", err)
	}
	cases := []struct {
		name string
		list []byte
		want Code
	}{
		{"a list that does not hash to the root", list(LeafEntry{PartRekey, 0xFF, 0, leafHash(top)},
			LeafEntry{PartRekey, 16, 0, leafHash(b50)}, LeafEntry{PartRekey, 50, 0, leafHash(b16)}), Value},
		{"two items for part count 3", list(LeafEntry{PartRekey, 0xFF, 0, leafHash(top)},
			LeafEntry{PartRekey, 16, 0, leafHash(b16)}), Value},
		{"buckets out of order", list(LeafEntry{PartRekey, 0xFF, 0, leafHash(top)},
			LeafEntry{PartRekey, 50, 0, leafHash(b50)}, LeafEntry{PartRekey, 16, 0, leafHash(b16)}), Order},
		{"an index gap", list(LeafEntry{PartRekey, 0xFF, 0, leafHash(top)},
			LeafEntry{PartRekey, 16, 1, leafHash(b16)}, LeafEntry{PartRekey, 50, 0, leafHash(b50)}), Order},
		{"half an item", good[:len(good)-1], Value},
	}
	for _, c := range cases {
		tp2 := makePart(cid, partSpec{PartRekey, id, 0, 0xFF, 0, 1, 2, c.list, top}, w.tk1)
		if _, err := w.j.CheckPartWith(p16, tp2); err != c.want {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	// a bucket part whose count says two parts where the list has one
	p16b := makePart(cid, partSpec{PartRekey, id, 0, 16, 0, 2, 1, nil, b16}, w.tk1)
	if _, err := w.j.CheckPartWith(p16b, tp); err != Value {
		t.Fatalf("count: %v", err)
	}
	if _, err := w.j.CheckPartWith(makePart(cid, partSpec{PartRekey, id, 0, 50, 0, 1, 3, nil, b50},
		keyOf(fill(0x99))), tp); err != Signature {
		t.Fatalf("another term key: %v", err)
	}
	// a prefix on a bucket part
	if _, err := w.j.CheckPart(makePart(cid, partSpec{PartRekey, id, 0, 16, 0, 1, 1, good, b16}, w.tk1)); err != Value {
		t.Fatalf("prefix on a bucket part: %v", err)
	}
	// a one-part rekey's top part carries no list
	one := w.rekey(t, rekeyBody(RekeyPath, 8, 2, 1, leafHash(top)))
	if _, err := w.j.CheckPart(makePart(cid, partSpec{PartRekey, one, 0, 0xFF, 0, 1, 2, nil, top}, w.tk1)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.j.CheckPart(makePart(cid, partSpec{PartRekey, one, 0, 0xFF, 0, 1, 2, good, top}, w.tk1)); err != Value {
		t.Fatalf("a list on a one-part rekey: %v", err)
	}
}

// every wrap of a repair is kind 4: 56 B items, and its voided epoch links (type 7) in their own group
func TestRepairPartItems(t *testing.T) {
	w := newPartWorld(t)
	wraps, links := junk(3*repairWrapLen, 4), junk(2*linkItemLen, 5)
	root := treeOf([][32]byte{leafHash(wraps), leafHash(links)})
	id := w.rekey(t, rekeyBody(RekeyRepair, 8, 3, 2, root))
	list := append(append([]byte{PartRekey, 0xFF, 0}, func() []byte { h := leafHash(wraps); return h[:] }()...),
		append([]byte{PartLinks, 0xFF, 0}, func() []byte { h := leafHash(links); return h[:] }()...)...)
	tp := makePart(w.b.cid, partSpec{PartRekey, id, 0, 0xFF, 0, 1, 3, list, wraps}, w.tk1)
	lp := makePart(w.b.cid, partSpec{PartLinks, id, 0, 0xFF, 0, 1, 2, nil, links}, w.tk1)
	for _, p := range [][]byte{tp, lp} {
		if _, err := w.j.CheckPartWith(p, tp); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := ParsePart(tp)
	if it, err := p.Items(RekeyRepair); err != nil || len(it) != 3 || len(it[0]) != repairWrapLen {
		t.Fatal("56 B items")
	}
	// four 52 B items in a repair part are read as 56 B items, which are not the leaf the list names
	short := makePart(w.b.cid, partSpec{PartRekey, id, 0, 0xFF, 0, 1, 4, list, junk(4*wrapLen, 4)}, w.tk1)
	if _, err := w.j.CheckPart(short); err != Value {
		t.Fatalf("52 B items in a repair: %v", err)
	}
	// links on a path rekey are refused
	path := w.rekey(t, rekeyBody(RekeyPath, 8, 3, 2, root))
	if _, err := w.j.CheckPart(makePart(w.b.cid, partSpec{PartLinks, path, 0, 0xFF, 0, 1, 2, nil, links}, w.tk1)); err != Value {
		t.Fatalf("links on a path rekey: %v", err)
	}
}

// a rebuild seal part is for a held kind 3 rekey and names in its window end the leaf its item starts with
func TestRebuildSealLeaf(t *testing.T) {
	w := newPartWorld(t)
	wraps := junk(2*wrapLen, 6)
	rb := w.rekey(t, rekeyBody(RekeyRebuild, 8, 2, 1, leafHash(wraps)))
	item := append(binary.BigEndian.AppendUint32(nil, 7), junk(sealItemLen-4, 7)...)
	seal := func(object [32]byte, leaf uint64) []byte {
		return makePart(w.b.cid, partSpec{PartRebuild, object, leaf, 0xFE, 0, 1, 1, nil, item}, w.tk1)
	}
	if _, err := w.j.CheckPart(seal(rb, 7)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.j.CheckPart(seal(rb, 8)); err != Value {
		t.Fatalf("leaf 8 on the seal of leaf 7: %v", err)
	}
	path := w.rekey(t, rekeyBody(RekeyPath, 8, 2, 1, leafHash(wraps)))
	if _, err := w.j.CheckPart(seal(path, 7)); err != Value {
		t.Fatalf("a seal for a path rekey: %v", err)
	}
	// the V31 part passes its envelope and items as before
	raw := hx(t, val(t, "vectors-0.3.json", "V31_rebuild_seal_part")["part"])
	p, _ := ParsePart(raw)
	it, err := p.Items(RekeyRebuild)
	if err != nil || uint64(binary.BigEndian.Uint32(it[0][:4])) != p.WindowEnd {
		t.Fatal("V31 leaf")
	}
}

func digestHeader(cid [32]byte, typ byte, start, end uint64, root [32]byte, listLen uint32, k keypair) []byte {
	v := append([]byte{1, typ}, cid[:]...)
	v = put16(v, 0)
	v = put32(v, 1)
	v = append(v, make([]byte, 72)...)
	v = put64(v, start)
	v = put64(v, end)
	// the end head is in the header's term, (0, 1)
	v = put16(v, 0)
	v = put32(v, 1)
	v = append(v, make([]byte, 62-6)...)
	v = append(v, root[:]...)
	v = append(v, make([]byte, 128)...)
	// a daily digest always carries the list (9.4)
	present := byte(0)
	if listLen > 0 || typ == 1 {
		present = 1
	}
	v = append(v, present, 8)
	v = put32(v, listLen)
	kid := Kid(k.pub[:])
	v = append(v, kid[:]...)
	return append(v, k.sign("digest", v)...)
}

// a daily digest: top part 0 with the header and a two-item leaf list, and a list part of 1,000 entries in
// two parts, 961 then 39; the item sizes come from the header's list length
func TestDigestPartsAndListSizes(t *testing.T) {
	w := newPartWorld(t)
	w.j = w.c.Judge(1_796_000_000)
	const L = 1000
	wraps := junk(wrapLen, 8)
	l0, l1 := junk(18+68*961, 9), junk(18+68*39, 10)
	root := treeOf([][32]byte{leafHash(wraps), leafHash(l0), leafHash(l1)})
	start := uint64(20775) * day
	dh := digestHeader(w.b.cid, 1, start, start+day, root, L, w.tk1)
	x, err := ParseDigestHeader(dh)
	if err != nil || len(dh) != digestHeaderLen {
		t.Fatal(err)
	}
	did := x.ID()
	var list []byte
	for _, e := range []LeafEntry{{PartDaily, 0xFF, 0, leafHash(wraps)}, {PartMissed, 0xFD, 0, leafHash(l0)},
		{PartMissed, 0xFD, 1, leafHash(l1)}} {
		list = append(append(list, e.Type, e.Bucket, e.Index), e.Hash[:]...)
	}
	cid := w.b.cid
	tp := makePart(cid, partSpec{PartDaily, did, start + day, 0xFF, 0, 1, 1, append(slices.Clone(dh), list...), wraps}, w.tk1)
	p0 := makePart(cid, partSpec{PartMissed, did, start + day, 0xFD, 0, 2, 1, nil, l0}, w.tk1)
	p1 := makePart(cid, partSpec{PartMissed, did, start + day, 0xFD, 1, 2, 1, nil, l1}, w.tk1)
	for i, p := range [][]byte{tp, p0, p1} {
		if _, err := w.j.CheckPartWith(p, tp); err != nil {
			t.Fatalf("part %d: %v", i, err)
		}
	}
	// a digest part needs the header its top part 0 carries
	if _, err := w.j.CheckPart(p1); err != NotHeld {
		t.Fatalf("no top part: %v", err)
	}
	// the last list part with 40 entries' worth of item: the size is the header's to say
	big := makePart(cid, partSpec{PartMissed, did, start + day, 0xFD, 1, 2, 1, nil, junk(18+68*40, 10)}, w.tk1)
	if _, err := w.j.CheckPartWith(big, tp); err != Padding {
		t.Fatalf("a list item of the wrong size: %v", err)
	}
	// a third list part where 1,000 entries fill two
	p2 := makePart(cid, partSpec{PartMissed, did, start + day, 0xFD, 2, 3, 1, nil, l1}, w.tk1)
	if _, err := w.j.CheckPartWith(p2, tp); err != Value {
		t.Fatalf("a list part past the list: %v", err)
	}
	if _, err := w.j.CheckPartWith(makePart(cid, partSpec{PartMissed, did, start + 2*day, 0xFD, 0, 2, 1, nil, l0}, w.tk1), tp); err != Value {
		t.Fatalf("another window end: %v", err)
	}
	// V28's list part: one entry pair, its size from L = 2
	x28 := val(t, "vectors-0.3.json", "V28_missed_epoch_list")
	lp, _ := ParsePart(hx(t, x28["list part (type 4)"]))
	n := uint32(len(x28["list entries"].([]any)))
	if it, err := lp.ListItem(n); err != nil || !bytes.Equal(it, hx(t, x28["list ciphertext"])) {
		t.Fatalf("V28 list item: %v", err)
	}
	if _, err := lp.ListItem(n - 1); err != Padding {
		t.Fatalf("V28 list item under a shorter list length: %v", err)
	}
	// a list present with no entries: one list part of an 18 B item (9.4 is silent; not refused)
	if _, err := ParseDigestHeader(digestHeader(cid, 1, start, start+day, root, 0, w.tk1)); err != nil {
		t.Fatal(err)
	}
	if n, err := (&Part{Type: PartMissed, ItemCount: 1}).ItemSize(0, 0); err != nil || n != 18 {
		t.Fatal("empty list item", n, err)
	}
	if _, err := (&Part{Type: PartMissed, ItemCount: 1, Index: 1}).ItemSize(0, 0); err != Value {
		t.Fatal("a second part of an empty list")
	}
	// header window rules: a daily digest is one UTC day, a running one ends on a whole hour of it
	for _, c := range []struct {
		typ        byte
		start, end uint64
		ok         bool
	}{{1, start, start + day, true}, {1, start + 1, start + day + 1, false}, {1, start, start + 3600, false},
		{2, start, start + 3600, true}, {2, start, start + 23*3600, true}, {2, start, start + day, false},
		{2, start, start + 5400, false}} {
		// a running digest off the 3-hour rhythm carries no list (9.4)
		n := uint32(L)
		if c.typ == 2 {
			n = 0
		}
		_, err := ParseDigestHeader(digestHeader(cid, c.typ, c.start, c.end, root, n, w.tk1))
		if (err == nil) != c.ok {
			t.Fatalf("window %d %d to %d: %v", c.typ, c.start, c.end, err)
		}
	}
}
