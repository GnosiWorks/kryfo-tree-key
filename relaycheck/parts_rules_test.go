package relaycheck

import (
	"slices"
	"testing"
)

// rules of 8.4 and 9.4 beyond the envelope's buckets: a rekey's wrap and link parts carry window end 0, a
// repair has at most 64 voided epoch links, a running digest carries the list only at 03:00 to 21:00
func TestPartFieldRules(t *testing.T) {
	w := newPartWorld(t)
	cid := w.b.cid
	for _, c := range []struct {
		typ, bucket byte
		end         uint64
		want        Code
	}{{PartRekey, 16, 1, Value}, {PartLinks, 0xFF, 1, Value}, {PartRekey, 16, 0, 0}, {PartCover, 16, 1, 0}} {
		_, err := ParsePart(makePart(cid, partSpec{c.typ, [32]byte{9}, c.end, c.bucket, 0, 1, 1, nil, junk(wrapLen, 1)}, w.tk1))
		if (c.want == 0 && err != nil) || (c.want != 0 && err != c.want) {
			t.Fatalf("type %d window end %d: %v", c.typ, c.end, err)
		}
	}
	wraps, many := junk(3*repairWrapLen, 4), junk(65*linkItemLen, 5)
	id := w.rekey(t, rekeyBody(RekeyRepair, 8, 3, 2, treeOf([][32]byte{leafHash(wraps), leafHash(many)})))
	if _, err := w.j.CheckPart(makePart(cid, partSpec{PartLinks, id, 0, 0xFF, 0, 1, 65, nil, many}, w.tk1)); err != Value {
		t.Fatalf("65 voided epoch links: %v", err)
	}
	start := uint64(20775) * day
	for _, c := range []struct {
		hours uint64
		ok    bool
	}{{3, true}, {21, true}, {1, false}, {4, false}, {23, false}} {
		_, err := ParseDigestHeader(digestHeader(cid, 2, start, start+c.hours*3600, [32]byte{}, 5, w.tk1))
		if (err == nil) != c.ok {
			t.Fatalf("running digest to hour %d with a list: %v", c.hours, err)
		}
	}
	if _, err := ParseDigestHeader(digestHeader(cid, 2, start, start+4*3600, [32]byte{}, 0, w.tk1)); err != nil {
		t.Fatalf("running digest to hour 4 without a list: %v", err)
	}
}

func lh(b []byte) []byte { h := leafHash(b); return h[:] }

// the top part 0 handed in is checked as itself, its leaf list starts at it and names only its object's parts,
// and a part without its top part 0 is pending
func TestTopPartCheckedAsItself(t *testing.T) {
	w := newPartWorld(t)
	cid := w.b.cid
	top, b16, b50 := junk(2*wrapLen, 1), junk(wrapLen, 2), junk(3*wrapLen, 3)
	root := treeOf([][32]byte{leafHash(top), leafHash(b16), leafHash(b50)})
	id := w.rekey(t, rekeyBody(RekeyPath, 8, 6, 3, root))
	var good []byte
	for _, e := range []LeafEntry{{PartRekey, 0xFF, 0, leafHash(top)}, {PartRekey, 16, 0, leafHash(b16)},
		{PartRekey, 50, 0, leafHash(b50)}} {
		good = append(append(good, e.Type, e.Bucket, e.Index), e.Hash[:]...)
	}
	p16 := makePart(cid, partSpec{PartRekey, id, 0, 16, 0, 1, 1, nil, b16}, w.tk1)
	stranger := makePart(cid, partSpec{PartRekey, id, 0, 0xFF, 0, 1, 2, good, top}, keyOf(fill(0x99)))
	if _, err := w.j.CheckPartWith(p16, stranger); err != Signature {
		t.Fatalf("a top part 0 signed by a stranger: %v", err)
	}
	zero := slices.Clone(stranger)
	clear(zero[len(zero)-sigLen:])
	if _, err := w.j.CheckPartWith(p16, zero); err != Signature {
		t.Fatalf("a top part 0 with a zero signature: %v", err)
	}
	tp := makePart(cid, partSpec{PartRekey, id, 0, 0xFF, 0, 1, 2, good, top}, w.tk1)
	if p, err := w.j.CheckPartWith(p16, tp); err != nil || !p.Full {
		t.Fatalf("checked: %v", err)
	}
	if p, err := w.j.CheckPart(p16); err != nil || p.Full {
		t.Fatalf("pending: %v", err)
	}
	// a rekey list naming a cover part
	l7 := junk(wrapLen, 5)
	r7 := treeOf([][32]byte{leafHash(top), leafHash(l7)})
	rid := w.rekey(t, rekeyBody(RekeyPath, 8, 3, 2, r7))
	wrong := append(append([]byte{PartRekey, 0xFF, 0}, lh(top)...), append([]byte{PartCover, 0xFF, 0}, lh(l7)...)...)
	if _, err := w.j.CheckPart(makePart(cid, partSpec{PartRekey, rid, 0, 0xFF, 0, 1, 2, wrong, top}, w.tk1)); err != Value {
		t.Fatalf("a cover part in a rekey list: %v", err)
	}
	// a type 1 part carrying a running digest's header
	start := uint64(20775) * day
	end := start + 3*3600
	cw := junk(wrapLen, 6)
	droot := treeOf([][32]byte{leafHash(nil), leafHash(cw)})
	dh := digestHeader(cid, 2, start, end, droot, 0, w.tk1)
	x, err := ParseDigestHeader(dh)
	if err != nil {
		t.Fatal(err)
	}
	dl := append(append([]byte{PartRunning, 0xFF, 0}, lh(nil)...), append([]byte{PartCover, 0xFF, 0}, lh(cw)...)...)
	cover := makePart(cid, partSpec{PartCover, x.ID(), end, 0xFF, 0, 1, 1, nil, cw}, w.tk1)
	dtop := makePart(cid, partSpec{PartRunning, x.ID(), end, 0xFF, 0, 1, 0, append(dh, dl...), nil}, w.tk1)
	if _, err := w.j.CheckPartWith(cover, dtop); err != nil {
		t.Fatal(err)
	}
	as1 := makePart(cid, partSpec{PartRekey, x.ID(), 0, 0xFF, 0, 1, 0, append(dh, dl...), nil}, w.tk1)
	if _, err := w.j.CheckPartWith(cover, as1); err != Value {
		t.Fatalf("a type 1 top for a digest: %v", err)
	}
	// the same with the list labelled to match the wrong top type, and a daily top under a running header
	for _, typ := range []byte{PartRekey, PartDaily} {
		l := append(append([]byte{typ, 0xFF, 0}, lh(nil)...), append([]byte{PartCover, 0xFF, 0}, lh(cw)...)...)
		wend := end
		if typ == PartRekey {
			wend = 0
		}
		wt := makePart(cid, partSpec{typ, x.ID(), wend, 0xFF, 0, 1, 0, append(dh, l...), nil}, w.tk1)
		if _, err := w.j.CheckPartWith(cover, wt); err != Value {
			t.Fatalf("top type %d: %v", typ, err)
		}
	}
}

// a digest's end head is in its term, its window runs forward, and its term key comes from a valid start
func TestDigestTermAndWindowOrder(t *testing.T) {
	w := newPartWorld(t)
	cid := w.b.cid
	start := uint64(20775) * day
	dh := digestHeader(cid, 2, start, start+3600, [32]byte{}, 0, w.tk1)
	// the end head's term is at offset 130
	bad := append([]byte{}, dh...)
	bad[133] = 9
	if _, err := ParseDigestHeader(bad); err != Value {
		t.Fatalf("end head in another term: %v", err)
	}
	// start ER period after the end ER period
	bad = append([]byte{}, dh...)
	bad[75] = 1
	if _, err := ParseDigestHeader(bad); err != Value {
		t.Fatalf("window backwards: %v", err)
	}
	// two owner starts at term 2 on one base: disputed, both refused, and a digest under either key is not
	// taken
	ka, kb := keyOf(fill(0x61)), keyOf(fill(0x62))
	o0 := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["O_0 seed"]))
	g := idOf(w.b.genesis)
	at := mustEntry(t, w.b.reqs)
	h := hdr{typ: TypeTermStart, cid: cid, pos: Pos{0, 2, 0}, prev: at.ID(), time: at.Header.Time + 60, epoch: at.Header.Epoch}
	sa := build(h, ownerBody(w.b.admins[0], ka.pub, [32]byte(fill(0xE0)), g, w.b.admins[1:]...), o0, nil)
	sb := build(h, ownerBody(w.b.admins[0], kb.pub, [32]byte(fill(0xE0)), g, w.b.admins[1:]...), o0, nil)
	for _, s := range [][]byte{sa, sb} {
		if _, err := w.c.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	j := w.c.Judge(1_796_000_000)
	if j.Starts[idOf(sa)] != StartRefused {
		t.Fatalf("start a: %v", j.Starts[idOf(sa)])
	}
	d2 := digestHeader(cid, 2, start, start+3600, leafHash(nil), 0, ka)
	d2[133] = 2
	d2[35+4] = 2
	d2 = append(d2[:364], ka.sign("digest", d2[:364])...)
	x, err := ParseDigestHeader(d2)
	if err != nil {
		t.Fatal(err)
	}
	top := makePart(cid, partSpec{PartRunning, x.ID(), start + 3600, 0xFF, 0, 1, 0, d2, nil}, ka)
	if _, err := j.CheckPart(top); err != NotHeld {
		t.Fatalf("a digest under a refused start's key: %v", err)
	}
}

// a header of another cid, a list part where the header has no list, a one-part rekey's leaf on a part that is
// not top part 0
func TestDigestCidListFlagAndOnePartLeaf(t *testing.T) {
	w := newPartWorld(t)
	w.j = w.c.Judge(1_796_000_000)
	cid := w.b.cid
	start := uint64(20775) * day
	end := start + 4*3600
	cw, lp0 := junk(wrapLen, 6), junk(18, 7)
	root := treeOf([][32]byte{leafHash(nil), leafHash(cw), leafHash(lp0)})
	var dl []byte
	for _, e := range []LeafEntry{{PartRunning, 0xFF, 0, leafHash(nil)}, {PartCover, 0xFF, 0, leafHash(cw)},
		{PartMissed, 0xFD, 0, leafHash(lp0)}} {
		dl = append(append(dl, e.Type, e.Bucket, e.Index), e.Hash[:]...)
	}
	other := cid
	other[0] ^= 1
	oh := digestHeader(other, 2, start, end, root, 0, w.tk1)
	ox, err := ParseDigestHeader(oh)
	if err != nil {
		t.Fatal(err)
	}
	top := makePart(cid, partSpec{PartRunning, ox.ID(), end, 0xFF, 0, 1, 0, append(oh, dl...), nil}, w.tk1)
	if _, err := w.j.CheckPart(top); err != Cid {
		t.Fatalf("a header of another cid: %v", err)
	}
	dh := digestHeader(cid, 2, start, end, root, 0, w.tk1)
	x, err := ParseDigestHeader(dh)
	if err != nil {
		t.Fatal(err)
	}
	top = makePart(cid, partSpec{PartRunning, x.ID(), end, 0xFF, 0, 1, 0, append(dh, dl...), nil}, w.tk1)
	cover := makePart(cid, partSpec{PartCover, x.ID(), end, 0xFF, 0, 1, 1, nil, cw}, w.tk1)
	if p, err := w.j.CheckPartWith(cover, top); err != nil || !p.Full {
		t.Fatalf("cover part: %v", err)
	}
	// the list part is under the root and in the list, but the header says no list
	lp := makePart(cid, partSpec{PartMissed, x.ID(), end, 0xFD, 0, 1, 1, nil, lp0}, w.tk1)
	if _, err := w.j.CheckPartWith(lp, top); err != Value {
		t.Fatalf("a list part under a header without list: %v", err)
	}
	// a digest list that leaves out top part 0 itself
	r2 := treeOf([][32]byte{leafHash(cw), leafHash(lp0)})
	d2 := digestHeader(cid, 2, start, start+3*3600, r2, 1, w.tk1)
	x2, err := ParseDigestHeader(d2)
	if err != nil {
		t.Fatal(err)
	}
	l2 := append(append([]byte{PartCover, 0xFF, 0}, lh(cw)...), append([]byte{PartMissed, 0xFD, 0}, lh(lp0)...)...)
	t2 := makePart(cid, partSpec{PartRunning, x2.ID(), start + 3*3600, 0xFF, 0, 1, 0, append(d2, l2...), nil}, w.tk1)
	c2 := makePart(cid, partSpec{PartCover, x2.ID(), start + 3*3600, 0xFF, 0, 1, 1, nil, cw}, w.tk1)
	if _, err := w.j.CheckPartWith(c2, t2); err != Value {
		t.Fatalf("a list without top part 0: %v", err)
	}
	items := junk(wrapLen, 2)
	one := w.rekey(t, rekeyBody(RekeyPath, 8, 1, 1, leafHash(items)))
	t0 := makePart(cid, partSpec{PartRekey, one, 0, 0xFF, 0, 1, 1, nil, items}, w.tk1)
	b16 := makePart(cid, partSpec{PartRekey, one, 0, 16, 0, 1, 1, nil, items}, w.tk1)
	if p, err := w.j.CheckPart(t0); err != nil || !p.Full {
		t.Fatalf("one-part rekey: %v", err)
	}
	if _, err := w.j.CheckPartWith(b16, t0); err != Value {
		t.Fatalf("a one-part rekey's leaf on bucket 16: %v", err)
	}
}

// a relay keeps taking the previous keeper's digests after a hand-off and after a rotation: their start is on
// the path, though no longer the start in force
func TestDigestOfAnEarlierTerm(t *testing.T) {
	start := uint64(20775) * day
	end := start + 3*3600
	digestTop := func(cid [32]byte, k keypair) []byte {
		dh := digestHeader(cid, 2, start, end, leafHash(nil), 0, k)
		x, err := ParseDigestHeader(dh)
		if err != nil {
			t.Fatal(err)
		}
		return makePart(cid, partSpec{PartRunning, x.ID(), end, 0xFF, 0, 1, 0, dh, nil}, k)
	}
	// hand-off: one owner start at term 2
	w := newPartWorld(t)
	cid := w.b.cid
	ka := keyOf(fill(0x61))
	o0 := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["O_0 seed"]))
	at := mustEntry(t, w.b.reqs)
	h := hdr{typ: TypeTermStart, cid: cid, pos: Pos{0, 2, 0}, prev: at.ID(), time: at.Header.Time + 60, epoch: at.Header.Epoch}
	sa := build(h, ownerBody(w.b.admins[0], ka.pub, [32]byte(fill(0xE0)), idOf(w.b.genesis), w.b.admins[1:]...), o0, nil)
	if _, err := w.c.Add(sa); err != nil {
		t.Fatal(err)
	}
	j := w.c.Judge(1_796_000_000)
	if j.Starts[idOf(sa)] != StartInForce || j.Starts[idOf(w.b.ownerStart)] == StartInForce {
		t.Fatalf("term 2 start: %v", j.Starts[idOf(sa)])
	}
	if p, err := j.CheckPart(digestTop(cid, w.tk1)); err != nil || !p.Full {
		t.Fatalf("a term 1 digest after the hand-off: %v", err)
	}
	// rotation: the V44 transfer and rotation 2
	b := baseChain(t)
	x, e := v44(t)
	c := chainOf(t, b.cid, b.genesis, b.ownerStart, e.Wire)
	if _, err := c.Add(hx(t, x["rotation 2"].(obj)["wire"])); err != nil {
		t.Fatal(err)
	}
	j = c.Judge(uint64(x["inputs"].(obj)["rotation 2 time"].(float64)) + 86_400)
	if j.Rotations != 2 || !slices.Contains(j.Path, idOf(b.ownerStart)) {
		t.Fatal("rotation 2 on the transfer")
	}
	if p, err := j.CheckPart(digestTop(b.cid, w.tk1)); err != nil || !p.Full {
		t.Fatalf("a rotation 0 term 1 digest after rotation 2: %v", err)
	}
}

// kind 2 counts (8.1): at least one wrap, and one to wrap count + 1 parts (the type 7 part holds no wrap)
func TestRepairHeaderCounts(t *testing.T) {
	for _, c := range []struct {
		wraps uint32
		parts uint16
		ok    bool
	}{{0, 0, false}, {1, 0, false}, {0, 1, false}, {1, 1, true}, {1, 2, true}, {1, 3, false}, {3, 4, true},
		{3, 5, false}, {300, 1, true}} {
		_, err := ParseRekeyHeader(rekeyBody(RekeyRepair, 8, c.wraps, c.parts, [32]byte{1}))
		if (err == nil) != c.ok {
			t.Fatalf("wraps %d parts %d: %v", c.wraps, c.parts, err)
		}
	}
}

// a lone rekey part is taken only under a count of one; a digest counts no parts
func TestLonePartNeedsCountOne(t *testing.T) {
	items := junk(repairWrapLen, 7)
	p := &Part{Type: PartRekey, Bucket: 0xFF}
	for _, c := range []struct {
		parts int
		ok    bool
	}{{0, false}, {1, true}, {2, false}} {
		err := checkLeaf(p, p, partObject{root: leafHash(items), parts: c.parts, kind: RekeyRepair}, items)
		if (err == nil) != c.ok {
			t.Fatalf("part count %d: %v", c.parts, err)
		}
	}
	d := &Part{Type: PartDaily, Bucket: 0xFF, Prefix: make([]byte, digestHeaderLen)}
	if err := checkLeaf(d, d, partObject{root: leafHash(items), digest: true}, items); err != nil {
		t.Fatalf("one-part digest: %v", err)
	}
}
