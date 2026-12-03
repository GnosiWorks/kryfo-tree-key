package relaycheck

import (
	"encoding/binary"
	"slices"
	"testing"
)

// a start whose base the relay does not hold yet is kept pending within the core's bound (512 objects,
// 8 MB) and judged when the base arrives; so is a transfer whose base head it lacks (6.1, 4.3)
func TestPendingStarts(t *testing.T) {
	b := baseChain(t)
	q := hx(t, val(t, "vectors-0.2.json", "quorum_term_start")["wire"])
	qid := idOf(q)
	// the quorum start rests on the requests entry, not held yet
	c := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, q)
	j := c.Judge(1_796_000_000)
	if !slices.Contains(j.Pending, qid) || j.PendingBytes != len(q) || j.Objects[qid] != Unchecked {
		t.Fatalf("pending %d ids, %d B", len(j.Pending), j.PendingBytes)
	}
	if err := j.CheckStart(q); err != NotHeld {
		t.Fatalf("a start on a base not held: %v", err)
	}
	if _, err := c.Add(b.reqs); err != nil {
		t.Fatal(err)
	}
	j = c.Judge(1_796_000_000)
	if len(j.Pending) != 0 || j.Objects[qid] != Valid || *j.TermStart != qid {
		t.Fatal("judged when the base came")
	}
	// the V44 transfer whose base head, the term 1 start, is not held
	_, xt := v44(t)
	j = chainOf(t, b.cid, b.genesis, xt.Wire).Judge(1_796_000_000)
	if !slices.Contains(j.Pending, xt.ID()) || !slices.Contains(j.Pending, xt.Trailer.Pin.ID()) {
		t.Fatal("the transfer and its pin wait for the base head")
	}
}

func TestPendingBound(t *testing.T) {
	b := baseChain(t)
	k := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["O_0 seed"]))
	gid := idOf(b.genesis)
	start := func(i int) []byte {
		var prev [32]byte
		binary.BigEndian.PutUint64(prev[:], uint64(i)+1)
		h := hdr{typ: TypeTermStart, cid: b.cid, pos: Pos{0, 5, 0}, prev: prev, time: 1_795_000_000}
		return build(h, ownerBody(b.admins[0], keyOf(fill(0x21)).pub, wk(0x22), gid, b.admins[1]), k, nil)
	}
	c := chainOf(t, b.cid, b.genesis, b.ownerStart)
	for i := range PendingCap {
		if _, err := c.Add(start(i)); err != nil {
			t.Fatal(err)
		}
	}
	j := c.Judge(1_796_000_000)
	if len(j.Pending) != PendingCap {
		t.Fatalf("%d pending", len(j.Pending))
	}
	if err := j.PendingFits(start(PendingCap)); err != NotHeld {
		t.Fatalf("pending past the bound: %v", err)
	}
	// one already pending, or one that can be judged now, takes no new slot
	if err := j.PendingFits(start(3)); err != nil {
		t.Fatal(err)
	}
	if err := j.PendingFits(b.rekey); err != nil {
		t.Fatal(err)
	}
	if err := j.PendingFits(b.reqs[:10]); err != Truncated {
		t.Fatalf("junk: %v", err)
	}
}
