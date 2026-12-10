package relaycheck

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"testing"
)

// a descriptor-seeded chain, the owner key of a descriptor and outside signatures, on the library vectors

func v47(t *testing.T, key string) *Descriptor {
	t.Helper()
	d, err := ParseDescriptor(hx(t, val(t, "vectors-0.9.json", "V47_descriptor_transfer")[key]))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// the chain relays built from a descriptor before: Add of what it carries, the transfer refused without its pin
func addedChain(d *Descriptor) *Chain {
	c := NewChain(d.Cid)
	c.Add(d.Genesis.Wire)
	for _, e := range d.Rotations {
		c.Add(e.Wire)
	}
	for _, e := range d.Starts {
		c.Add(e.Wire)
	}
	return c
}

// two owner steps at count 2 on the V44 transfer: its rotation 2 and a transfer by O'_1 to another key
func aboveTransfer(t *testing.T) []byte {
	t.Helper()
	x, xt := v44(t)
	nc := x["new chain"].(obj)
	rot2 := mustEntry(t, hx(t, x["rotation 2"].(obj)["wire"]))
	k := keyOf(hx(t, nc["s'_1"]))
	if k.pub != a32(t, nc["O'_1"]) {
		t.Fatal("s'_1 is not the seed of O'_1")
	}
	pin := xt.Trailer.Pin
	tid := xt.ID()
	body := append([]byte{}, rot2.Body[:96]...)
	body = put16(body, pin.Pos().Rotations)
	body = put32(body, pin.Pos().Term)
	body = put64(body, pin.Pos().Seq)
	pid := pin.ID()
	no := keyOf(fill(0x5a)).pub
	body = append(append(append(append(body, pid[:]...), tid[:]...), no[:]...), bytes.Repeat([]byte{0x6b}, 32)...)
	body = append(body, bytes.Repeat([]byte{0x7c}, 16)...)
	tr := build(hdr{typ: TypeTransfer, cid: xt.Header.Cid, pos: Pos{Rotations: 2}, prev: tid,
		time: uint64(x["inputs"].(obj)["rotation 2 time"].(float64)) + 100}, body, k, nil)
	a, b := mustEntry(t, tr), rot2
	if ia, ib := a.ID(), b.ID(); bytes.Compare(ia[:], ib[:]) > 0 {
		a, b = b, a
	}
	return evidenceBytes(EvidenceSteps, xt.Header.Cid, a.Wire, b.Wire)
}

func TestSeededEvidenceAboveTransfer(t *testing.T) {
	d := v47(t, "descriptor")
	ev := aboveTransfer(t)
	now := uint64(1_796_000_000)
	// before: the line stops below the carried transfer, the evidence is not held
	old := addedChain(d)
	if err := old.AddEvidence(ev); err != nil {
		t.Fatal(err)
	}
	if err := old.Judge(now).CheckEvidence(ev); err != NotHeld {
		t.Fatalf("unseeded: %v", err)
	}
	c, err := NewChainFromDescriptor(d)
	if err != nil {
		t.Fatal(err)
	}
	j := c.Judge(now)
	// the pin waits for its base as on any chain; the carried transfer does not
	if j.Frozen || j.Rotations != 1 || slices.Contains(j.Pending, d.Rotations[0].ID()) {
		t.Fatalf("seeded alone: frozen %v rotations %d pending %d", j.Frozen, j.Rotations, len(j.Pending))
	}
	if err := j.CheckEvidence(ev); err != nil {
		t.Fatalf("seeded, before: %v", err)
	}
	if err := c.AddEvidence(ev); err != nil {
		t.Fatal(err)
	}
	j = c.Judge(now)
	if !j.Frozen || j.TermStart != nil || !bytes.Equal(j.OwnerEvidence, ev) {
		t.Fatalf("not frozen at count 2: %v", stateOf(j))
	}
	if err := j.CheckEvidence(ev); err != nil {
		t.Fatal(err)
	}
	// the transfer at count 2 rests on the carried transfer: on the old line it has no step below
	tamp := slices.Clone(ev)
	tamp[len(tamp)-1] ^= 1
	if err := j.CheckEvidence(tamp); err == nil {
		t.Fatal("a broken signature taken")
	}
}

// the dispute at the carried transfer's own count still freezes a seeded chain
func TestSeededEvidenceAtTransfer(t *testing.T) {
	d := v47(t, "descriptor")
	raw := hx(t, val(t, "vectors-0.9.json", "V48_evidence_kind3")["transfer without its pin and rotation"])
	c, err := NewChainFromDescriptor(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddEvidence(raw); err != nil {
		t.Fatal(err)
	}
	j := c.Judge(1_796_000_000)
	if !j.Frozen || !bytes.Equal(j.OwnerEvidence, raw) {
		t.Fatal("not frozen at count 1")
	}
	if err := j.CheckEvidence(raw); err != nil {
		t.Fatal(err)
	}
}

// a seeded chain without a transfer judges as the added one
func TestSeededSameWithoutTransfer(t *testing.T) {
	for _, d := range []*Descriptor{v47(t, "old line"),
		mustDesc(t, val(t, "vectors-0.4.json", "V23a_descriptor")["descriptor"])} {
		c, err := NewChainFromDescriptor(d)
		if err != nil {
			t.Fatal(err)
		}
		a, b := c.Judge(1_796_000_000), addedChain(d).Judge(1_796_000_000)
		if a.Rotations != b.Rotations || a.Frozen != b.Frozen || len(a.Pending) != len(b.Pending) {
			t.Fatal("seeded differs")
		}
	}
}

func mustDesc(t *testing.T, x any) *Descriptor {
	t.Helper()
	d, err := ParseDescriptor(hx(t, x))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestOwnerKey(t *testing.T) {
	oc := val(t, "vectors-0.2.json", "owner_chain")
	nc := val(t, "vectors-0.9.json", "V44_owner_transfer")["new chain"].(obj)
	cases := []struct {
		name string
		d    *Descriptor
		r    uint16
		key  [32]byte
	}{
		{"no step", mustDesc(t, val(t, "vectors-0.4.json", "V23a_descriptor")["descriptor"]), 0, a32(t, oc["O_0"])},
		// Amendment 16: rotation 1 carried, the start still at count 0
		{"window", mustDesc(t, val(t, "vectors-0.8.json", "V43_descriptor_window")["descriptor"]), 1, a32(t, oc["O_1"])},
		{"two rotations", v47(t, "old line"), 2, a32(t, oc["O_2"])},
		// the new owner key, not the O_1 the transfer reveals
		{"transfer", v47(t, "descriptor"), 1, a32(t, nc["O'_0"])},
		{"rotation then transfer", v47(t, "mixed"), 2, a32(t, nc["O'_0"])},
	}
	for _, x := range cases {
		r, k, err := x.d.OwnerKey()
		if err != nil || r != x.r || k != x.key {
			t.Fatalf("%s: %d %x %v", x.name, r, k, err)
		}
	}
	if _, _, err := (&Descriptor{}).OwnerKey(); err != NotHeld {
		t.Fatal("an unchecked descriptor has an owner key")
	}
}

func TestVerifyOutside(t *testing.T) {
	in := val(t, "vectors-0.9.json", "V44_owner_transfer")["inputs"].(obj)
	owner := keyOf(hx(t, in["O'_0 seed"]))
	retired := keyOf(hx(t, val(t, "vectors-0.2.json", "owner_chain")["s_1"]))
	d, old := v47(t, "descriptor"), v47(t, "old line")
	msg := []byte("listing bytes before the signature")
	sig := owner.sign("discover listing", msg)
	if err := d.VerifyOutside("discover listing", msg, sig); err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyOutside("discover withdraw", msg, owner.sign("discover withdraw", msg)); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"withdraw label on a listing": d.VerifyOutside("discover withdraw", msg, sig),
		"retired key O_1":             d.VerifyOutside("discover listing", msg, retired.sign("discover listing", msg)),
		"another line":                old.VerifyOutside("discover listing", msg, sig),
		"other bytes":                 d.VerifyOutside("discover listing", append(msg, 0), sig),
		"bare ed25519":                d.VerifyOutside("discover listing", msg, ed25519.Sign(owner.priv, msg)),
		"short signature":             d.VerifyOutside("discover listing", msg, sig[:63]),
	} {
		if err != Signature {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := d.VerifyOutside("entry sig", msg, owner.sign("entry sig", msg)); err != Value {
		t.Fatalf("chain label: %v", err)
	}
	if err := d.VerifyOutside("descriptor", msg, owner.sign("descriptor", msg)); err != Value {
		t.Fatalf("chain label: %v", err)
	}
	big := make([]byte, capOutside+1)
	if err := d.VerifyOutside("discover listing", big, owner.sign("discover listing", big)); err != Cap {
		t.Fatalf("over the cap: %v", err)
	}
	if err := (&Descriptor{}).VerifyOutside("discover listing", msg, sig); err != NotHeld {
		t.Fatalf("unchecked: %v", err)
	}
}

func TestSeedTampered(t *testing.T) {
	x := val(t, "vectors-0.9.json", "V47_descriptor_transfer")
	raw := hx(t, x["descriptor"])
	// a flipped byte anywhere in the wire: the descriptor is refused before it seeds anything
	for _, i := range []int{100, 450, 800, 2000, len(raw) - 1} {
		b := slices.Clone(raw)
		b[i] ^= 1
		if _, err := ParseDescriptor(b); err == nil {
			t.Fatalf("byte %d flipped, taken", i)
		}
	}
	if _, err := NewChainFromDescriptor(nil); err != NotHeld {
		t.Fatal("nil")
	}
	if _, err := NewChainFromDescriptor(&Descriptor{Cid: v47(t, "descriptor").Cid}); err != NotHeld {
		t.Fatal("unchecked")
	}
	old := v47(t, "old line")
	edits := map[string]func(d *Descriptor){
		"transfer swapped for rotation 1": func(d *Descriptor) { d.Rotations = []*Entry{old.Rotations[0]} },
		"transfer dropped":                func(d *Descriptor) { d.Rotations = nil },
		"pin replaced": func(d *Descriptor) {
			d.Starts = slices.Clone(old.Starts)
		},
		"steps reordered": func(d *Descriptor) { d.Rotations[0], d.Rotations[1] = d.Rotations[1], d.Rotations[0] },
		"step from the other line": func(d *Descriptor) {
			d.Rotations = append(slices.Clone(d.Rotations[:1]), old.Rotations[1])
		},
		"genesis gone": func(d *Descriptor) { d.Genesis = old.Starts[0] },
	}
	for name, edit := range edits {
		key := "descriptor"
		if name == "steps reordered" || name == "step from the other line" {
			key = "mixed"
		}
		d := v47(t, key)
		edit(d)
		if _, err := NewChainFromDescriptor(d); err == nil {
			t.Fatalf("%s: seeded", name)
		}
	}
	// the owner key and count stay the ones checked at parse
	d := v47(t, "descriptor")
	r0, k0, _ := d.OwnerKey()
	d.Rotations = nil
	if r, k, err := d.OwnerKey(); err != nil || r != r0 || k != k0 {
		t.Fatal("owner key follows an edited descriptor")
	}
}
