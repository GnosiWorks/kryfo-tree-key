package relaycheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
)

// the owner transfer vectors (V44 to V48) through the relay's reading: entry 0x08, trailer tag 4, the owner
// line and its freeze, the descriptor's steps and evidence kind 3

func v44(t *testing.T) (x obj, e *Entry) {
	x = val(t, "vectors-0.9.json", "V44_owner_transfer")
	return x, mustEntry(t, hx(t, x["transfer"].(obj)["wire"]))
}

func c1(t *testing.T) [32]byte {
	return a32(t, val(t, "vectors-0.2.json", "owner_chain")["c_1"])
}

func TestV44OwnerTransfer(t *testing.T) {
	b := baseChain(t)
	x, e := v44(t)
	xt := x["transfer"].(obj)
	gid := idOf(b.genesis)
	if e.Type() != TypeTransfer || ClassOf(TypeTransfer) != Known {
		t.Fatal("type 0x08")
	}
	if idHex(e.ID()) != xt["entry id"] || hex.EncodeToString(e.Body) != xt["body"] {
		t.Fatal("transfer id or body")
	}
	if e.Trailer.Pin == nil || !bytes.Equal(e.Trailer.Pin.Wire, hx(t, x["pin"].(obj)["wire"])) ||
		idHex(e.Trailer.Pin.ID()) != x["pin"].(obj)["entry id"] {
		t.Fatal("pin in tag 4")
	}
	if !bytes.Equal(e.Trailer.encode(), hx(t, xt["trailer"])) {
		t.Fatal("trailer encoding")
	}
	if len(e.Wire)-len(e.Trailer.encode()) != int(xt["wire length, empty trailer"].(float64)) {
		t.Fatal("wire length")
	}
	tr, err := checkTransferPinned(e, b.cid, c1(t), gid, b.o0)
	if err != nil {
		t.Fatal(err)
	}
	vp := xt["void position"].([]any)
	if v := tr.voidPos(); v != (Pos{uint16(vp[0].(float64)), uint32(vp[1].(float64)), uint64(vp[2].(float64))}) {
		t.Fatalf("void %v", v)
	}
	if tr.NewOwner != a32(t, x["new chain"].(obj)["O'_0"]) || tr.NewHead != a32(t, x["new chain"].(obj)["c'_1"]) {
		t.Fatal("new owner or head")
	}
	// on the chain the pin is the start in force; rotation 2 reveals O'_1 on the transfer
	now := uint64(x["inputs"].(obj)["rotation 2 time"].(float64)) + 86_400
	c := chainOf(t, b.cid, b.genesis, b.ownerStart, e.Wire)
	j := c.Judge(now)
	if j.TermStart == nil || *j.TermStart != e.Trailer.Pin.ID() || j.Frozen || j.Rotations != 1 {
		t.Fatalf("pin not in force: %v", stateOf(j))
	}
	if _, err := c.Add(hx(t, x["rotation 2"].(obj)["wire"])); err != nil {
		t.Fatal(err)
	}
	j = c.Judge(now)
	if j.Rotations != 2 || *j.TermStart != e.Trailer.Pin.ID() || j.o.keys[2] != a32(t, x["new chain"].(obj)["O'_1"]) {
		t.Fatal("rotation 2 on the transfer")
	}
}

func TestV45TransferRefusals(t *testing.T) {
	b := baseChain(t)
	x := val(t, "vectors-0.9.json", "V45_transfer_refusals")
	gid := idOf(b.genesis)
	cases := x["transfers"].([]any)
	if len(cases) < 12 {
		t.Fatal("cases")
	}
	for _, c := range cases {
		c := c.(obj)
		e, err := ParseEntry(hx(t, c["wire"]))
		if err == nil {
			_, err = checkTransferPinned(e, b.cid, c1(t), gid, b.o0)
		}
		if err != codeByName[c["error"].(string)] {
			t.Fatalf("%s: %v, want %s", c["case"], err, c["error"])
		}
	}
	_, xt := v44(t)
	tr, _ := ParseTransfer(xt.Body)
	r := mustEntry(t, hx(t, x["old chain rotation 2 on the transfer"]))
	if _, err := checkRotation(r, b.cid, tr.NewHead, xt.ID()); err != codeByName[x["old chain rotation error"].(string)] {
		t.Fatalf("old chain rotation: %v", err)
	}
	os_ := mustEntry(t, hx(t, x["owner start at count 1 by O_1"]))
	tid := xt.ID()
	_, err := checkOwnerStart(os_, ownerCtx{cid: b.cid, ownerKey: tr.NewOwner[:], baseTerm: -1,
		pinnedOK: func(p [32]byte) bool { return p == tid }})
	if err != codeByName[x["owner start error"].(string)] {
		t.Fatalf("owner start by O_1: %v", err)
	}
	if _, err := ParseEntry(hx(t, x["old 0.6 tag 4"])); err != codeByName[x["old 0.6 tag 4 error"].(string)] {
		t.Fatalf("old tag 4: %v", err)
	}
	ev, err := ParseEvidence(hx(t, x["old 0.6 kind 3"]))
	if err == nil {
		_, _, err = ev.ownerSteps()
	}
	if err != codeByName[x["old 0.6 kind 3 error"].(string)] {
		t.Fatalf("old kind 3: %v", err)
	}
	// kind 3 may carry a transfer without its pin, still one step per id and no other trailer
	k3 := x["kind 3"].([]any)
	if len(k3) != 2 {
		t.Fatal("kind 3 refusals")
	}
	for _, r := range k3 {
		r := r.(obj)
		ev, err := ParseEvidence(hx(t, r["evidence"]))
		if err == nil {
			_, _, err = ev.ownerSteps()
		}
		if err != codeByName[r["error"].(string)] {
			t.Fatalf("%v: %v", r["case"], err)
		}
	}
}

func TestV47DescriptorTransfer(t *testing.T) {
	x := val(t, "vectors-0.9.json", "V47_descriptor_transfer")
	_, xt := v44(t)
	raw := hx(t, x["descriptor"])
	d, err := ParseDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(raw); hex.EncodeToString(s[:]) != x["sha-256"] {
		t.Fatal("sha")
	}
	if len(d.Rotations) != 1 || d.Rotations[0].ID() != xt.ID() || !d.Rotations[0].Trailer.Empty() ||
		!bytes.Equal(d.Starts[0].Wire, xt.Trailer.Pin.Wire) {
		t.Fatal("transfer and pin")
	}
	for _, k := range []string{"refused, start at count 0", "refused, pin prev"} {
		if _, err := ParseDescriptor(hx(t, x[k])); err != codeByName[x[k+" error"].(string)] {
			t.Fatalf("%s: %v", k, err)
		}
	}
	old, err := ParseDescriptor(hx(t, x["old line"]))
	if err != nil {
		t.Fatal(err)
	}
	if old.NewerThan(d) != NotNewer || d.NewerThan(old) != NotNewer {
		t.Fatal("one of two lines split by a transfer is newer")
	}
	n := uint16(x["dispute count"].(float64))
	if k, ok := d.OwnerDispute(old); !ok || k != n {
		t.Fatal("dispute count")
	}
	if k, ok := old.OwnerDispute(d); !ok || k != n {
		t.Fatal("dispute count, other way")
	}
	if _, ok := d.OwnerDispute(d); ok {
		t.Fatal("a descriptor disputes itself")
	}
	mixed := hx(t, x["mixed"])
	m, err := ParseDescriptor(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Rotations) != 2 || m.Rotations[0].Type() != TypeRotation || m.Rotations[1].Type() != TypeTransfer ||
		m.Starts[0].Pos().Rotations != 2 {
		t.Fatal("mixed steps")
	}
	if s := sha256.Sum256(mixed); hex.EncodeToString(s[:]) != x["mixed sha-256"] {
		t.Fatal("mixed sha")
	}
}

func TestV48EvidenceKind3(t *testing.T) {
	b := baseChain(t)
	x := val(t, "vectors-0.9.json", "V48_evidence_kind3")
	_, xt := v44(t)
	gid := idOf(b.genesis)
	r1 := hx(t, val(t, "vectors-0.2.json", "owner_rotation_1")["wire"])
	for _, k := range []string{"two transfers", "transfer and rotation"} {
		raw := hx(t, x[k])
		if len(raw) != int(x[k+" length"].(float64)) {
			t.Fatal("length")
		}
		ev, err := ParseEvidence(raw)
		if err != nil || ev.Kind != EvidenceSteps {
			t.Fatalf("%s: %v", k, err)
		}
		if err := ev.checkOwnerSteps(c1(t), [][32]byte{gid}, b.o0); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		a, bb, err := ev.ownerSteps()
		ia, ib := a.ID(), bb.ID()
		if err != nil || bytes.Compare(ia[:], ib[:]) >= 0 {
			t.Fatal("steps in id order")
		}
		if !bytes.Equal(a.Wire, xt.Wire) && !bytes.Equal(bb.Wire, xt.Wire) {
			t.Fatal("the V44 transfer")
		}
		if k == "transfer and rotation" && !bytes.Equal(a.Wire, r1) && !bytes.Equal(bb.Wire, r1) {
			t.Fatal("the V2 rotation")
		}
		c := chainOf(t, b.cid, b.genesis, b.ownerStart)
		if err := c.AddEvidence(raw); err != nil {
			t.Fatal(err)
		}
		j := c.Judge(1_796_000_000)
		if !j.Frozen || j.TermStart != nil || j.Head != gid || len(j.Path) != 1 {
			t.Fatalf("%s: not frozen: %v", k, stateOf(j))
		}
		if err := j.CheckEvidence(raw); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		ia, ib = a.ID(), bb.ID()
		if len(j.FrozenSteps) != 2 || !slices.Contains(j.FrozenSteps, ia) || !slices.Contains(j.FrozenSteps, ib) {
			t.Fatal("the two steps kept")
		}
		if fe, err := ParseEvidence(j.OwnerEvidence); err != nil || fe.checkOwnerSteps(c1(t), [][32]byte{gid}, b.o0) != nil {
			t.Fatal("the state's evidence")
		}
		// frozen: no door answer under any start's write key (Amendment 25)
		s, _ := ParseStartBody(mustEntry(t, b.ownerStart).Body)
		if j.Write(s.WriteKey) != WriteRefuse {
			t.Fatal("door answer while frozen")
		}
	}
	ev, err := ParseEvidence(hx(t, x["not evidence"]))
	if err == nil {
		_, _, err = ev.ownerSteps()
	}
	if err != codeByName[x["not evidence error"].(string)] {
		t.Fatalf("not evidence: %v", err)
	}
	// without the pin: evidence all the same, and it freezes the chain it goes into
	bare := append(slices.Clone(xt.Wire[:len(xt.Wire)-len(xt.Trailer.encode())-2]), 0, 0)
	for _, k := range []string{"transfer without its pin and rotation", "two transfers, one without its pin"} {
		raw := hx(t, x[k])
		if len(raw) != int(x[k+" length"].(float64)) {
			t.Fatal("length")
		}
		ev, err := ParseEvidence(raw)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if err := ev.checkOwnerSteps(c1(t), [][32]byte{gid}, b.o0); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		a, bb, err := ev.ownerSteps()
		if err != nil {
			t.Fatal(err)
		}
		if k == "transfer without its pin and rotation" &&
			!(bytes.Equal(a.Wire, bare) && bytes.Equal(bb.Wire, r1) || bytes.Equal(bb.Wire, bare) && bytes.Equal(a.Wire, r1)) {
			t.Fatal("the V44 transfer without its pin and the V2 rotation")
		}
		if k == "two transfers, one without its pin" && !bytes.Equal(a.Wire, xt.Wire) && !bytes.Equal(bb.Wire, xt.Wire) {
			t.Fatal("the V44 transfer")
		}
		c := chainOf(t, b.cid, b.genesis, b.ownerStart)
		if _, err := c.Add(bare); err != Trailer {
			t.Fatalf("a bare transfer on the control stream: %v", err)
		}
		if err := c.AddEvidence(raw); err != nil {
			t.Fatal(err)
		}
		j := c.Judge(1_796_000_000)
		if !j.Frozen || j.TermStart != nil {
			t.Fatalf("%s: not frozen", k)
		}
		if !bytes.Equal(j.OwnerEvidence, raw) {
			t.Fatalf("%s: the state's evidence", k)
		}
		if err := j.CheckEvidence(raw); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
	}
}

// a bare transfer held from evidence owns its bytes: the caller's buffer may be reused after AddEvidence
func TestEvidenceKind3KeepsItsOwnCopy(t *testing.T) {
	b := baseChain(t)
	x := val(t, "vectors-0.9.json", "V48_evidence_kind3")
	raw := hx(t, x["transfer without its pin and rotation"])
	c := chainOf(t, b.cid, b.genesis, b.ownerStart)
	if err := c.AddEvidence(raw); err != nil {
		t.Fatal(err)
	}
	held := map[*Entry][]byte{}
	for _, es := range c.entries {
		for _, e := range es {
			held[e] = slices.Clone(e.Wire)
		}
	}
	want := slices.Clone(c.Judge(1_796_000_000).OwnerEvidence)
	for i := range raw {
		raw[i] = 0xa5
	}
	for e, w := range held {
		if !bytes.Equal(e.Wire, w) {
			t.Fatalf("held entry %x changed with the caller's buffer", e.ID())
		}
	}
	j := c.Judge(1_796_000_000)
	if !j.Frozen || !bytes.Equal(j.OwnerEvidence, want) {
		t.Fatal("judgement changed with the caller's buffer")
	}
}
