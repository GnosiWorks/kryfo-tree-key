package relaycheck

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func evidenceOf(kind byte, cid [32]byte, a, b []byte) []byte {
	v := append([]byte{1, kind}, cid[:]...)
	v = put32(v, uint32(len(a)))
	v = append(v, a...)
	v = put32(v, uint32(len(b)))
	return append(v, b...)
}

// section 12's kind rule: an owner start and a quorum start at one term are no evidence, two quorum starts
// at one term are, and the relay keeps both starts either way (RL-7)
func TestEvidenceKindRule(t *testing.T) {
	b := baseChain(t)
	sets := relaySets(t)
	// set 2 holds q2 and the owner start o2 at term 2
	var q2, o2 []byte
	for _, o := range sets[1].Objects {
		w := hx(t, o)
		e := mustEntry(t, w)
		if e.Type() == TypeTermStart && e.Pos().Term == 2 {
			if s, _ := ParseStartBody(e.Body); s.Owner {
				o2 = w
			} else {
				q2 = w
			}
		}
	}
	c := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs)
	if err := c.AddEvidence(evidenceOf(EvidenceEntries, b.cid, q2, o2)); err != Evidence {
		t.Fatalf("owner and quorum start taken as evidence: %v", err)
	}
	j := c.Judge(1_796_000_000)
	if j.Objects[idOf(q2)] != Valid || j.Objects[idOf(o2)] != Valid || *j.TermStart != idOf(o2) {
		t.Fatal("both starts kept, the owner start in force")
	}
	if err := j.CheckEvidence(evidenceOf(EvidenceEntries, b.cid, q2, o2)); err != Evidence {
		t.Fatalf("owner and quorum start taken as evidence: %v", err)
	}
	// a double vote set of 0.6: two quorum starts at one term, both valid, in dispute
	hs := val(t, "vectors-0.6.json", "held_sets")
	objects := hs["objects"].(obj)
	ran := false
	for _, set := range hs["sets"].([]any) {
		set := set.(obj)
		d := set["dispute"].([]any)
		if !set["disputed"].(bool) || len(d) != 2 {
			continue
		}
		wa, wb := hx(t, objects[d[0].(string)]), hx(t, objects[d[1].(string)])
		sa, _ := ParseStartBody(mustEntry(t, wa).Body)
		sb, _ := ParseStartBody(mustEntry(t, wb).Body)
		if sa.Owner || sb.Owner {
			continue
		}
		var ws [][]byte
		ws = append(ws, hx(t, hs["genesis"]), hx(t, hs["term 1 owner start"]))
		for _, id := range set["objects"].([]any) {
			ws = append(ws, hx(t, objects[id.(string)]))
		}
		jj := chainOf(t, b.cid, ws...).Judge(uint64(hs["now"].(float64)))
		if err := jj.CheckEvidence(evidenceOf(EvidenceEntries, b.cid, wa, wb)); err != nil {
			t.Fatalf("two quorum starts at one term: %v", err)
		}
		if jj.Write(sa.WriteKey) != WriteRefuse || jj.Starts[idOf(wa)] != StartRefused {
			t.Fatal("a disputed start's writes acted on")
		}
		ran = true
		break
	}
	if !ran {
		t.Fatal("no double vote set")
	}
}

// a part's accept path: a rekey the relay holds, the term key of its term, the envelope rules
func TestCheckPartAccepts(t *testing.T) {
	b := baseChain(t)
	tk1 := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["term key 1 seed"]))
	reqs := mustEntry(t, b.reqs)
	g := val(t, "vectors-0.5.json", "V37_grow")
	body := mustEntry(t, hx(t, g["wire"])).Body
	rk := build(hdr{typ: TypeRekey, cid: b.cid, pos: Pos{0, 1, 3}, prev: reqs.ID(), time: reqs.Header.Time + 60,
		epoch: reqs.Header.Epoch}, body, tk1, nil)
	var items []byte
	for _, w := range g["wrap items (child 2 under the old root, child 3 under the fresh node 3)"].([]any) {
		items = append(items, hx(t, w)...)
	}
	part := func(object [32]byte, k keypair) []byte {
		v := append([]byte{1, PartRekey}, b.cid[:]...)
		v = append(v, object[:]...)
		v = put64(v, 0)
		v = append(v, 0xFF, 0, 1)
		v = put16(v, 2)
		v = put16(v, 0)
		v = append(v, items...)
		v = append(v, make([]byte, 256-64-len(v))...)
		return append(v, k.sign("part", v)...)
	}
	j := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs, rk).Judge(1_796_000_000)
	if j.Head != idOf(rk) {
		t.Fatal("rekey not on the chain")
	}
	p, err := j.CheckPart(part(idOf(rk), tk1))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.Items(RekeyGrow); err != nil || !bytes.Equal(bytes.Join(got, nil), items) {
		t.Fatal("items", err)
	}
	if _, err := j.CheckPart(part(idOf(rk), keyOf(fill(0x99)))); err != Signature {
		t.Fatalf("another key: %v", err)
	}
	if _, err := j.CheckPart(part([32]byte{7}, tk1)); err != NotHeld {
		t.Fatalf("unknown object: %v", err)
	}
	bad := part(idOf(rk), tk1)
	// index 2 of a bucket with 2 parts
	bad[75], bad[76] = 2, 2
	if _, err := j.CheckPart(bad); err != Value {
		t.Fatalf("index past count: %v", err)
	}
}

func TestDoorContent(t *testing.T) {
	d, err := ParseDescriptor(hx(t, val(t, "vectors-0.4.json", "V23a_descriptor")["descriptor"]))
	if err != nil {
		t.Fatal(err)
	}
	k := d.DoorKeys[1]
	_, c := mine(t, d, k, d.PowAlone)
	if _, err := d.CheckDoor(c); err != nil {
		t.Fatal(err)
	}
	wrongDay := bytes.Clone(c)
	wrongDay[12] += 5
	if _, err := d.CheckDoor(wrongDay); err != Value {
		t.Fatalf("wrong day: %v", err)
	}
	gate := bytes.Clone(c)
	gate[13] = 3
	if _, err := d.CheckDoor(gate); err != RefusedType {
		t.Fatalf("unknown gate: %v", err)
	}
	if _, err := d.CheckDoor(c[:len(c)-1]); err != Truncated {
		t.Fatalf("short: %v", err)
	}
	if _, err := ParseMentionWrap(make([]byte, mentionWrapLen)); err != Version {
		t.Fatal(err)
	}
	if _, err := ParsePostHeader(append([]byte{1}, make([]byte, postHeaderLen-1)...)); err != nil {
		t.Fatal(err)
	}
}

// Amendment 25: the write key gates door answers only. a start kept on a dead term keeps its objects
// served, but no door answer is taken under its key; only the start in force's key acts
func TestWriteKeyGatesDoorAnswersOnly(t *testing.T) {
	kept := 0
	for _, rs := range relaySets(t) {
		for k, w := range rs.Writes {
			if w != "act" && w != "refuse" {
				t.Fatalf("%v: write key %s: %s", rs.Flags, k[:8], w)
			}
		}
		for id, st := range rs.Starts {
			if st != "kept" {
				continue
			}
			kept++
			for _, o := range rs.Objects {
				e := mustEntry(t, hx(t, o))
				if idHex(e.ID()) != id {
					continue
				}
				sb, _ := ParseStartBody(e.Body)
				if rs.Writes[hex.EncodeToString(sb.WriteKey[:])] != "refuse" {
					t.Fatalf("%v: a door answer under a kept start's key", rs.Flags)
				}
			}
		}
	}
	if kept == 0 {
		t.Fatal("no set with a kept start")
	}
}
