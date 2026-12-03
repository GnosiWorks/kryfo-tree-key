package relaycheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"strconv"
	"testing"
)

// the vectors the rust core reproduces, run through the relay's reading. tests are named by V id

func TestV1KidAndLabel(t *testing.T) {
	k := val(t, "vectors-0.2.json", "keys")
	o0 := a32(t, k["O_0"])
	if got := Kid(o0[:]); hex.EncodeToString(got[:]) != k["kid(O_0)"] {
		t.Fatalf("kid %x", got)
	}
	if hex.EncodeToString(lbl("entry")) != "6b746b2f3120656e74727900" {
		t.Fatal("label bytes")
	}
}

func TestV5Genesis(t *testing.T) {
	b := baseChain(t)
	g := val(t, "vectors-0.2.json", "genesis")
	e := mustEntry(t, b.genesis)
	x, err := checkGenesis(e)
	if err != nil {
		t.Fatal(err)
	}
	if x.Cid() != b.cid || idHex(e.ID()) != g["entry id"] {
		t.Fatal("cid or entry id")
	}
	if len(b.genesis) != genesisWire {
		t.Fatal("genesis wire size")
	}
}

func TestV2Rotation(t *testing.T) {
	b := baseChain(t)
	r := val(t, "vectors-0.2.json", "owner_rotation_1")
	e := mustEntry(t, hx(t, r["wire"]))
	g, _ := ParseGenesis(mustEntry(t, b.genesis).Body)
	x, err := checkRotation(e, b.cid, g.ChainHead, mustEntry(t, b.genesis).ID())
	if err != nil {
		t.Fatal(err)
	}
	if idHex(e.ID()) != r["entry id"] || x.voidPos(1) != (Pos{0, 1, 2}) {
		t.Fatalf("rotation id or void %v", x.voidPos(1))
	}
	// the commitment of another level is refused
	if _, err := checkRotation(e, b.cid, [32]byte{1}, mustEntry(t, b.genesis).ID()); err != Commitment {
		t.Fatal(err)
	}
}

func TestV6V7OwnerStart(t *testing.T) {
	b := baseChain(t)
	os_ := val(t, "vectors-0.2.json", "owner_term_start")
	e := mustEntry(t, b.ownerStart)
	gid := mustEntry(t, b.genesis).ID()
	c := ownerCtx{cid: b.cid, ownerKey: b.o0[:], baseTerm: 0, pinnedOK: func(x [32]byte) bool { return x == gid }}
	s, err := checkOwnerStart(e, c)
	if err != nil {
		t.Fatal(err)
	}
	if idHex(e.ID()) != os_["entry id"] || len(b.ownerStart) != 468 || len(s.VoterKeys) != 3 {
		t.Fatal("owner start")
	}
	// V7: a second valid signature is the same entry, and no evidence
	two := val(t, "vectors-0.2.json", "same_entry_two_signatures")
	w2 := slices.Clone(b.ownerStart)
	copy(w2[headerLen+int(e.Header.BodyLen):], hx(t, two["signature 2"]))
	e2 := mustEntry(t, w2)
	if e2.ID() != e.ID() || e2.verifySig(b.o0[:]) != nil || bytes.Equal(e2.Sig[:], e.Sig[:]) {
		t.Fatal("second signature")
	}
	ch := chainOf(t, b.cid, b.genesis, b.ownerStart, w2)
	j := ch.Judge(1_796_000_000)
	if j.TermStart == nil || *j.TermStart != e.ID() || j.ForkAt != nil || j.Disputed {
		t.Fatal("two signatures made a fork")
	}
}

func TestV8RekeyHeader(t *testing.T) {
	b := baseChain(t)
	rk := val(t, "vectors-0.2.json", "rekey")
	e := mustEntry(t, b.rekey)
	if idHex(e.ID()) != rk["epoch id E1 = entry id"] || e.verifySig(b.tk1[:]) != nil {
		t.Fatal("rekey id or signature")
	}
	h, err := ParseRekeyHeader(e.Body)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(h.PartsRoot[:]) != rk["parts root (2 bodies)"] || h.Kind != RekeyRebuild || h.HasLink {
		t.Fatal("rekey fields")
	}
}

func TestV11QuorumStart(t *testing.T) {
	b := baseChain(t)
	q := val(t, "vectors-0.2.json", "quorum_term_start")
	w := hx(t, q["wire"])
	e := mustEntry(t, w)
	if idHex(e.ID()) != q["entry id"] || len(w) != 467 {
		t.Fatal("quorum start bytes")
	}
	j := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs, w).Judge(1_796_000_000)
	if j.TermStart == nil || *j.TermStart != e.ID() || j.Head != e.ID() || *j.TermKey != b.tk2 {
		t.Fatal("quorum start not in force")
	}
	if j.Starts[e.ID()] != StartInForce || j.Starts[mustEntry(t, b.ownerStart).ID()] != StartRefused {
		t.Fatal("start statuses")
	}
	// V6 and V11 carry one write key, so the key in force acts whichever start named it
	s1, _ := ParseStartBody(mustEntry(t, b.ownerStart).Body)
	s2, _ := ParseStartBody(e.Body)
	if s1.WriteKey != s2.WriteKey || j.Write(s2.WriteKey) != WriteAct || j.Write([32]byte{1}) != WriteRefuse {
		t.Fatal("write keys")
	}
}

func TestV12Evidence(t *testing.T) {
	b := baseChain(t)
	fe, err := ParseEvidence(hx(t, val(t, "vectors-0.2.json", "fork_evidence_entries")["bytes"]))
	if err != nil {
		t.Fatal(err)
	}
	if fe.checkEntries(b.tk1[:]) != nil || fe.checkEntries(b.tk2[:]) == nil {
		t.Fatal("entry evidence")
	}
	vb := hx(t, val(t, "vectors-0.2.json", "fork_evidence_votes")["bytes"])
	fv, err := ParseEvidence(vb)
	if err != nil || len(vb) != 458 {
		t.Fatal(err)
	}
	a, _ := ParseVote(fv.A)
	ok := false
	for _, k := range b.admins {
		if Kid(k[:]) == a.Voter {
			ok = fv.checkVotes(k[:]) == nil
		}
	}
	if !ok {
		t.Fatal("vote evidence")
	}
	// the judgement reads both against the held chain
	ch := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs)
	j := ch.Judge(1_796_000_000)
	if j.CheckEvidence(hx(t, val(t, "vectors-0.2.json", "fork_evidence_entries")["bytes"])) != nil {
		t.Fatal("entry evidence against the chain")
	}
	if j.CheckEvidence(vb) != nil {
		t.Fatal("vote evidence against the chain")
	}
}

func TestV13Heartbeat(t *testing.T) {
	b := baseChain(t)
	hb := hx(t, val(t, "vectors-0.2.json", "heartbeat")["bytes"])
	x, err := ParseHeartbeat(hb)
	if err != nil || len(hb) != heartbeatLen {
		t.Fatal(err)
	}
	if x.verify(b.tk1[:]) != nil || x.verify(b.tk2[:]) == nil {
		t.Fatal("heartbeat signature")
	}
	j := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs).Judge(1_796_000_000)
	if err := j.CheckHeartbeat(hb); err != nil {
		t.Fatal(err)
	}
	// under term 2 the term 1 heartbeat is ignored (TK-8)
	q := hx(t, val(t, "vectors-0.2.json", "quorum_term_start")["wire"])
	j2 := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs, q).Judge(1_796_000_000)
	if j2.CheckHeartbeat(hb) == nil {
		t.Fatal("old term heartbeat taken")
	}
}

func TestV14Ed25519Edges(t *testing.T) {
	v := load(t, "vectors-0.2.json")
	for _, key := range []string{"ed25519_small_order_canonical", "ed25519_small_order_noncanonical"} {
		x := v[key].(obj)["value"].([]any)
		for _, e := range x {
			if CheckKey(hx(t, e)) == nil {
				t.Fatalf("%s %v passed", key, e)
			}
		}
	}
	sl := val(t, "vectors-0.2.json", "ed25519_S_plus_L")
	if VerifyRaw(hx(t, sl["pub"]), hx(t, sl["msg"]), hx(t, sl["sig"])) == nil {
		t.Fatal("S + L taken")
	}
	b := baseChain(t)
	os_ := mustEntry(t, b.ownerStart)
	if VerifyRaw(hx(t, sl["pub"]), hx(t, sl["msg"]), os_.Sig[:]) != nil {
		t.Fatal("the plain signature fails")
	}
	m := val(t, "vectors-0.2.json", "ed25519_mixed_order_A")
	pub := hx(t, m["pub"])
	if CheckKey(pub) != nil {
		t.Fatal("mixed order key refused at issue")
	}
	for name, c := range m["cases"].(obj) {
		c := c.(obj)
		want := c["rule"].([]any)[0].(bool)
		if got := VerifyRaw(pub, hx(t, c["msg"]), hx(t, c["sig"])) == nil; got != want {
			t.Fatalf("%s: %v", name, got)
		}
	}
	if CheckKey(hx(t, val(t, "vectors-0.2.json", "ed25519_small_order_A_refused")["pub"])) == nil {
		t.Fatal("small order key")
	}
	bad := slices.Clone(os_.Sig[:])
	copy(bad, hx(t, val(t, "vectors-0.2.json", "ed25519_noncanonical_R_example")["R"]))
	if verify(b.o0[:], "entry sig", os_.Header.Bytes(), bad) == nil {
		t.Fatal("non-canonical R taken")
	}
}

func TestV15CCTVAndSpeccheck(t *testing.T) {
	d := load(t, "ed25519/ed-inputs.json")
	vs := d["vectors"].([]any)
	accepted := 0
	for _, x := range vs {
		c := x.(obj)
		ok := VerifyRaw(hx(t, c["key"]), hx(t, c["msg"]), hx(t, c["sig"])) == nil
		if ok != c["rule_2_1"].(bool) {
			t.Fatalf("%v: got %v", c["id"], ok)
		}
		if ok {
			accepted++
		}
	}
	if len(vs) != 929 || accepted != 45 {
		t.Fatalf("%d vectors, %d accepted", len(vs), accepted)
	}
	for _, x := range d["keys"].([]any) {
		if CheckKey(hx(t, x.(obj)["key"])) == nil {
			t.Fatalf("%v taken at issue", x.(obj)["id"])
		}
	}
}

func TestV16Padding(t *testing.T) {
	for n, want := range val(t, "vectors-0.2.json", "padding") {
		k, _ := strconv.Atoi(n)
		got := sizeClass(k)
		if want == nil && got != 0 || want != nil && float64(got) != want.(float64) {
			t.Fatalf("%d: %d", k, got)
		}
	}
}

func TestV23aDescriptor(t *testing.T) {
	b := baseChain(t)
	dv := val(t, "vectors-0.4.json", "V23a_descriptor")
	raw := hx(t, dv["descriptor"])
	d, err := ParseDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(raw); hex.EncodeToString(s[:]) != dv["sha-256"] || len(raw) != 8192 {
		t.Fatal("descriptor bytes")
	}
	s1, _ := ParseStartBody(mustEntry(t, b.ownerStart).Body)
	if d.WriteKey != s1.WriteKey || d.TermKey != b.tk1 || d.Members != 230 || len(d.Starts) != 1 {
		t.Fatal("descriptor fields")
	}
	bad := slices.Clone(raw)
	bad[len(raw)-100] = 1
	if _, err := ParseDescriptor(bad); err == nil {
		t.Fatal("flipped padding taken")
	}
	if _, err := ParseDescriptor(raw[:len(raw)-1]); err != Padding {
		t.Fatal(err)
	}
}

func TestV43DescriptorWindow(t *testing.T) {
	x := val(t, "vectors-0.8.json", "V43_descriptor_window")
	raw := hx(t, x["descriptor"])
	d, err := ParseDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(raw); hex.EncodeToString(s[:]) != x["sha-256"] {
		t.Fatal("sha")
	}
	if len(d.Rotations) != 1 || d.Starts[0].Pos().Rotations != 0 {
		t.Fatal("window shape")
	}
	if _, err := ParseDescriptor(hx(t, x["refused"])); err != codeByName[x["error"].(string)] {
		t.Fatalf("refused: %v", err)
	}
	older, err := ParseDescriptor(hx(t, x["not newer"]))
	if err != nil {
		t.Fatal(err)
	}
	if older.NewerThan(d) != NotNewer || d.NewerThan(older) != nil {
		t.Fatal("order")
	}
	// keys the draft 8 vectors add, where this copy has them
	if r, ok := x["report voided"]; ok {
		if _, err := ParseDescriptor(hx(t, r)); err != codeByName[x["report voided error"].(string)] {
			t.Fatalf("report voided: %v", err)
		}
		if _, err := ParseDescriptor(hx(t, x["admin report"])); err != nil {
			t.Fatalf("admin report: %v", err)
		}
		c0, err0 := ParseDescriptor(hx(t, x["count 0 start"]))
		c1, err1 := ParseDescriptor(hx(t, x["count 1 start"]))
		if err0 != nil || err1 != nil || c1.NewerThan(c0) != nil || c0.NewerThan(c1) != NotNewer {
			t.Fatalf("count 1 start newer: %v %v", err0, err1)
		}
		if _, err := ParseDescriptor(hx(t, x["count above"])); err != codeByName[x["count above error"].(string)] {
			t.Fatalf("count above: %v", err)
		}
		t.Log("draft 8 keys ran")
	}
}

// V38: the hand-off and both lost reports byte for byte, each taking term 2; the value with the signer kid
// before the time leaves term 1 in force
func TestV38TrailerTag3(t *testing.T) {
	b := baseChain(t)
	v := val(t, "vectors-0.6.json", "V38_trailer_tag3")
	for _, name := range []string{"hand-off", "keeper lost, O_0", "keeper lost, the lost keeper's admin key"} {
		x := v[name].(obj)
		w := hx(t, x["wire"])
		e := mustEntry(t, w)
		if idHex(e.ID()) != x["entry id"] || !bytes.Equal(e.Trailer.encode(), hx(t, x["trailer"])) {
			t.Fatalf("%s: bytes", name)
		}
		if tv, ok := x["trailer value"]; ok {
			l, err := ParseLostReport(hx(t, x["lost report"]))
			if err != nil || !bytes.HasSuffix(e.Trailer.encode(), hx(t, tv)) || l.Time != e.Trailer.LostTime ||
				l.Signer != e.Trailer.LostSigner || !bytes.Equal(hx(t, x["lost report"])[39:], hx(t, tv)[1:]) {
				t.Fatalf("%s: report slice", name)
			}
		}
		j := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs, w).Judge(1_796_000_000)
		if j.TermStart == nil || *j.TermStart != e.ID() || *j.TermKey != b.tk2 {
			t.Fatalf("%s: not in force", name)
		}
	}
	x := v["refused: signer kid before time"].(obj)
	w := hx(t, x["wire"])
	e := mustEntry(t, w)
	_ = e
	j := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs, w).Judge(1_796_000_000)
	if *j.TermKey != b.tk1 || j.Objects[e.ID()] == Valid {
		t.Fatal("term 1 not in force")
	}
	// checked against its parent the copy fails with the vector's code
	ch := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs)
	j1 := ch.Judge(1_796_000_000)
	if got := j1.CheckStart(w); got != codeByName[x["error"].(string)] {
		t.Fatalf("got %v", got)
	}
}

// one rule broken per vector: the valid bytes parse, the changed bytes are refused with that rule's code.
// certificates and requests travel sealed, so a relay never parses them
func TestRefusalsNoncanonical(t *testing.T) {
	rs := load(t, "vectors-0.6.json")["refusals_noncanonical"].(obj)["value"].([]any)
	ran := 0
	for _, x := range rs {
		x := x.(obj)
		o := x["object"].(string)
		p := relayParser(o)
		if p == nil {
			t.Logf("not a relay object: %s (%s)", o, x["rule"])
			continue
		}
		if err := p(hx(t, x["valid"])); err != nil {
			t.Fatalf("%s %s: valid refused %v", o, x["rule"], err)
		}
		if err := p(hx(t, x["refused"])); err != codeByName[x["error"].(string)] {
			t.Fatalf("%s %s: got %v want %v", o, x["rule"], err, x["error"])
		}
		ran++
	}
	if ran < 15 {
		t.Fatalf("only %d ran", ran)
	}
}

func relayParser(o string) func([]byte) error {
	switch o {
	case "entry":
		return func(b []byte) error { _, err := ParseEntry(b); return err }
	case "genesis body":
		return func(b []byte) error { _, err := ParseGenesis(b); return err }
	case "term start body":
		return func(b []byte) error { _, err := ParseStartBody(b); return err }
	case "vote":
		return func(b []byte) error { _, err := ParseVote(b); return err }
	case "lost report":
		return func(b []byte) error { _, err := ParseLostReport(b); return err }
	case "evidence":
		return func(b []byte) error { _, err := ParseEvidence(b); return err }
	case "descriptor":
		return func(b []byte) error { _, err := ParseDescriptor(b); return err }
	}
	return nil
}

var heldFiles = []struct{ file, key string }{
	{"vectors-0.6.json", "held_sets"},
	{"vectors-0.7.json", "V39_outranked_base"},
	{"vectors-0.7.json", "V40_lost_report_void"},
	{"vectors-0.8.json", "V41_newest_count_dead"},
	{"vectors-0.8.json", "V42_owner_start_base"},
	{"vectors-0.9.json", "V46_owner_line"},
}

// the held sets of 0.6, V39 to V42 and V46: the objects of each set in the listed and the reversed order give
// the state the vector lists, as they do in the rust core
func TestHeldSets(t *testing.T) {
	b := baseChain(t)
	n := 0
	for _, hf := range heldFiles {
		hs := val(t, hf.file, hf.key)
		now := uint64(hs["now"].(float64))
		objects := hs["objects"].(obj)
		base := [][]byte{hx(t, hs["genesis"]), hx(t, hs["term 1 owner start"])}
		for _, set := range hs["sets"].([]any) {
			set := set.(obj)
			var wires [][]byte
			for _, id := range set["objects"].([]any) {
				w := hx(t, objects[id.(string)])
				if idHex(mustEntry(t, w).ID()) != id {
					t.Fatalf("%s: object id", hf.key)
				}
				wires = append(wires, w)
			}
			want := obj{}
			for _, k := range []string{"path", "head", "disputed", "fork_at", "term_start", "settled", "dispute"} {
				want[k] = set[k]
			}
			// the owner line's sets (V46) also say whether the community is frozen
			_, frozen := set["frozen"]
			if frozen {
				want["frozen"] = set["frozen"]
			}
			// wires refused whatever is held: a transfer without its pin
			if rf, ok := set["refused"].([]any); ok {
				for _, r := range rf {
					r := r.(obj)
					if _, err := NewChain(b.cid).Add(hx(t, r["wire"])); err != codeByName[r["error"].(string)] {
						t.Fatalf("%s %v: refused wire: %v", hf.key, set["flags"], err)
					}
				}
			}
			for _, rev := range []bool{false, true} {
				ws := slices.Clone(wires)
				if rev {
					slices.Reverse(ws)
				}
				c := chainOf(t, b.cid, append(slices.Clone(base), ws...)...)
				// kind 3 evidence held after the objects (V46): a transfer in it may come without its pin
				if ev, ok := set["evidence"].([]any); ok {
					for _, e := range ev {
						if err := c.AddEvidence(hx(t, e)); err != nil {
							t.Fatalf("%s %v: evidence: %v", hf.key, set["flags"], err)
						}
					}
				}
				got := stateOf(c.Judge(now))
				if !frozen {
					delete(got, "frozen")
				}
				if !reflect.DeepEqual(normal(got), normal(want)) {
					t.Fatalf("%s %v reversed=%v:\n got %v\nwant %v", hf.key, set["flags"], rev, got, want)
				}
			}
			n++
		}
	}
	if n < 63 {
		t.Fatalf("only %d sets", n)
	}
}

// normal makes json and go values compare alike
func normal(o obj) obj {
	out := obj{}
	for k, v := range o {
		if l, ok := v.([]any); ok && len(l) == 0 {
			v = []any{}
		}
		out[k] = v
	}
	return out
}

// V31: the rebuild seal part around the V21 item, signed by term key 2
func TestV31RebuildSealPart(t *testing.T) {
	b := baseChain(t)
	x := val(t, "vectors-0.3.json", "V31_rebuild_seal_part")
	raw := hx(t, x["part"])
	p, err := ParsePart(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(raw); hex.EncodeToString(s[:]) != x["part sha256"] || len(raw) != 1792 {
		t.Fatal("part bytes")
	}
	if p.Type != PartRebuild || p.WindowEnd != 7 || p.Verify(b.tk2[:]) != nil || p.Verify(b.tk1[:]) == nil {
		t.Fatal("part fields or signature")
	}
	items, err := p.Items(RekeyRebuild)
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(items[0]); hex.EncodeToString(s[:]) != x["item sha256"] {
		t.Fatal("item")
	}
}

// V37: the grow rekey and its 256 B top part: two wraps, the parts root over them, signed by term key 1
func TestV37GrowTopPart(t *testing.T) {
	b := baseChain(t)
	x := val(t, "vectors-0.5.json", "V37_grow")
	e := mustEntry(t, hx(t, x["wire"]))
	h, err := ParseRekeyHeader(e.Body)
	if err != nil || h.Kind != RekeyGrow || h.Depth != 18 || !h.HasLink {
		t.Fatal("grow header", err)
	}
	p, err := ParsePart(hx(t, x["top part"]))
	if err != nil {
		t.Fatal(err)
	}
	items, err := p.Items(h.Kind)
	if err != nil {
		t.Fatal(err)
	}
	for i, w := range x["wrap items (child 2 under the old root, child 3 under the fresh node 3)"].([]any) {
		if !bytes.Equal(items[i], hx(t, w)) {
			t.Fatal("wrap item")
		}
	}
	if mth([][]byte{bytes.Join(items, nil)}) != h.PartsRoot || p.Object != e.ID() || p.Verify(b.tk1[:]) != nil {
		t.Fatal("parts root, object or signature")
	}
}

// V28: a list part and a cover part of one digest, and the parts root over their items
func TestV28DigestParts(t *testing.T) {
	x := val(t, "vectors-0.3.json", "V28_missed_epoch_list")
	lp, err := ParsePart(hx(t, x["list part (type 4)"]))
	if err != nil {
		t.Fatal(err)
	}
	cp, err := ParsePart(hx(t, x["cover part (type 5)"]))
	if err != nil {
		t.Fatal(err)
	}
	if lp.Type != PartMissed || lp.Bucket != 0xFD || cp.Type != PartCover {
		t.Fatal("part types")
	}
	if _, err := lp.Items(0); err != Unsupported {
		t.Fatal("a list part's item size is not in its clear fields")
	}
	ci, err := cp.Items(0)
	if err != nil || !bytes.Equal(ci[0], hx(t, x["cover wrap item"])) {
		t.Fatal("cover item", err)
	}
	ct := hx(t, x["list ciphertext"])
	if !bytes.HasPrefix(lp.Rest, ct) || !allZero(lp.Rest[len(ct):]) {
		t.Fatal("list item")
	}
	if hex.EncodeToString(func() []byte { r := mth([][]byte{ci[0], ct}); return r[:] }()) != x["parts root over [cover part items, list part items]"] {
		t.Fatal("parts root")
	}
}
