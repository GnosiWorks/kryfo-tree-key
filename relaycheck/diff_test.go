package relaycheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// the differential test against the rust core. diffCorpus builds the same inputs every run from the
// vectors and a fixed seed: vector objects as they are and mutated, and held sets made of subsets of the
// held-set vectors with broken copies mixed in. the rust core's verdicts on them are in
// vectors/relay/diff-rust.json, written by relaycheck/diff.sh

type diffItem struct {
	K   string   `json:"k"`
	X   string   `json:"x,omitempty"`
	Now uint64   `json:"now,omitempty"`
	O   []string `json:"o,omitempty"`
	// the community of a held set, where it is not the V5 one
	C string `json:"c,omitempty"`
}

type diffVerdict struct {
	H string `json:"h"`
	V int    `json:"v"`
	// a part checked without its top part 0
	P     bool  `json:"p,omitempty"`
	Add   []int `json:"add,omitempty"`
	State obj   `json:"state,omitempty"`
}

// splitmix64: the corpus must not change with the go version
type mix uint64

func (m *mix) next() uint64 {
	*m += 0x9e3779b97f4a7c15
	z := uint64(*m)
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

func (m *mix) n(k int) int { return int(m.next() % uint64(k)) }

func (m *mix) mutate(b []byte) []byte {
	out := slices.Clone(b)
	at := func() int {
		if len(out) == 0 {
			return 0
		}
		// half the time inside the first 200 bytes, where the fixed fields are
		if m.n(2) == 0 && len(out) > 200 {
			return m.n(200)
		}
		return m.n(len(out))
	}
	switch m.n(5) {
	case 0, 1:
		if len(out) > 0 {
			out[at()] ^= byte(1 + m.n(255))
		}
	case 2:
		out = out[:at()]
	case 3:
		out = append(out, byte(m.n(256)))
	case 4:
		if len(out) > 0 {
			out[at()] = []byte{0, 0xff, 1}[m.n(3)]
		}
	}
	return out
}

type source struct {
	k string
	b []byte
}

func diffSources(t testing.TB) []source {
	var s []source
	add := func(k string, b []byte) { s = append(s, source{k, b}) }
	b := baseChain(t)
	v2 := func(k string) obj { return val(t, "vectors-0.2.json", k) }
	for _, w := range [][]byte{b.genesis, b.ownerStart, b.rekey, b.reqs, hx(t, v2("owner_rotation_1")["wire"]),
		hx(t, v2("quorum_term_start")["wire"]), hx(t, val(t, "vectors-0.5.json", "V37_grow")["wire"])} {
		add("entry", w)
		add("insert", w)
	}
	v38 := val(t, "vectors-0.6.json", "V38_trailer_tag3")
	for _, n := range []string{"hand-off", "keeper lost, O_0", "keeper lost, the lost keeper's admin key", "refused: signer kid before time"} {
		add("entry", hx(t, v38[n].(obj)["wire"]))
		add("insert", hx(t, v38[n].(obj)["wire"]))
		if l, ok := v38[n].(obj)["lost report"]; ok {
			add("lost", hx(t, l))
		}
	}
	add("genesis", hx(t, v2("genesis")["body"]))
	add("rotation", hx(t, v2("owner_rotation_1")["body"]))
	add("start", hx(t, v2("owner_term_start")["body"]))
	add("start", hx(t, v2("quorum_term_start")["body"]))
	add("rekey", hx(t, v2("rekey")["body"]))
	add("rekey", hx(t, val(t, "vectors-0.5.json", "V37_grow")["body"]))
	ev := v2("fork_evidence_votes")
	add("vote", hx(t, ev["vote 1"]))
	add("vote", hx(t, ev["vote 2"]))
	add("evidence", hx(t, ev["bytes"]))
	add("evidence", hx(t, v2("fork_evidence_entries")["bytes"]))
	add("evidence tk1", hx(t, v2("fork_evidence_entries")["bytes"]))
	add("heartbeat", hx(t, v2("heartbeat")["bytes"]))
	add("descriptor", hx(t, val(t, "vectors-0.4.json", "V23a_descriptor")["descriptor"]))
	v43 := val(t, "vectors-0.8.json", "V43_descriptor_window")
	add("descriptor", hx(t, v43["descriptor"]))
	add("descriptor", hx(t, v43["not newer"]))
	// owner transfers (V44 to V48): the transfer, its pin, the new chain's rotation 2, the refusals, the
	// descriptors and evidence kind 3
	v44 := val(t, "vectors-0.9.json", "V44_owner_transfer")
	xt := hx(t, v44["transfer"].(obj)["wire"])
	for _, w := range [][]byte{xt, hx(t, v44["pin"].(obj)["wire"]), hx(t, v44["rotation 2"].(obj)["wire"])} {
		add("entry", w)
		add("insert", w)
	}
	add("transfer", hx(t, v44["transfer"].(obj)["body"]))
	add("transfer alone", xt)
	add("transfer pinned", xt)
	v45 := val(t, "vectors-0.9.json", "V45_transfer_refusals")
	for _, c := range v45["transfers"].([]any) {
		add("transfer pinned", hx(t, c.(obj)["wire"]))
	}
	add("entry", hx(t, v45["old 0.6 tag 4"]))
	add("evidence steps", hx(t, v45["old 0.6 kind 3"]))
	for _, c := range v45["kind 3"].([]any) {
		add("evidence steps", hx(t, c.(obj)["evidence"]))
	}
	v47 := val(t, "vectors-0.9.json", "V47_descriptor_transfer")
	for _, k := range []string{"descriptor", "refused, start at count 0", "refused, pin prev", "old line", "mixed"} {
		add("descriptor", hx(t, v47[k]))
	}
	v48 := val(t, "vectors-0.9.json", "V48_evidence_kind3")
	for _, k := range []string{"two transfers", "transfer and rotation", "not evidence",
		"transfer without its pin and rotation", "two transfers, one without its pin"} {
		add("evidence", hx(t, v48[k]))
		add("evidence steps", hx(t, v48[k]))
	}
	for _, x := range load(t, "vectors-0.6.json")["refusals_noncanonical"].(obj)["value"].([]any) {
		x := x.(obj)
		k := map[string]string{"entry": "entry", "genesis body": "genesis", "term start body": "start", "vote": "vote",
			"lost report": "lost", "evidence": "evidence", "descriptor": "descriptor"}[x["object"].(string)]
		if k != "" {
			add(k, hx(t, x["valid"]))
			add(k, hx(t, x["refused"]))
		}
	}
	d, err := ParseDescriptor(hx(t, val(t, "vectors-0.4.json", "V23a_descriptor")["descriptor"]))
	if err != nil {
		t.Fatal(err)
	}
	door := append([]byte{1}, func() []byte { k := Kid(d.DoorKeys[1].Public); return k[:] }()...)
	door = put32(door, d.DoorKeys[1].Day)
	door = append(door, GateWork)
	add("door", append(door, make([]byte, doorContentLen-len(door))...))
	ed := load(t, "ed25519/ed-inputs.json")
	for i, x := range ed["vectors"].([]any) {
		if i%7 != 0 {
			continue
		}
		x := x.(obj)
		add("sig", slices.Concat(hx(t, x["key"]), hx(t, x["sig"]), hx(t, x["msg"])))
	}
	for _, x := range ed["keys"].([]any) {
		add("key", hx(t, x.(obj)["key"]))
	}
	return s
}

const diffSeed = 20261129

func diffCorpus(t testing.TB) []diffItem {
	m := mix(diffSeed)
	var out []diffItem
	for _, s := range diffSources(t) {
		out = append(out, diffItem{K: s.k, X: hex.EncodeToString(s.b)})
		n := 24
		if s.k == "descriptor" {
			n = 8
		}
		if s.k == "sig" || s.k == "key" {
			n = 3
		}
		for range n {
			out = append(out, diffItem{K: s.k, X: hex.EncodeToString(m.mutate(s.b))})
		}
	}
	// held sets: subsets of each vector's objects with the genesis and the term 1 start, now and then a
	// broken copy of one of them
	for _, hf := range heldFiles {
		hs := val(t, hf.file, hf.key)
		now := uint64(hs["now"].(float64))
		objects := hs["objects"].(obj)
		ids := make([]string, 0, len(objects))
		for id := range objects {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for range 60 {
			o := []string{hs["genesis"].(string), hs["term 1 owner start"].(string)}
			for _, id := range ids {
				if m.n(3) != 0 {
					o = append(o, objects[id].(string))
				}
			}
			if m.n(3) == 0 && len(o) > 2 {
				i := 2 + m.n(len(o)-2)
				w, _ := hex.DecodeString(o[i])
				o = append(o, hex.EncodeToString(m.mutate(w)))
			}
			// the clock now and then before some of the objects
			at := now
			if m.n(4) == 0 {
				at = now - uint64(m.n(200_000))
			}
			out = append(out, diffItem{K: "held", Now: at, O: o})
		}
	}
	// parts, leaf lists and digest headers on the tree of vectors/parts/parts.json, from a seed of their own
	// so the items above keep their bytes
	pm := mix(diffSeed + 1)
	for _, s := range partSources(t) {
		out = append(out, diffItem{K: s.k, X: hex.EncodeToString(s.b)})
		for range 24 {
			out = append(out, diffItem{K: s.k, X: hex.EncodeToString(pm.mutate(s.b))})
		}
	}
	// the relay's own held sets, so the core checks their states too
	for _, rs := range relaySets(t) {
		g, _ := hex.DecodeString(rs.Objects[0])
		e, _ := ParseEntry(g)
		gb, _ := ParseGenesis(e.Body)
		cid := gb.Cid()
		out = append(out, diffItem{K: "held", Now: rs.Now, O: rs.Objects, C: hex.EncodeToString(cid[:])})
	}
	// kind 2 headers at the edges of their counts (8.1), not mutated, so the items above keep their bytes
	for _, c := range [][2]int{{0, 0}, {1, 0}, {0, 1}, {1, 1}, {1, 2}, {1, 3}, {3, 4}, {3, 5}, {300, 1}} {
		b := rekeyBody(RekeyRepair, 8, uint32(c[0]), uint16(c[1]), [32]byte{1})
		out = append(out, diffItem{K: "rekey", X: hex.EncodeToString(b)})
	}
	return out
}

func itemHash(it diffItem) string {
	h := sha256.New()
	h.Write([]byte(it.K))
	h.Write([]byte(it.X))
	for _, o := range it.O {
		h.Write([]byte(o))
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// diffCtx is what the harness checks against: the V5 community, term key 1, and the step below count 1 (c_1,
// the genesis id, O_0)
type diffCtx struct {
	cid, tk1, c1, gid, o0 [32]byte
	p                     partCtx
}

func newDiffCtx(t testing.TB) diffCtx {
	b := baseChain(t)
	return diffCtx{cid: b.cid, tk1: b.tk1, c1: a32(t, val(t, "vectors-0.2.json", "owner_chain")["c_1"]),
		gid: idOf(b.genesis), o0: b.o0, p: newPartCtx(t)}
}

// goVerdict is the relay's answer for one corpus item, as the rust harness gives it
func goVerdict(x diffCtx, it diffItem) diffVerdict {
	cid, tk1 := x.cid, x.tk1
	d := diffVerdict{H: itemHash(it)}
	b, _ := hex.DecodeString(it.X)
	var err error
	switch it.K {
	case "entry":
		_, err = ParseEntry(b)
	case "insert":
		_, err = NewChain(cid).Add(b)
	case "genesis":
		_, err = ParseGenesis(b)
	case "rotation":
		_, err = ParseRotation(b)
	case "start":
		_, err = ParseStartBody(b)
	case "vote":
		_, err = ParseVote(b)
	case "lost":
		_, err = ParseLostReport(b)
	case "evidence":
		_, err = ParseEvidence(b)
	case "evidence tk1":
		var fe *ForkEvidence
		if fe, err = ParseEvidence(b); err == nil {
			err = fe.checkEntries(tk1[:])
		}
	case "heartbeat":
		_, err = ParseHeartbeat(b)
	case "door":
		_, err = ParseDoorContent(b)
	case "rekey":
		_, err = ParseRekeyHeader(b)
	case "descriptor":
		_, err = ParseDescriptor(b)
	case "transfer":
		_, err = ParseTransfer(b)
	case "transfer alone", "transfer pinned":
		var e *Entry
		if e, err = ParseEntry(b); err == nil {
			if it.K == "transfer alone" {
				_, err = checkTransferAlone(e, cid)
			} else {
				_, err = checkTransferPinned(e, cid, x.c1, x.gid, x.o0)
			}
		}
	case "evidence steps":
		var fe *ForkEvidence
		if fe, err = ParseEvidence(b); err == nil {
			_, _, err = fe.ownerSteps()
		}
	case "sig":
		if len(b) < 96 {
			err = Truncated
		} else {
			err = VerifyRaw(b[:32], b[96:], b[32:96])
		}
	case "key":
		err = CheckKey(b)
	case "part", "part alone", "part e2", "top e2", "part d3", "top d3", "digest header", "leaf list e1",
		"leaf list e2":
		var p *Part
		p, err = x.p.check(it.K, b)
		d.P = err == nil && p != nil && !p.Full
	case "held":
		if it.C != "" {
			x, _ := hex.DecodeString(it.C)
			copy(cid[:], x)
		}
		c := NewChain(cid)
		for _, o := range it.O {
			w, _ := hex.DecodeString(o)
			_, e := c.Add(w)
			d.Add = append(d.Add, int(CodeOf(e)))
		}
		j := c.Judge(it.Now)
		if j == nil {
			d.State = obj{}
		} else {
			d.State = stateOf(j)
		}
		return d
	}
	d.V = int(CodeOf(err))
	return d
}

const diffFile = "relay/diff-rust.json"

// TestDifferentialRust compares the relay's answers with the rust core's on every corpus item: accept or
// refuse, the code, and for held sets each insert and the state
func TestDifferentialRust(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir(), diffFile))
	if err != nil {
		t.Skip("no rust verdicts: run relaycheck/diff.sh")
	}
	var want []diffVerdict
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	x := newDiffCtx(t)
	corpus := diffCorpus(t)
	if len(corpus) != len(want) {
		t.Fatalf("corpus %d items, rust verdicts %d", len(corpus), len(want))
	}
	kinds := map[string]int{}
	refused, codeDiff := 0, 0
	for i, it := range corpus {
		got := goVerdict(x, it)
		w := want[i]
		if got.H != w.H {
			t.Fatalf("item %d: corpus changed (%s, rust %s)", i, got.H, w.H)
		}
		kinds[it.K]++
		if it.K == "held" {
			if !reflect.DeepEqual(got.Add, w.Add) {
				t.Errorf("item %d held: inserts go %v rust %v", i, got.Add, w.Add)
			}
			if !reflect.DeepEqual(normal(got.State), normal(w.State)) {
				t.Errorf("item %d held: state\n go   %v\n rust %v", i, got.State, w.State)
			}
			continue
		}
		if (got.V == 0) != (w.V == 0) {
			t.Errorf("item %d %s: go %v rust %v on %s", i, it.K, Code(got.V), Code(w.V), it.X[:min(len(it.X), 80)])
			continue
		}
		if got.V != 0 {
			refused++
		}
		if got.P != w.P {
			t.Errorf("item %d %s: pending go %v rust %v", i, it.K, got.P, w.P)
		}
		if got.V != w.V {
			codeDiff++
			t.Errorf("item %d %s: code go %v rust %v", i, it.K, Code(got.V), Code(w.V))
		}
	}
	t.Logf("%d items %v, %d refused by both, %d code differences", len(corpus), kinds, refused, codeDiff)
}

// TestWriteDiffCorpus writes the corpus for the rust harness where KTK_DIFF_CORPUS names a file
func TestWriteDiffCorpus(t *testing.T) {
	p := os.Getenv("KTK_DIFF_CORPUS")
	if p == "" {
		t.Skip("KTK_DIFF_CORPUS not set")
	}
	b, err := json.Marshal(diffCorpus(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
