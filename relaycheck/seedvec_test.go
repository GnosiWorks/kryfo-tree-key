package relaycheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// V89 and V90 (seed/seed.json): evidence above a carried transfer and outside signatures, as the core checks them

const seedNow = uint64(1_796_000_000)

func codeName(err error) string {
	if err == nil {
		return "ok"
	}
	return err.(Code).String()
}

// the V89 verdicts of a relay that holds only the V47 descriptor
func v89Verdicts(t *testing.T, ev []byte) obj {
	t.Helper()
	d := v47(t, "descriptor")
	old := addedChain(d)
	if err := old.AddEvidence(ev); err != nil {
		t.Fatal(err)
	}
	c, err := NewChainFromDescriptor(d)
	if err != nil {
		t.Fatal(err)
	}
	before := c.Judge(seedNow)
	if err := c.AddEvidence(ev); err != nil {
		t.Fatal(err)
	}
	j := c.Judge(seedNow)
	tamp := bytes.Clone(ev)
	tamp[len(tamp)-1] ^= 1
	return obj{
		"unseeded":                  codeName(old.Judge(seedNow).CheckEvidence(ev)),
		"seeded, before":            codeName(before.CheckEvidence(ev)),
		"seeded, frozen before":     before.Frozen,
		"seeded, frozen after":      j.Frozen,
		"seeded, term start held":   j.TermStart != nil,
		"seeded, owner evidence":    hex.EncodeToString(j.OwnerEvidence),
		"seeded, last byte flipped": codeName(j.CheckEvidence(tamp)),
	}
}

// writes the V89 value for model/seed/seed.py to merge, only with KTK_SEED_V89_OUT set
func TestSeedV89Write(t *testing.T) {
	out := os.Getenv("KTK_SEED_V89_OUT")
	if out == "" {
		t.Skip()
	}
	ev := aboveTransfer(t)
	e, err := ParseEvidence(ev)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := v44(t)
	rot2 := hx(t, x["rotation 2"].(obj)["wire"])
	tr := e.A
	if bytes.Equal(tr, rot2) {
		tr = e.B
	}
	te := mustEntry(t, tr)
	tid := te.ID()
	sum := sha256.Sum256(ev)
	v := obj{
		"inputs": obj{
			"descriptor":         "vectors-0.9.json V47_descriptor_transfer descriptor",
			"rotation 2":         "vectors-0.9.json V44_owner_transfer rotation 2",
			"signer":             "s'_1 of V44 (new chain)",
			"new owner key seed": hex.EncodeToString(fill(0x5a)),
			"new head":           hex.EncodeToString(fill(0x6b)),
			"new salt":           hex.EncodeToString(bytes.Repeat([]byte{0x7c}, 16)),
			"time":               uint64(x["inputs"].(obj)["rotation 2 time"].(float64)) + 100,
			"now":                seedNow,
		},
		"transfer at count 2": obj{"wire": hex.EncodeToString(tr), "entry id": hex.EncodeToString(tid[:])},
		"evidence":            hex.EncodeToString(ev),
		"evidence length":     len(ev),
		"sha-256":             hex.EncodeToString(sum[:]),
		"relay":               v89Verdicts(t, ev),
	}
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func seedFile(t *testing.T) obj {
	t.Helper()
	b, err := os.ReadFile("../vectors/seed/seed.json")
	if err != nil {
		t.Fatal(err)
	}
	var f obj
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSeedV89(t *testing.T) {
	x := seedFile(t)["V89_evidence_above_transfer"].(obj)["value"].(obj)
	ev := hx(t, x["evidence"])
	if !bytes.Equal(ev, aboveTransfer(t)) {
		t.Fatal("evidence bytes differ from the relay test's")
	}
	got, _ := json.Marshal(v89Verdicts(t, ev))
	want, _ := json.Marshal(x["relay"])
	if !bytes.Equal(got, want) {
		t.Fatalf("verdicts\n got %s\nwant %s", got, want)
	}
}

func outsideMsg(t *testing.T, m any) []byte {
	t.Helper()
	if s, ok := m.(string); ok {
		return hx(t, s)
	}
	o := m.(obj)
	b := hx(t, o["head"])
	for len(b) < int(o["length"].(float64)) {
		b = append(b, byte(o["fill"].(float64)))
	}
	return b
}

func TestSeedV90(t *testing.T) {
	x := seedFile(t)["V90_outside_signatures"].(obj)["value"].(obj)
	ds := map[string]*Descriptor{}
	for k, v := range x["descriptors"].(obj) {
		dv := v.(obj)
		d := mustDesc(t, dv["bytes"])
		r, key, err := d.OwnerKey()
		if err != nil || float64(r) != dv["count"].(float64) || key != a32(t, dv["owner key"]) {
			t.Fatalf("%s: owner key %d %x %v", k, r, key, err)
		}
		ds[k] = d
	}
	n := 0
	for _, c := range x["cases"].([]any) {
		cs := c.(obj)
		d := ds[cs["descriptor"].(string)]
		msg := outsideMsg(t, cs["message"])
		// the verifier's count rule (11.4) around VerifyOutside: below refused, above held
		r := uint16(msg[32])<<8 | uint16(msg[33])
		have, _, _ := d.OwnerKey()
		got := ""
		switch {
		case !bytes.Equal(msg[:32], d.Cid[:]):
			got = "Cid"
		case r < have:
			got = "refused"
		case r > have:
			got = "held"
		default:
			got = codeName(d.VerifyOutside(cs["label"].(string), msg, hx(t, cs["signature"])))
		}
		if got != cs["verdict"].(string) {
			t.Fatalf("%s: %s, want %s", cs["name"], got, cs["verdict"])
		}
		n++
	}
	if n < 12 {
		t.Fatal("too few cases")
	}
}
