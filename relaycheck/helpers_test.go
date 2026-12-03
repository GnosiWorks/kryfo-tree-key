package relaycheck

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// the vectors folder; KTK_VECTORS points elsewhere to run another copy
func vectorsDir() string {
	if d := os.Getenv("KTK_VECTORS"); d != "" {
		return d
	}
	return filepath.Join("..", "vectors")
}

type obj = map[string]any

func load(t testing.TB, name string) obj {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorsDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	var v obj
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// val is the "value" of a vector key
func val(t testing.TB, file, key string) obj {
	t.Helper()
	v, ok := load(t, file)[key].(obj)
	if !ok {
		t.Fatalf("%s: no %s", file, key)
	}
	if x, ok := v["value"].(obj); ok {
		return x
	}
	return v
}

func hx(t testing.TB, x any) []byte {
	t.Helper()
	s, ok := x.(string)
	if !ok {
		t.Fatalf("not a hex string: %v", x)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func a32(t testing.TB, x any) (a [32]byte) {
	t.Helper()
	b := hx(t, x)
	if len(b) != 32 {
		t.Fatalf("want 32 bytes, got %d", len(b))
	}
	copy(a[:], b)
	return
}

func wireOf(header, body, sig []byte) []byte {
	w := append(append(append([]byte{}, header...), body...), sig...)
	return append(w, 0, 0)
}

func mustEntry(t testing.TB, w []byte) *Entry {
	t.Helper()
	e, err := ParseEntry(w)
	if err != nil {
		t.Fatalf("entry refused: %v", err)
	}
	return e
}

func idHex(id [32]byte) string { return hex.EncodeToString(id[:]) }

var codeByName = func() map[string]Code {
	m := map[string]Code{}
	for c, n := range codeNames {
		m[n] = c
	}
	return m
}()

// the base chain of the 0.2 vectors: genesis, the term 1 owner start, the first rekey, the requests entry
type base struct {
	cid                              [32]byte
	genesis, ownerStart, rekey, reqs []byte
	o0, tk1, tk2                     [32]byte
	admins                           [][32]byte
}

func baseChain(t testing.TB) base {
	t.Helper()
	g := val(t, "vectors-0.2.json", "genesis")
	os_ := val(t, "vectors-0.2.json", "owner_term_start")
	rk := val(t, "vectors-0.2.json", "rekey")
	rq := val(t, "vectors-0.2.json", "requests_entry")
	k := val(t, "vectors-0.2.json", "keys")
	b := base{
		cid:        a32(t, g["cid"]),
		genesis:    wireOf(hx(t, g["header"]), hx(t, g["body"]), hx(t, g["signature"])),
		ownerStart: hx(t, os_["wire"]),
		rekey:      wireOf(hx(t, rk["header"]), hx(t, rk["body"]), hx(t, rk["signature"])),
		reqs:       wireOf(hx(t, rq["header"]), hx(t, rq["body (salt || ct)"]), hx(t, rq["signature"])),
		o0:         a32(t, k["O_0"]),
		tk1:        a32(t, k["term key 1"]),
		tk2:        a32(t, k["term key 2"]),
	}
	for _, x := range k["admin keys K,A,B,C"].([]any) {
		b.admins = append(b.admins, a32(t, x))
	}
	return b
}

func chainOf(t testing.TB, cid [32]byte, wires ...[]byte) *Chain {
	t.Helper()
	c := NewChain(cid)
	for _, w := range wires {
		if _, err := c.Add(w); err != nil {
			t.Fatalf("add refused: %v", err)
		}
	}
	return c
}

// the state keys the held-set vectors list
func stateOf(j *Judgement) obj {
	hexes := func(ids [][32]byte) []any {
		out := []any{}
		for _, id := range ids {
			out = append(out, idHex(id))
		}
		return out
	}
	opt := func(p *[32]byte) any {
		if p == nil {
			return nil
		}
		return idHex(*p)
	}
	var fork any
	if j.ForkAt != nil {
		fork = float64(*j.ForkAt)
	}
	return obj{
		"path":       hexes(j.Path),
		"head":       idHex(j.Head),
		"disputed":   j.Disputed,
		"fork_at":    fork,
		"term_start": opt(j.TermStart),
		"settled":    opt(j.Settled),
		"dispute":    hexes(j.Dispute),
		"frozen":     j.Frozen,
	}
}
