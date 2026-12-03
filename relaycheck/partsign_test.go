package relaycheck

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// parts signed by the ffi's ktk_parts_sign (crates/kryfo-ktk-ffi/src/tests_parts.rs relay_handoff writes them
// to KTK_PARTSIGN_OUT) through the relay's checks: the keeper's first keying, a root-only rekey, a removal
// over three buckets and a grow on the V28 chain, every wrap part with its top part 0 and alone, and two
// rebuild seals. relaycheck/partsign.sh runs both sides
func TestPartsSignedByTheFFI(t *testing.T) {
	path := os.Getenv("KTK_PARTSIGN")
	if path == "" {
		t.Skip("KTK_PARTSIGN not set: run relaycheck/partsign.sh")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var x struct {
		Cid    string     `json:"cid"`
		Now    uint64     `json:"now"`
		Wires  []string   `json:"wires"`
		Rekeys [][]string `json:"rekeys"`
		Seals  []string   `json:"seals"`
	}
	if err := json.Unmarshal(b, &x); err != nil {
		t.Fatal(err)
	}
	if len(x.Wires) != 6 || len(x.Rekeys) != 4 || len(x.Seals) != 2 {
		t.Fatalf("hand-off file: %d wires, %d rekeys, %d seals", len(x.Wires), len(x.Rekeys), len(x.Seals))
	}
	var wires [][]byte
	for _, w := range x.Wires {
		wires = append(wires, hx(t, w))
	}
	j := chainOf(t, a32(t, x.Cid), wires...).Judge(x.Now)
	if j.Head != idOf(wires[len(wires)-1]) {
		t.Fatal("the rekeys are not on the chain")
	}
	n := 0
	for i, r := range x.Rekeys {
		top := hx(t, r[0])
		for k, s := range r {
			p := hx(t, s)
			got, err := j.CheckPartWith(p, top)
			if err != nil || !got.Full {
				t.Fatalf("rekey %d part %d: %v", i, k, err)
			}
			// the b tag a member fetches it by
			if tag, ok := PartTag(got); !ok || PartTagMatches(p, tag) != nil || (k == 0) != (tag == "t") {
				t.Fatalf("rekey %d part %d tag %q", i, k, tag)
			}
			alone, err := j.CheckPart(p)
			if err != nil || alone.Full != (k == 0) {
				t.Fatalf("rekey %d part %d alone: %v", i, k, err)
			}
			// one byte of an item changed: refused
			bad := append([]byte{}, p...)
			bad[81+len(got.Prefix)] ^= 1
			if _, err := j.CheckPartWith(bad, top); err == nil {
				t.Fatalf("rekey %d part %d bent", i, k)
			}
			n++
		}
	}
	if len(x.Rekeys[2]) < 3 {
		t.Fatal("the removal is not over three buckets")
	}
	for i, s := range x.Seals {
		got, err := j.CheckPart(hx(t, s))
		if err != nil || !got.Full || got.Type != PartRebuild {
			t.Fatalf("seal %d: %v", i, err)
		}
		if tag, _ := PartTag(got); tag != "s"+strconv.FormatUint(got.WindowEnd, 10) || !BucketTagOK(tag) {
			t.Fatalf("seal %d tag %q", i, tag)
		}
	}
	t.Logf("%d wrap parts and %d seals taken", n, len(x.Seals))
}
