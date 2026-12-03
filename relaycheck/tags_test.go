package relaycheck

import (
	"encoding/binary"
	"testing"
)

func TestBucketTagForms(t *testing.T) {
	for _, v := range []string{"t", "l", "0", "9", "63", "s0", "s7", "s262143"} {
		if !BucketTagOK(v) {
			t.Errorf("%q refused", v)
		}
	}
	for _, v := range []string{"", "T", "64", "01", "-1", "+1", " 1", "s", "s01", "s-1", "s+1", "s262144",
		"s4294967296", "l0", "t0", "st", "x", "1e1", "0x1"} {
		if BucketTagOK(v) {
			t.Errorf("%q taken", v)
		}
	}
}

// a part head with no prefix and no items, padded to its class: enough for the tag
func headOnly(ptype, bucket, index, count byte, items uint16, windowEnd uint64) []byte {
	b := make([]byte, 256)
	b[0], b[1] = 1, ptype
	binary.BigEndian.PutUint64(b[66:], windowEnd)
	b[74], b[75], b[76] = bucket, index, count
	binary.BigEndian.PutUint16(b[77:], items)
	return b
}

func TestPartTagFromTheHead(t *testing.T) {
	cases := []struct {
		b   []byte
		tag string
	}{
		{headOnly(PartRekey, 0xFF, 0, 1, 0, 0), "t"},
		{headOnly(PartLinks, 0xFF, 0, 1, 0, 0), "t"},
		{headOnly(PartRekey, 16, 1, 2, 0, 0), "16"},
		{headOnly(PartDaily, 63, 0, 1, 0, 5), "63"},
		{headOnly(PartMissed, 0xFD, 0, 1, 1, 5), "l"},
		{headOnly(PartRebuild, 0xFE, 0, 1, 1, 200), "s200"},
		{headOnly(PartRebuild, 0xFE, 0, 1, 1, 0), "s0"},
	}
	for i, c := range cases {
		if err := PartTagMatches(c.b, c.tag); err != nil {
			t.Errorf("case %d: %v", i, err)
		}
		if !BucketTagOK(c.tag) {
			t.Errorf("case %d: %q not a written form", i, c.tag)
		}
		// any other value is refused
		for _, w := range []string{"t", "16", "63", "l", "s200", "s0", "s201", "0"} {
			if w != c.tag && PartTagMatches(c.b, w) == nil {
				t.Errorf("case %d: %q taken for %q", i, w, c.tag)
			}
		}
	}
	// a seal past the deepest tree has no tag; a head the envelope refuses has none either
	if PartTagMatches(headOnly(PartRebuild, 0xFE, 0, 1, 1, 1<<maxDepth), "s262144") == nil {
		t.Error("a seal past the tree")
	}
	if PartTagMatches(headOnly(PartRebuild, 0xFD, 0, 1, 1, 3), "l") == nil {
		t.Error("a seal in the list bucket")
	}
	if PartTagMatches(headOnly(PartRekey, 64, 0, 1, 0, 0), "64") == nil {
		t.Error("bucket 64")
	}
}
