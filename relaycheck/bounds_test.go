package relaycheck

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"
)

// reads bounded by another function or by the parser, checked where they read

func TestTreeOfEmptyIsTheEmptyHash(t *testing.T) {
	if treeOf(nil) != sha256.Sum256(nil) {
		t.Fatal("empty tree is not H()")
	}
}

func TestOwnerStepsByCheckedLength(t *testing.T) {
	o := &owners{keys: [][32]byte{{1}, {2}}, versions: [][][32]byte{{{3}}}, commits: [][32]byte{{4}}}
	if _, _, ok := o.at(1); ok {
		t.Fatal("count 1 taken with no versions there")
	}
	if k, v, ok := o.at(0); !ok || k != [32]byte{1} || len(v) != 1 {
		t.Fatal("count 0 not found")
	}
	for _, n := range []uint16{0, 2, 0xffff} {
		if _, _, _, ok := o.below(n); ok {
			t.Fatalf("step below count %d taken", n)
		}
	}
	if c, v, k, ok := o.below(1); !ok || c != [32]byte{4} || len(v) != 1 || k != [32]byte{1} {
		t.Fatal("step below count 1 not found")
	}
}

func TestDigestHeaderReadByCheckedLength(t *testing.T) {
	for _, n := range []int{0, 1, digestHeaderLen - 1} {
		tp := &Part{Type: PartRunning, Bucket: 0xFF, Prefix: make([]byte, n)}
		if _, err := digestOf(tp); err != Value {
			t.Fatalf("%d B prefix: %v", n, err)
		}
	}
}

func TestLeafListAfterAShortDigestHeader(t *testing.T) {
	for _, n := range []int{0, 1, digestHeaderLen - 1} {
		tp := &Part{Type: PartRunning, Bucket: 0xFF, Prefix: make([]byte, n)}
		if err := checkLeaf(tp, tp, partObject{digest: true}, nil); err != Value {
			t.Fatalf("%d B prefix: %v", n, err)
		}
	}
}

func TestPartVerifyWithoutBytes(t *testing.T) {
	key := make([]byte, 32)
	if err := (&Part{}).Verify(key); err != Truncated {
		t.Fatal(err)
	}
	if err := (&Part{raw: make([]byte, sigLen-1)}).Verify(key); err != Truncated {
		t.Fatal(err)
	}
}

func TestNewerThanWithoutStarts(t *testing.T) {
	if err := (&Descriptor{}).NewerThan(&Descriptor{}); err != NotNewer {
		t.Fatal(err)
	}
}

func TestNewerThanShortRotationBody(t *testing.T) {
	rot := func(body []byte) *Entry { return &Entry{Header: Header{Type: TypeRotation}, Body: body} }
	start := []*Entry{{}}
	d := &Descriptor{Rotations: []*Entry{rot(make([]byte, 95))}, Starts: start}
	held := &Descriptor{Rotations: []*Entry{rot(make([]byte, 95))}, Starts: start}
	if err := d.NewerThan(held); err != NotNewer {
		t.Fatal(err)
	}
}

// the clear objects read by their fixed length: empty, one short and one long are refused before any field
func TestClearObjectsByLength(t *testing.T) {
	h := slices.Clone(baseChain(t).genesis[:headerLen])
	big := slices.Clone(h)
	binary.BigEndian.PutUint32(big[133:], capBody+1)
	post := append([]byte{1}, make([]byte, postHeaderLen-1)...)
	for _, c := range []struct {
		name string
		f    func([]byte) error
		b    []byte
		want Code
	}{
		{"header empty", func(b []byte) error { _, err := ParseHeader(b); return err }, nil, Truncated},
		{"header short", func(b []byte) error { _, err := ParseHeader(b); return err }, h[:headerLen-1], Truncated},
		{"header long", func(b []byte) error { _, err := ParseHeader(b); return err }, append(slices.Clone(h), 0), Trailing},
		{"header body over cap", func(b []byte) error { _, err := ParseHeader(b); return err }, big, Cap},
		{"header", func(b []byte) error { _, err := ParseHeader(b); return err }, h, 0},
		{"mention empty", func(b []byte) error { _, err := ParseMentionWrap(b); return err }, nil, Truncated},
		{"mention short", func(b []byte) error { _, err := ParseMentionWrap(b); return err }, make([]byte, mentionWrapLen-1), Truncated},
		{"mention long", func(b []byte) error { _, err := ParseMentionWrap(b); return err }, make([]byte, mentionWrapLen+1), Trailing},
		{"post empty", func(b []byte) error { _, err := ParsePostHeader(b); return err }, nil, Truncated},
		{"post short", func(b []byte) error { _, err := ParsePostHeader(b); return err }, post[:postHeaderLen-1], Truncated},
		{"post long", func(b []byte) error { _, err := ParsePostHeader(b); return err }, append(slices.Clone(post), 0), Trailing},
		{"door empty", func(b []byte) error { _, err := ParseDoorContent(b); return err }, nil, Truncated},
		{"door long", func(b []byte) error { _, err := ParseDoorContent(b); return err }, make([]byte, doorContentLen+1), Trailing},
	} {
		if got := CodeOf(c.f(c.b)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
