package relaycheck

import (
	"crypto/sha256"
	"encoding/binary"
)

// caps at the boundary (2.4)
const (
	capBody        = 32768
	capTrailer     = 1024
	capVoters      = 4
	capRotations   = 64
	capEvidence    = 4096
	capDescriptor  = 65536
	capStarts      = 5
	capEntitlement = 512
	capPart        = 65536
	maxTermJump    = 1000
	// entries further ahead of the caller's clock than this are held, not applied (5.6)
	clockAhead = 3 * 3600
)

// reader reads fixed fields (1.1). the first short read sets err, and every later read gives zeros
type reader struct {
	b   []byte
	at  int
	err error
}

func newReader(b []byte) *reader { return &reader{b: b} }

func (r *reader) left() int { return len(r.b) - r.at }

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || r.left() < n {
		r.err = Truncated
		return nil
	}
	s := r.b[r.at : r.at+n]
	r.at += n
	return s
}

func (r *reader) u8() byte {
	s := r.take(1)
	if s == nil {
		return 0
	}
	return s[0]
}

func (r *reader) u16() uint16 {
	s := r.take(2)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint16(s)
}

func (r *reader) u32() uint32 {
	s := r.take(4)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint32(s)
}

func (r *reader) u64() uint64 {
	s := r.take(8)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint64(s)
}

func (r *reader) a32() (a [32]byte) {
	copy(a[:], r.take(32))
	return
}

func (r *reader) a8() (a [8]byte) {
	copy(a[:], r.take(8))
	return
}

func (r *reader) a64() (a [64]byte) {
	copy(a[:], r.take(64))
	return
}

// a length checked against its cap before anything is read
func (r *reader) lenU16(capN int) (int, error) {
	n := int(r.u16())
	if r.err != nil {
		return 0, r.err
	}
	if n > capN {
		return 0, Cap
	}
	return n, nil
}

func (r *reader) lenU32(capN int) (int, error) {
	n := r.u32()
	if r.err != nil {
		return 0, r.err
	}
	if uint64(n) > uint64(capN) {
		return 0, Cap
	}
	return int(n), nil
}

func (r *reader) zeros(n int) error {
	s := r.take(n)
	if r.err != nil {
		return r.err
	}
	if !allZero(s) {
		return Reserved
	}
	return nil
}

func (r *reader) finish() error {
	if r.err != nil {
		return r.err
	}
	if r.left() != 0 {
		return Trailing
	}
	return nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func put16(v []byte, x uint16) []byte { return binary.BigEndian.AppendUint16(v, x) }
func put32(v []byte, x uint32) []byte { return binary.BigEndian.AppendUint32(v, x) }
func put64(v []byte, x uint64) []byte { return binary.BigEndian.AppendUint64(v, x) }

// lbl is `ktk/1 <name>` and one zero byte (1.3)
func lbl(name string) []byte {
	b := append([]byte("ktk/1 "), name...)
	return append(b, 0)
}

// hl is H(LBL(name) || parts)
func hl(name string, parts ...[]byte) [32]byte {
	h := sha256.New()
	h.Write(lbl(name))
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Kid is the first 8 B of H(LBL("key id") || pub) (1.4)
func Kid(pub []byte) [8]byte {
	d := hl("key id", pub)
	var k [8]byte
	copy(k[:], d[:8])
	return k
}

// sizeClass gives the padded size of n bytes (8.7): 256 B steps to 4 KB, then 8, 16, 32 and 64 KB
func sizeClass(n int) int {
	if n <= 4096 {
		c := (n + 255) / 256 * 256
		if c == 0 {
			c = 256
		}
		return c
	}
	for _, c := range []int{8192, 16384, 32768, 65536} {
		if n <= c {
			return c
		}
	}
	return 0
}

// mth is the RFC 6962 merkle tree hash with SHA-256
func mth(leaves [][]byte) [32]byte {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return sha256.Sum256(append([]byte{0}, leaves[0]...))
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	l, r := mth(leaves[:k]), mth(leaves[k:])
	b := append([]byte{1}, l[:]...)
	return sha256.Sum256(append(b, r[:]...))
}
