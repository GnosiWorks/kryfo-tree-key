package relaycheck

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"

	"filippo.io/edwards25519"
)

// the eight canonical encodings of small-order points (2.1 step 2)
var smallOrder = func() [][]byte {
	var out [][]byte
	for _, s := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	} {
		b, _ := hex.DecodeString(s)
		out = append(out, b)
	}
	return out
}()

// pointOK is steps 1 and 2 of 2.1: decodes and re-encodes to the same bytes (y below p, no x = 0 with the
// sign bit), and is not one of the eight. a list check alone would miss the six non-canonical ones
func pointOK(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil || !bytes.Equal(p.Bytes(), b) {
		return false
	}
	for _, s := range smallOrder {
		if bytes.Equal(b, s) {
			return false
		}
	}
	return true
}

// CheckKey is the check of a key at issue (2.1): certificates, voter lists, term keys, admin and owner keys
func CheckKey(pub []byte) error {
	if !pointOK(pub) {
		return KeyAtIssue
	}
	return nil
}

// VerifyRaw checks a signature over the exact message under SIG-1. crypto/ed25519 then checks S below L
// and the cofactorless equation
func VerifyRaw(pub, msg, sig []byte) error {
	if len(sig) != 64 || !pointOK(pub) || !pointOK(sig[:32]) {
		return Signature
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return Signature
	}
	return nil
}

// verify checks `Sign(key, name, bytes)`, which signs LBL(name) || bytes
func verify(pub []byte, name string, msg []byte, sig []byte) error {
	m := append(lbl(name), msg...)
	return VerifyRaw(pub, m, sig)
}
