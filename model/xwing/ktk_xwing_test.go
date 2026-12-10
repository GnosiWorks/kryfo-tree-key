// SPDX-License-Identifier: AGPL-3.0-only
// ktk 0.2 x-wing vectors, one implementation only (filippo.io/hpke v0.4.0).
// copy into a scratch copy of that module (go mod edit: x/crypto v0.45.0, x/sys v0.38.0, for an offline
// build from the local cache) and run: go test -run KTK -v .
// not the xw-1 gate: the gate needs go crypto/hpke and the rust hpke crate to agree.
package hpke

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"testing"
)

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func TestKTKXWing(t *testing.T) {
	kem, kdf, aead := MLKEM768X25519(), HKDFSHA256(), AES256GCM()
	seed := seq(0x00, 32)
	sk, err := kem.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	pkb := pk.Bytes()

	info := append([]byte("ktk/1 join packet\x00"), bytes.Repeat([]byte{0x11}, 32)...)
	info = append(info, bytes.Repeat([]byte{0x22}, 32)...)
	pt := []byte("ktk/1 test plaintext")
	rnd := seq(0x20, 64)

	setupDerandomizedEncap(t, rnd, pk)
	enc, sender, err := NewSender(pk, kdf, aead, info)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := sender.Seal(nil, pt)
	if err != nil {
		t.Fatal(err)
	}
	testingOnlyGenerateKey, testingOnlyEncapsulate = nil, nil

	r, err := NewRecipient(enc, sk, kdf, aead, info)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Open(nil, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatal("open failed", err)
	}
	ssDecap, err := sk.(*hybridPrivateKey).decap(enc)
	if err != nil {
		t.Fatal(err)
	}

	// all-zero x25519 share: last 32 bytes of enc set to zero
	bad := bytes.Clone(enc)
	for i := len(bad) - 32; i < len(bad); i++ {
		bad[i] = 0
	}
	_, zerr := NewRecipient(bad, sk, kdf, aead, info)
	zeroRefused := zerr != nil
	if !zeroRefused {
		t.Error("all-zero share accepted")
	}

	h := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	out := map[string]any{
		"source":           "filippo.io/hpke v0.4.0 (go.mod pins changed for an offline build: x/crypto v0.45.0, x/sys v0.38.0), go " + runtime.Version(),
		"suite":            "kem 0x647a, kdf 0x0001, aead 0x0002, mode base",
		"seed":             hex.EncodeToString(seed),
		"pk":               hex.EncodeToString(pkb),
		"pk_len":           len(pkb),
		"pk_sha256":        h(pkb),
		"randomness":       hex.EncodeToString(rnd),
		"info":             hex.EncodeToString(info),
		"plaintext":        hex.EncodeToString(pt),
		"enc":              hex.EncodeToString(enc),
		"enc_len":          len(enc),
		"enc_sha256":       h(enc),
		"kem_shared":       hex.EncodeToString(ssDecap),
		"ciphertext":       hex.EncodeToString(ct),
		"zero_share_error": errString(zerr),
		"zero_share_refused": zeroRefused,
	}
	j, _ := json.MarshalIndent(out, "", "  ")
	if p := os.Getenv("KTK_OUT"); p != "" {
		if err := os.WriteFile(p, j, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("pk sha256 %s enc sha256 %s ss %x zero refused %v (%v)", h(pkb), h(enc), ssDecap, zeroRefused, zerr)
}


func errString(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}
