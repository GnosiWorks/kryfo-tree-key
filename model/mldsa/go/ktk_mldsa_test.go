// SPDX-License-Identifier: AGPL-3.0-only
// ktk ml-dsa-65 cross-check, go stdlib internal ml-dsa. added to the package through go test -overlay only.
package mldsa

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"testing"
)

func TestKTKMLDSA(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("KTK_IN"))
	if err != nil {
		t.Skip("no KTK_IN")
	}
	var in struct {
		Seeds []struct {
			K int    `json:"k"`
			Q string `json:"q_k"`
		} `json:"seeds"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	type key struct {
		K  int    `json:"k"`
		Pk string `json:"pk"`
	}
	out := struct {
		Impl    string `json:"impl"`
		Version string `json:"version"`
		Keys    []key  `json:"keys"`
	}{Impl: "go", Version: "crypto/internal/fips140/mldsa, " + runtime.Version()}
	for _, s := range in.Seeds {
		q, err := hex.DecodeString(s.Q)
		if err != nil {
			t.Fatal(err)
		}
		sk, err := NewPrivateKey65(q)
		if err != nil {
			t.Fatal(err)
		}
		pk := sk.PublicKey().Bytes()
		if len(pk) != 1952 {
			t.Fatal("size", len(pk))
		}
		out.Keys = append(out.Keys, key{s.K, hex.EncodeToString(pk)})
	}
	b, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(os.Getenv("KTK_OUT"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}
