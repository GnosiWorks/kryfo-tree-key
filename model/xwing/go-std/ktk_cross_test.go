// SPDX-License-Identifier: AGPL-3.0-only
// ktk x-wing cross-check, go stdlib crypto/hpke. added to the package through go test -overlay only.
package hpke

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"testing"
)

type ktkIn struct {
	Seed      string `json:"seed"`
	Plaintext string `json:"plaintext"`
	Cases     []struct {
		Name, Info, Randomness string
	} `json:"cases"`
	Low []string `json:"x25519_low_order_u"`
}

type ktkSeal struct {
	From string `json:"from,omitempty"`
	Name string `json:"name"`
	Enc  string `json:"enc"`
	Ct   string `json:"ct"`
	Ss   string `json:"ss,omitempty"`
}

func ktkHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestKTKCross(t *testing.T) {
	var in ktkIn
	raw, err := os.ReadFile(os.Getenv("KTK_IN"))
	if err != nil {
		t.Skip("no KTK_IN")
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	kem, kdf, aead := MLKEM768X25519(), HKDFSHA256(), AES256GCM()
	sk, err := kem.NewPrivateKey(ktkHex(in.Seed))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	pt := ktkHex(in.Plaintext)
	out := map[string]any{"impl": "go-std", "version": "crypto/hpke, " + runtime.Version(), "pk": hex.EncodeToString(pk.Bytes())}
	var cases, rnds []ktkSeal
	infos := map[string][]byte{}
	var firstEnc []byte
	for _, c := range in.Cases {
		info := ktkHex(c.Info)
		infos[c.Name] = info
		setupDerandomizedEncap(t, ktkHex(c.Randomness), pk)
		enc, s, err := NewSender(pk, kdf, aead, info)
		if err != nil {
			t.Fatal(err)
		}
		ct, err := s.Seal(nil, pt)
		if err != nil {
			t.Fatal(err)
		}
		testingOnlyGenerateKey, testingOnlyEncapsulate = nil, nil
		ss, err := sk.(*hybridPrivateKey).decap(enc)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(sk, kdf, aead, info, append(bytes.Clone(enc), ct...))
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatal("own open", err)
		}
		if firstEnc == nil {
			firstEnc = enc
		}
		cases = append(cases, ktkSeal{Name: c.Name, Enc: hex.EncodeToString(enc), Ct: hex.EncodeToString(ct), Ss: hex.EncodeToString(ss)})
		// a real random seal through the public api, for the others to open
		_ = rand.Reader
		renc, rs, err := NewSender(pk, kdf, aead, info)
		if err != nil {
			t.Fatal(err)
		}
		rct, _ := rs.Seal(nil, pt)
		rnds = append(rnds, ktkSeal{Name: c.Name, Enc: hex.EncodeToString(renc), Ct: hex.EncodeToString(rct)})
	}
	var low []map[string]any
	for _, u := range in.Low {
		bad := append(bytes.Clone(firstEnc[:1088]), ktkHex(u)...)
		_, err := NewRecipient(bad, sk, kdf, aead, infos[in.Cases[0].Name])
		e := ""
		if err != nil {
			e = err.Error()
		}
		low = append(low, map[string]any{"u": u, "refused": err != nil, "err": e})
	}
	var opened []map[string]any
	if p := os.Getenv("KTK_FOREIGN"); p != "" {
		var fs []ktkSeal
		fr, _ := os.ReadFile(p)
		if err := json.Unmarshal(fr, &fs); err != nil {
			t.Fatal(err)
		}
		for _, s := range fs {
			r, err := NewRecipient(ktkHex(s.Enc), sk, kdf, aead, infos[s.Name])
			ok := false
			if err == nil {
				var got []byte
				got, err = r.Open(nil, ktkHex(s.Ct))
				ok = err == nil && bytes.Equal(got, pt)
			}
			e := ""
			if err != nil {
				e = err.Error()
			}
			opened = append(opened, map[string]any{"from": s.From, "name": s.Name, "ok": ok, "err": e})
		}
	}
	out["cases"], out["random_seals"], out["low_order"], out["opened"] = cases, rnds, low, opened
	j, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(os.Getenv("KTK_OUT"), j, 0o644); err != nil {
		t.Fatal(err)
	}
}
