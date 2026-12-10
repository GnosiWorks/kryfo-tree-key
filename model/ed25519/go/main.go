// SPDX-License-Identifier: AGPL-3.0-only
// ktk ed25519 cross-check, go: crypto/ed25519 as it is, and the 2.1 rule as a wrapper (canonical A and R,
// not small order, then crypto/ed25519.Verify, which checks S < L and the cofactorless equation).
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"

	"filippo.io/edwards25519"
)

var small = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// steps 1 and 2 of 2.1: decodes, re-encodes to the same bytes (y < p, no x = -0), not one of the eight
func pointOK(b []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil || !bytes.Equal(p.Bytes(), b) {
		return false
	}
	for _, s := range small {
		if bytes.Equal(b, h(s)) {
			return false
		}
	}
	return true
}

func main() {
	var in struct {
		Vectors []map[string]any
		Keys    []map[string]any
	}
	raw, _ := os.ReadFile(os.Args[1])
	if err := json.Unmarshal(raw, &in); err != nil {
		panic(err)
	}
	var out []map[string]any
	for _, v := range in.Vectors {
		key, sig, msg := h(v["key"].(string)), h(v["sig"].(string)), h(v["msg"].(string))
		raw := ed25519.Verify(ed25519.PublicKey(key), msg, sig)
		wrap := pointOK(key) && pointOK(sig[:32]) && raw
		out = append(out, map[string]any{"id": v["id"], "go_verify": raw, "go_2_1": wrap})
	}
	var keys []map[string]any
	for _, k := range in.Keys {
		b := h(k["key"].(string))
		_, err := new(edwards25519.Point).SetBytes(b)
		keys = append(keys, map[string]any{"id": k["id"], "go_setbytes_accepts": err == nil, "go_2_1_accepts": pointOK(b)})
	}
	j, _ := json.MarshalIndent(map[string]any{"impl": "go", "version": "crypto/ed25519 " + runtime.Version() + ", filippo.io/edwards25519 v1.2.0 for the wrapper", "vectors": out, "keys": keys}, "", " ")
	os.WriteFile(os.Args[2], j, 0o644)
}
