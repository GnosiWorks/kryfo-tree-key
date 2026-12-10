// SPDX-License-Identifier: AGPL-3.0-only
// x-wing in hpke base mode composed by hand from go's crypto/mlkem (+ mlkemtest for fixed randomness),
// crypto/ecdh, crypto/sha3, crypto/hkdf and crypto/aes. a second go path: own combiner and key schedule,
// no crypto/hpke. the ml-kem code is go's, shared with crypto/hpke.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"runtime"
)

const label = `\.//^\`

var suite = []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0, 1, 0, 2}

type key struct {
	dk  *mlkem.DecapsulationKey768
	x   *ecdh.PrivateKey
	pkx []byte
}

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func keygen(seed []byte) key {
	x := sha3.SumSHAKE256(seed, 96)
	dk, err := mlkem.NewDecapsulationKey768(x[:64])
	must(err)
	xk, err := ecdh.X25519().NewPrivateKey(x[64:])
	must(err)
	return key{dk, xk, xk.PublicKey().Bytes()}
}

func (k key) pk() []byte { return append(k.dk.EncapsulationKey().Bytes(), k.pkx...) }

func combine(ssm, ssx, ctx, pkx []byte) []byte {
	s := sha3.New256()
	s.Write(ssm)
	s.Write(ssx)
	s.Write(ctx)
	s.Write(pkx)
	s.Write([]byte(label))
	return s.Sum(nil)
}

func encap(k key, rnd []byte) (enc, ss []byte) {
	ssm, ctm, err := mlkemtest.Encapsulate768(k.dk.EncapsulationKey(), rnd[:32])
	must(err)
	e, err := ecdh.X25519().NewPrivateKey(rnd[32:])
	must(err)
	peer, err := ecdh.X25519().NewPublicKey(k.pkx)
	must(err)
	ssx, err := e.ECDH(peer)
	must(err)
	ctx := e.PublicKey().Bytes()
	return append(ctm, ctx...), combine(ssm, ssx, ctx, k.pkx)
}

func decap(k key, enc []byte) ([]byte, error) {
	if len(enc) != 1120 {
		return nil, errors.New("bad enc length")
	}
	ssm, err := k.dk.Decapsulate(enc[:1088])
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(enc[1088:])
	if err != nil {
		return nil, err
	}
	ssx, err := k.x.ECDH(peer)
	if err != nil {
		return nil, err
	}
	return combine(ssm, ssx, enc[1088:], k.pkx), nil
}

func lext(salt []byte, lab string, ikm []byte) []byte {
	in := append(append(append([]byte("HPKE-v1"), suite...), lab...), ikm...)
	p, err := hkdf.Extract(sha256.New, in, salt)
	must(err)
	return p
}

func lexp(prk []byte, lab string, info []byte, n int) []byte {
	in := binary.BigEndian.AppendUint16(nil, uint16(n))
	in = append(append(append(append(in, "HPKE-v1"...), suite...), lab...), info...)
	o, err := hkdf.Expand(sha256.New, prk, string(in), n)
	must(err)
	return o
}

func schedule(ss, info []byte) (k, n []byte) {
	ksc := append(append([]byte{0}, lext(nil, "psk_id_hash", nil)...), lext(nil, "info_hash", info)...)
	sec := lext(ss, "secret", nil)
	return lexp(sec, "key", ksc, 32), lexp(sec, "base_nonce", ksc, 12)
}

func gcm(k []byte) cipher.AEAD {
	b, err := aes.NewCipher(k)
	must(err)
	g, err := cipher.NewGCM(b)
	must(err)
	return g
}

type in struct {
	Seed      string `json:"seed"`
	Plaintext string `json:"plaintext"`
	Cases     []struct{ Name, Info, Randomness string }
	Low       []string `json:"x25519_low_order_u"`
}

type seal struct {
	From string `json:"from,omitempty"`
	Name string `json:"name"`
	Enc  string `json:"enc"`
	Ct   string `json:"ct"`
}

func main() {
	var inp in
	raw, err := os.ReadFile(os.Args[1])
	must(err)
	must(json.Unmarshal(raw, &inp))
	k := keygen(h(inp.Seed))
	pt := h(inp.Plaintext)
	infos := map[string][]byte{}
	var cases []map[string]string
	var rnds []seal
	var first []byte
	for _, c := range inp.Cases {
		info := h(c.Info)
		infos[c.Name] = info
		enc, ss := encap(k, h(c.Randomness))
		kk, nn := schedule(ss, info)
		ct := gcm(kk).Seal(nil, nn, pt, nil)
		ss2, err := decap(k, enc)
		must(err)
		if !bytes.Equal(ss, ss2) {
			panic("decap mismatch")
		}
		if first == nil {
			first = enc
		}
		cases = append(cases, map[string]string{"name": c.Name, "enc": hex.EncodeToString(enc), "ss": hex.EncodeToString(ss),
			"key": hex.EncodeToString(kk), "nonce": hex.EncodeToString(nn), "ct": hex.EncodeToString(ct)})
		r := make([]byte, 64)
		rand.Read(r)
		renc, rss := encap(k, r)
		rk, rn := schedule(rss, info)
		rnds = append(rnds, seal{Name: c.Name, Enc: hex.EncodeToString(renc), Ct: hex.EncodeToString(gcm(rk).Seal(nil, rn, pt, nil))})
	}
	var low []map[string]any
	for _, u := range inp.Low {
		_, err := decap(k, append(bytes.Clone(first[:1088]), h(u)...))
		e := ""
		if err != nil {
			e = err.Error()
		}
		low = append(low, map[string]any{"u": u, "refused": err != nil, "err": e})
	}
	var opened []map[string]any
	if len(os.Args) > 3 {
		var fs []seal
		fr, err := os.ReadFile(os.Args[3])
		must(err)
		must(json.Unmarshal(fr, &fs))
		for _, s := range fs {
			ok, e := false, ""
			ss, err := decap(k, h(s.Enc))
			if err == nil {
				kk, nn := schedule(ss, infos[s.Name])
				var got []byte
				got, err = gcm(kk).Open(nil, nn, h(s.Ct), nil)
				ok = err == nil && bytes.Equal(got, pt)
			}
			if err != nil {
				e = err.Error()
			}
			opened = append(opened, map[string]any{"from": s.From, "name": s.Name, "ok": ok, "err": e})
		}
	}
	out := map[string]any{"impl": "go-hand", "version": "crypto/mlkem + mlkemtest, crypto/ecdh, crypto/sha3, crypto/hkdf, " + runtime.Version(),
		"pk": hex.EncodeToString(k.pk()), "cases": cases, "random_seals": rnds, "low_order": low, "opened": opened}
	j, _ := json.MarshalIndent(out, "", " ")
	must(os.WriteFile(os.Args[2], j, 0o644))
}
