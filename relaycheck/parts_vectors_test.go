package relaycheck

import (
	"maps"
	"slices"
	"testing"
)

// vectors/parts/parts.json through the checker: the chain of the history-off tree, V23 (parts) with the leaf
// list of top part 0, V22 (b) the running digests and their refusals
func partsWorld(t testing.TB) (obj, *Judgement) {
	x := load(t, "parts/parts.json")
	c := x["chain"].(obj)["value"].(obj)
	cid := a32(t, c["cid (V28, history off)"])
	var wires [][]byte
	for _, e := range c["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"].([]any) {
		wires = append(wires, hx(t, e.(obj)["wire"]))
	}
	ch := chainOf(t, cid, wires...)
	j := ch.Judge(uint64(20775*day + 7*3600))
	if j.Head != idOf(wires[len(wires)-1]) {
		t.Fatal("the join rekey is not the head")
	}
	return x, j
}

func TestPartsVectorsV23(t *testing.T) {
	x, j := partsWorld(t)
	v := x["V23_parts"].(obj)["value"].(obj)
	for _, name := range []string{"first keying (E1)", "remove leaves 64 and 200 (E2)", "join leaf 7 (E3)"} {
		ps := v[name].(obj)["parts"].([]any)
		top := hx(t, ps[0])
		for i, p := range ps {
			if _, err := j.CheckPart(hx(t, p)); err != nil {
				t.Fatalf("%s part %d alone: %v", name, i, err)
			}
			if _, err := j.CheckPartWith(hx(t, p), top); err != nil {
				t.Fatalf("%s part %d: %v", name, i, err)
			}
		}
	}
	e2 := v["remove leaves 64 and 200 (E2)"].(obj)["parts"].([]any)
	top, b16 := hx(t, e2[0]), hx(t, e2[1])
	for name, r := range v["refused (with E2's top part 0)"].(obj) {
		b := hx(t, r.(obj)["part"])
		var err error
		if name[:10] == "top part 0" {
			_, err = j.CheckPartWith(b16, b)
		} else {
			_, err = j.CheckPartWith(b, top)
		}
		if err == nil || err.(Code).String() != r.(obj)["code"] {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPartsVectorsV22b(t *testing.T) {
	x, j := partsWorld(t)
	v := x["V22b_running_digests"].(obj)["value"].(obj)
	for _, hour := range []string{"hour 3", "hour 4"} {
		ps := v[hour].(obj)["parts"].([]any)
		top := hx(t, ps[0])
		dh, err := ParseDigestHeader(hx(t, v[hour].(obj)["digest header"]))
		if err != nil || idHex(dh.ID()) != v[hour].(obj)["digest id"] {
			t.Fatalf("%s header: %v", hour, err)
		}
		for i, p := range ps {
			if _, err := j.CheckPartWith(hx(t, p), top); err != nil {
				t.Fatalf("%s part %d: %v", hour, i, err)
			}
		}
		if _, err := j.CheckPart(hx(t, ps[1])); err != NotHeld {
			t.Fatalf("%s cover part without its top part: %v", hour, err)
		}
	}
	top := hx(t, v["hour 3"].(obj)["parts"].([]any)[0])
	for name, r := range v["refused (with the digest's top part 0)"].(obj) {
		_, err := j.CheckPartWith(hx(t, r.(obj)["part"]), top)
		if err == nil || err.(Code).String() != r.(obj)["code"] {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, r := range v["refused headers"].(obj) {
		_, err := ParseDigestHeader(hx(t, r.(obj)["header"]))
		if err == nil || err.(Code).String() != r.(obj)["code"] {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// partCtx is what the part items of the differential are checked against: the parts world's judgement, the
// top parts 0 of the remove rekey (E2) and of the 03:00 running digest, and the two rekeys' roots
type partCtx struct {
	j                           *Judgement
	topE2, b16E2, topD3, listD3 []byte
	rootE1, rootE2              [32]byte
}

func newPartCtx(t testing.TB) partCtx {
	x, j := partsWorld(t)
	v := x["V23_parts"].(obj)["value"].(obj)
	e1 := v["first keying (E1)"].(obj)
	e2 := v["remove leaves 64 and 200 (E2)"].(obj)
	d3 := x["V22b_running_digests"].(obj)["value"].(obj)["hour 3"].(obj)["parts"].([]any)
	return partCtx{j: j, topE2: hx(t, e2["parts"].([]any)[0]), b16E2: hx(t, e2["parts"].([]any)[1]),
		topD3: hx(t, d3[0]), listD3: hx(t, d3[2]), rootE1: a32(t, e1["parts root"]), rootE2: a32(t, e2["parts root"])}
}

func (p partCtx) verdict(k string, b []byte) error {
	_, err := p.check(k, b)
	return err
}

// check gives the checked part for the part check kinds, nil for the others
func (p partCtx) check(k string, b []byte) (*Part, error) {
	var err error
	switch k {
	case "part":
		_, err = ParsePart(b)
	case "part alone":
		return p.j.CheckPart(b)
	case "part e2":
		return p.j.CheckPartWith(b, p.topE2)
	case "top e2":
		return p.j.CheckPartWith(p.b16E2, b)
	case "part d3":
		return p.j.CheckPartWith(b, p.topD3)
	case "top d3":
		return p.j.CheckPartWith(p.listD3, b)
	case "digest header":
		_, err = ParseDigestHeader(b)
	case "leaf list e1":
		_, err = ParseLeafList(b, p.rootE1, 65)
	case "leaf list e2":
		_, err = ParseLeafList(b, p.rootE2, 3)
	}
	return nil, err
}

// the part sources of the differential
func partSources(t testing.TB) []source {
	var s []source
	add := func(k string, b []byte) { s = append(s, source{k, b}) }
	x := load(t, "parts/parts.json")
	v := x["V23_parts"].(obj)["value"].(obj)
	parts := func(o any) [][]byte {
		var out [][]byte
		for _, p := range o.(obj)["parts"].([]any) {
			out = append(out, hx(t, p))
		}
		return out
	}
	e1, e2, e3 := parts(v["first keying (E1)"]), parts(v["remove leaves 64 and 200 (E2)"]), parts(v["join leaf 7 (E3)"])
	d := x["V22b_running_digests"].(obj)["value"].(obj)
	d3, d4 := parts(d["hour 3"]), parts(d["hour 4"])
	x28 := val(t, "vectors-0.3.json", "V28_missed_epoch_list")
	others := [][]byte{hx(t, x28["list part (type 4)"]), hx(t, x28["cover part (type 5)"]),
		hx(t, val(t, "vectors-0.5.json", "V37_grow")["top part"]), hx(t, val(t, "vectors-0.3.json", "V31_rebuild_seal_part")["part"])}
	for _, p := range slices.Concat(e1[:2], e2, e3, d3, d4, others) {
		add("part", p)
	}
	for _, p := range slices.Concat(e1[:2], e2, e3) {
		add("part alone", p)
	}
	for _, p := range slices.Concat(e2, e3[1:]) {
		add("part e2", p)
	}
	refused := v["refused (with E2's top part 0)"].(obj)
	for _, name := range slices.Sorted(maps.Keys(refused)) {
		r := refused[name]
		if name[:10] == "top part 0" {
			add("top e2", hx(t, r.(obj)["part"]))
		} else {
			add("part e2", hx(t, r.(obj)["part"]))
		}
	}
	add("top e2", e2[0])
	for _, p := range slices.Concat(d3, d4[1:]) {
		add("part d3", p)
	}
	dr := d["refused (with the digest's top part 0)"].(obj)
	for _, name := range slices.Sorted(maps.Keys(dr)) {
		add("part d3", hx(t, dr[name].(obj)["part"]))
	}
	add("top d3", d3[0])
	add("top d3", d4[0])
	for _, h := range []string{"hour 3", "hour 4"} {
		add("digest header", hx(t, d[h].(obj)["digest header"]))
	}
	hr := d["refused headers"].(obj)
	for _, name := range slices.Sorted(maps.Keys(hr)) {
		add("digest header", hx(t, hr[name].(obj)["header"]))
	}
	// the days vectors: V22 (a) and V50, their parts, headers and the two refused headers
	dd := load(t, "days/days.json")
	for _, n := range []string{"V22a_daily_digest", "V50_running_digest_end"} {
		v := dd[n].(obj)["value"].(obj)
		for _, p := range digestParts(t, v) {
			add("part", p)
		}
		add("digest header", hx(t, v["digest"].(obj)["header"]))
	}
	r50 := dd["V50_running_digest_end"].(obj)["value"].(obj)["refused headers"].(obj)
	for _, name := range slices.Sorted(maps.Keys(r50)) {
		add("digest header", hx(t, r50[name].(obj)["header"]))
	}
	p1, _ := ParsePart(e1[0])
	p2, _ := ParsePart(e2[0])
	add("leaf list e1", p1.Prefix)
	add("leaf list e2", p2.Prefix)
	// tops re-signed, so the rules past the signature are compared too: a stranger's and a zero signature,
	// relabelled leaf list entries, a rekey part carrying the digest header, a header of another cid
	tk, stranger := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["term key 1 seed"])), keyOf(fill(0x99))
	resign := func(b []byte, k keypair) []byte {
		v := slices.Clone(b[:len(b)-sigLen])
		return append(v, k.sign("part", v)...)
	}
	at := func(b []byte, i int, x byte) []byte {
		v := slices.Clone(b)
		v[i] = x
		return v
	}
	const pre, hl = 81, digestHeaderLen
	zero := slices.Clone(e2[0])
	clear(zero[len(zero)-sigLen:])
	add("top e2", zero)
	add("top e2", resign(e2[0], stranger))
	add("top e2", resign(e2[0], tk))
	for _, x := range []struct {
		i int
		b byte
	}{{pre + 70, PartLinks}, {pre + 70, PartCover}, {pre + 1, 15}} {
		add("top e2", resign(at(e2[0], x.i, x.b), tk))
	}
	add("top d3", resign(d3[0], stranger))
	as1 := at(d3[0], 1, PartRekey)
	clear(as1[66:74])
	add("top d3", resign(as1, tk))
	add("top d3", resign(at(as1, pre+hl, PartRekey), tk))
	add("top d3", resign(at(d3[0], 1, PartDaily), tk))
	add("top d3", resign(at(d3[0], pre+hl, PartRekey), tk))
	add("top d3", resign(at(d3[0], pre+hl+1, 0), tk))
	other := at(d3[0], pre+2, d3[0][pre+2]^1)
	copy(other[pre+364:pre+hl], tk.sign("digest", other[pre:pre+364]))
	add("top d3", resign(other, tk))
	return s
}
