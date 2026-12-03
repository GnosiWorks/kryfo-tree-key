package relaycheck

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// the relay's own vectors (spec 16 item 1, readings of 6.1): write keys fenced by a takeover and by an owner
// start, a start on a dead term kept, a rotation that revives it, the window of Amendment 16, repeated
// voters and vote indices, and a start stamped forward to its base's period. all of it is one impl, the
// relay's; the states go into the differential corpus, so relaycheck/diff.sh checks them with the rust core

const relayFile = "relay/relay-0.2.json"

type relaySet struct {
	Flags   []string          `json:"flags"`
	Now     uint64            `json:"now"`
	Objects []string          `json:"objects"`
	Inserts []string          `json:"inserts"`
	State   obj               `json:"state"`
	Starts  map[string]string `json:"starts"`
	Writes  map[string]string `json:"writes"`
}

func wk(b byte) (k [32]byte) {
	for i := range k {
		k[i] = b
	}
	return
}

func relaySets(t testing.TB) []relaySet {
	b := baseChain(t)
	v2 := load(t, "vectors-0.2.json")
	seeds := v2["keys"].(obj)["value"].(obj)["admin seeds K,A,B,C"].([]any)
	adm := make([]keypair, 4)
	for i := range adm {
		adm[i] = keyOf(hx(t, seeds[i]))
	}
	o0 := keyOf(hx(t, v2["keys"].(obj)["value"].(obj)["O_0 seed"]))
	oc := v2["owner_chain"].(obj)["value"].(obj)
	o1 := keyOf(hx(t, oc["s_1"]))
	gid := idOf(b.genesis)
	e1, e2 := mustEntry(t, b.rekey), mustEntry(t, b.reqs)
	E1 := e1.ID()
	t2 := e2.Header.Time + 3600
	tkQ2, tkO2, tkQ3, tkO4 := keyOf(fill(0x11)), keyOf(fill(0x12)), keyOf(fill(0x13)), keyOf(fill(0x14))
	h := func(typ byte, pos Pos, prev [32]byte, time uint64) hdr {
		return hdr{typ: typ, cid: b.cid, pos: pos, prev: prev, time: time, epoch: E1}
	}
	q2 := quorum(h(TypeTermStart, Pos{0, 2, 0}, e2.ID(), t2), ReasonSilence, adm[1], tkQ2.pub, wk(0xA2),
		indexed{0, adm[1]}, indexed{1, adm[2]})
	o2 := build(h(TypeTermStart, Pos{0, 2, 0}, e2.ID(), t2+60),
		ownerBody(adm[0].pub, tkO2.pub, wk(0xB2), gid, adm[1].pub, adm[2].pub, adm[3].pub), o0, nil)
	// the set after q2 is B and C: both vote
	q3 := quorum(h(TypeTermStart, Pos{0, 3, 0}, idOf(q2), t2+120), ReasonSilence, adm[2], tkQ3.pub, wk(0xA3),
		indexed{1, adm[2]}, indexed{2, adm[3]})
	x3 := build(h(TypeRequests, Pos{0, 3, 1}, idOf(q3), t2+180), bytes.Repeat([]byte{0x33}, 48), tkQ3, nil)
	rot := func(voidTerm uint32, voidSeq uint64) []byte {
		body := rotationBody(o1.pub, a32(t, oc["r_1"]), a32(t, oc["c_2"]), voidTerm, voidSeq, gid)
		return build(hdr{typ: TypeRotation, cid: b.cid, pos: Pos{1, 0, 0}, prev: gid, time: t2 + 200}, body, o1, nil)
	}
	r1void, r1keep := rot(1, 5), rot(9, 0)
	o4 := build(h(TypeTermStart, Pos{1, 4, 0}, idOf(x3), t2+240),
		ownerBody(adm[0].pub, tkO4.pub, wk(0xB4), idOf(r1keep), adm[1].pub, adm[2].pub, adm[3].pub), o1, nil)
	// an owner start listing one voter twice, and a quorum start carrying one vote index twice
	o2twice := build(h(TypeTermStart, Pos{0, 2, 0}, e2.ID(), t2+60),
		ownerBody(adm[0].pub, tkO2.pub, wk(0xB2), gid, adm[1].pub, adm[2].pub, adm[1].pub), o0, nil)
	q2twice := quorum(h(TypeTermStart, Pos{0, 2, 0}, e2.ID(), t2), ReasonSilence, adm[1], tkQ2.pub, wk(0xA2),
		indexed{0, adm[1]}, indexed{0, adm[1]})

	// history off, P = 900 s: the V28 genesis signed by O_0, then term 1, a first keying two hours later,
	// and a quorum start whose candidate's clock is 50 minutes behind that keying
	gb := hx(t, val(t, "vectors-0.3.json", "V28_missed_epoch_list")["history-off genesis body"])
	g, err := ParseGenesis(gb)
	if err != nil {
		t.Fatal(err)
	}
	cidOff := g.Cid()
	gOff := build(hdr{typ: TypeGenesis}, gb, o0, nil)
	t0 := uint64(1_795_000_000)
	ho := func(typ byte, pos Pos, prev [32]byte, time uint64, epoch [32]byte) hdr {
		return hdr{typ: typ, cid: cidOff, pos: pos, prev: prev, time: time, epoch: epoch, period: uint32(time / 900)}
	}
	tk1 := keyOf(hx(t, v2["keys"].(obj)["value"].(obj)["term key 1 seed"]))
	tk2 := keyOf(fill(0x21))
	t1Off := build(ho(TypeTermStart, Pos{0, 1, 0}, idOf(gOff), t0, [32]byte{}),
		ownerBody(adm[0].pub, tk1.pub, wk(0xC1), idOf(gOff), adm[1].pub, adm[2].pub, adm[3].pub), o0, nil)
	t1 := t0 + 7200
	k1Off := build(ho(TypeRekey, Pos{0, 1, 1}, idOf(t1Off), t1, [32]byte{}), e1.Body, tk1, nil)
	eOff := idOf(k1Off)
	clock := t1 - 3000
	stamped := max(clock, 900*(t1/900))
	q2s := quorum(ho(TypeTermStart, Pos{0, 2, 0}, eOff, stamped, eOff), ReasonSilence, adm[1], tk2.pub, wk(0xC2),
		indexed{0, adm[1]}, indexed{1, adm[2]})
	x2s := build(ho(TypeRequests, Pos{0, 2, 1}, idOf(q2s), stamped, eOff), bytes.Repeat([]byte{0x44}, 48), tk2, nil)
	q2u := quorum(ho(TypeTermStart, Pos{0, 2, 0}, eOff, clock, eOff), ReasonSilence, adm[1], tk2.pub, wk(0xC2),
		indexed{0, adm[1]}, indexed{1, adm[2]})

	on := [][]byte{b.genesis, b.ownerStart, b.rekey, b.reqs}
	with := func(xs ...[]byte) [][]byte { return append(append([][]byte{}, on...), xs...) }
	now := uint64(1_796_000_000)
	type def struct {
		flags []string
		now   uint64
		cid   [32]byte
		ws    [][]byte
	}
	defs := []def{
		{[]string{"takeover fences the old write key"}, now, b.cid, with(q2)},
		{[]string{"owner start outranks a quorum start at one term"}, now, b.cid, with(q2, o2)},
		{[]string{"a start on the dead term is kept, with the entries of its term"}, now, b.cid, with(q2, o2, q3, x3)},
		{[]string{"a rotation voids the owner start, the kept start counts"}, now, b.cid, with(q2, o2, q3, x3, r1void)},
		{[]string{"rotation held, no start at the new count: a quorum start at the older count counts"}, now, b.cid,
			with(q2, o2, q3, x3, r1keep)},
		{[]string{"the owner start at the new count ends the window"}, now, b.cid, with(q2, o2, q3, x3, r1keep, o4)},
		{[]string{"repeated voter key", "repeated vote index"}, now, b.cid, with(o2twice, q2twice)},
		{[]string{"history off: a start stamped forward to its base's period, and an entry after it"}, t1, cidOff,
			[][]byte{gOff, t1Off, k1Off, q2s, x2s}},
		{[]string{"history off: the same start unstamped drops the period"}, t1, cidOff, [][]byte{gOff, t1Off, k1Off, q2u}},
	}
	var out []relaySet
	for _, d := range defs {
		c := NewChain(d.cid)
		rs := relaySet{Flags: d.flags, Now: d.now, Starts: map[string]string{}, Writes: map[string]string{}}
		for _, w := range d.ws {
			_, err := c.Add(w)
			name := "ok"
			if err != nil {
				name = CodeOf(err).String()
			}
			rs.Objects = append(rs.Objects, hex.EncodeToString(w))
			rs.Inserts = append(rs.Inserts, name)
		}
		j := c.Judge(d.now)
		rs.State = stateOf(j)
		for id, st := range j.Starts {
			rs.Starts[idHex(id)] = st.String()
		}
		for _, w := range d.ws {
			e, err := ParseEntry(w)
			if err != nil || e.Type() != TypeTermStart {
				continue
			}
			if s, err := ParseStartBody(e.Body); err == nil {
				rs.Writes[hex.EncodeToString(s.WriteKey[:])] = j.Write(s.WriteKey).String()
			}
		}
		out = append(out, rs)
	}
	return out
}

func TestRelayVectors(t *testing.T) {
	got := relaySets(t)
	p := filepath.Join(vectorsDir(), relayFile)
	if os.Getenv("KTK_WRITE_RELAY") == "1" {
		b, _ := json.MarshalIndent(obj{"relay_held_sets": obj{"value": obj{"sets": got},
			"source": "relaycheck/relay_vectors_test.go: the relay's Go checker; the states are in the differential corpus of relaycheck/diff.sh and match the rust core there; writes are door answers only (Amendment 25)"}}, "", " ")
		if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Relay struct {
			Value struct {
				Sets []relaySet `json:"sets"`
			} `json:"value"`
		} `json:"relay_held_sets"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	want := f.Relay.Value.Sets
	if len(want) != len(got) {
		t.Fatalf("%d sets, file has %d", len(got), len(want))
	}
	for i := range got {
		g, w := got[i], want[i]
		g.State, w.State = normal(g.State), normal(w.State)
		if !reflect.DeepEqual(g, w) {
			t.Fatalf("%v:\n got %+v\nwant %+v", g.Flags, g, w)
		}
	}
}
