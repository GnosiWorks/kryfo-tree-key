package relaycheck

import (
	"encoding/binary"
	"testing"
)

// vectors/days/days.json through the checker: V22 (a) the daily digest of day 20775 with its kind 2 wraps and
// cover, V50 the running digest after a day with no entry and its two refused headers, the V51 entries on
// the chain, and the clock hold of digests and heartbeats

// daysChain is the parts chain, the checkpoint of day 20776 and, with more, the V51 entries
func daysChain(t testing.TB, more bool) (obj, *Chain) {
	x := load(t, "parts/parts.json")
	c := x["chain"].(obj)["value"].(obj)
	cid := a32(t, c["cid (V28, history off)"])
	var wires [][]byte
	for _, e := range c["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"].([]any) {
		wires = append(wires, hx(t, e.(obj)["wire"]))
	}
	d := load(t, "days/days.json")
	wires = append(wires, hx(t, d["V22a_daily_digest"].(obj)["value"].(obj)["checkpoint (end head)"].(obj)["wire"]))
	if more {
		for _, e := range d["V51_lift_in_ban_window"].(obj)["value"].(obj)["entries (ban, lift, rekey, checkpoint)"].([]any) {
			wires = append(wires, hx(t, e.(obj)["wire"]))
		}
	}
	return d, chainOf(t, cid, wires...)
}

func digestParts(t testing.TB, v obj) [][]byte {
	var out [][]byte
	for _, p := range v["digest"].(obj)["parts"].([]any) {
		out = append(out, hx(t, p))
	}
	return out
}

func TestDaysVectorsDigests(t *testing.T) {
	d, c := daysChain(t, false)
	j := c.Judge(uint64(20777*day + 4*3600))
	for _, name := range []string{"V22a_daily_digest", "V50_running_digest_end"} {
		v := d[name].(obj)["value"].(obj)
		ps := digestParts(t, v)
		dh, err := ParseDigestHeader(hx(t, v["digest"].(obj)["header"]))
		if err != nil || idHex(dh.ID()) != v["digest"].(obj)["digest id"] {
			t.Fatalf("%s header: %v", name, err)
		}
		for i, p := range ps {
			got, err := j.CheckPartWith(p, ps[0])
			if err != nil || !got.Full {
				t.Fatalf("%s part %d: %v", name, i, err)
			}
		}
		if _, err := j.CheckPart(ps[1]); err != NotHeld {
			t.Fatalf("%s part 1 without its top part: %v", name, err)
		}
	}
	// 25 kind 2 wraps: 19 in the top part, 3, 2 and 1 in buckets 1, 16 and 50; 8 cover wraps
	a := d["V22a_daily_digest"].(obj)["value"].(obj)
	n := 0
	for _, p := range digestParts(t, a) {
		x, _ := ParsePart(p)
		if x.Type == PartDaily {
			n += int(x.ItemCount)
		}
	}
	if n != len(a["digest wraps (child, item)"].([]any)) {
		t.Fatalf("digest wraps %d", n)
	}
	for name, r := range d["V50_running_digest_end"].(obj)["value"].(obj)["refused headers"].(obj) {
		_, err := ParseDigestHeader(hx(t, r.(obj)["header"]))
		if err == nil || err.(Code).String() != r.(obj)["code"] {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// the ban, the lift, the ban's rekey and the checkpoint of day 20778 sit on the chain as its head
func TestDaysVectorsV51Chain(t *testing.T) {
	d, c := daysChain(t, true)
	j := c.Judge(uint64(20778*day + 3600))
	es := d["V51_lift_in_ban_window"].(obj)["value"].(obj)["entries (ban, lift, rekey, checkpoint)"].([]any)
	if j.Head != a32(t, es[len(es)-1].(obj)["entry id"]) {
		t.Fatal("the checkpoint of day 20778 is not the head")
	}
	for i, e := range es {
		if j.Objects[a32(t, e.(obj)["entry id"])] != Valid {
			t.Fatalf("entry %d: %v", i, j.Objects[a32(t, e.(obj)["entry id"])])
		}
	}
}

// the rows of the core's clock_hold_digests_and_heartbeats: (time, period shift, clock, held). the hold reads
// the later of the time and P x the period
func TestClockHoldDigestHeartbeat(t *testing.T) {
	d, c := daysChain(t, false)
	v := d["V50_running_digest_end"].(obj)["value"].(obj)
	T := uint64(v["window end time"].(float64))
	pe := uint32(v["end period"].(float64))
	const D3 = clockAhead
	rows := []struct {
		time  uint64
		shift uint32
		now   uint64
		held  bool
	}{
		{T, 0, T - D3, false},
		{T, 0, T - D3 - 1, true},
		{T, 4, T - D3, true},
		{T, 4, T + 3600 - D3, false},
		{T + 600, 0, T + 600 - D3 - 1, true},
		{T + 600, 0, T + 600 - D3, false},
	}
	x := load(t, "parts/parts.json")["chain"].(obj)["value"].(obj)
	cid := a32(t, x["cid (V28, history off)"])
	tk := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["term key 1 seed"]))
	cpw := hx(t, d["V22a_daily_digest"].(obj)["value"].(obj)["checkpoint (end head)"].(obj)["wire"])
	e3 := hx(t, x["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"].([]any)[6].(obj)["entry id"])
	heartbeat := func(time uint64, period uint32) []byte {
		b := []byte{1}
		b = append(b, cid[:]...)
		b = append(b, cpw[35:49]...)
		id := idOf(cpw)
		b = append(b, id[:]...)
		b = append(b, e3...)
		b = binary.BigEndian.AppendUint32(b, period)
		b = binary.BigEndian.AppendUint64(b, time)
		b = append(b, make([]byte, 16)...)
		kid := Kid(tk.pub[:])
		b = append(b, kid[:]...)
		return append(b, tk.sign("heartbeat", b)...)
	}
	for i, r := range rows {
		j := c.Judge(r.now)
		if j.ahead(r.time, pe+r.shift) != r.held {
			t.Fatalf("row %d: held %v", i, !r.held)
		}
		ok, err := j.HeartbeatReplaces(heartbeat(r.time, pe+r.shift), nil)
		if err != nil || ok == r.held {
			t.Fatalf("heartbeat row %d: %v %v", i, ok, err)
		}
	}
	// the running digests: V50 at 03:00 of day 20777, V22 (b) at 03:00 and 04:00 of day 20775
	top50 := digestParts(t, v)[0]
	b := load(t, "parts/parts.json")["V22b_running_digests"].(obj)["value"].(obj)
	h3 := hx(t, b["hour 3"].(obj)["parts"].([]any)[0])
	h4 := hx(t, b["hour 4"].(obj)["parts"].([]any)[0])
	daily := digestParts(t, d["V22a_daily_digest"].(obj)["value"].(obj))[0]
	cases := []struct {
		now       uint64
		top, held []byte
		want      bool
		err       error
	}{
		{T - D3, top50, nil, true, nil},
		{T - D3 - 1, top50, nil, false, nil},
		{T - D3 - 1, top50, h4, false, nil},
		{T, top50, h4, true, nil},
		{T, h4, h3, true, nil},
		{T, h3, h4, false, nil},
		{T, h4, h4, false, nil},
		{T, daily, nil, false, Value},
		{T, top50, daily, false, Value},
		{T, digestParts(t, v)[1], nil, false, NotHeld},
	}
	for i, x := range cases {
		ok, err := c.Judge(x.now).DigestReplaces(x.top, x.held)
		if ok != x.want || err != x.err {
			t.Fatalf("digest case %d: %v %v", i, ok, err)
		}
	}
}
