package relaycheck

import (
	"encoding/binary"
	"slices"
	"testing"
)

// heartbeat signers of Amendment 25 and the relay's clock hold (5.6)

func resignHeartbeat(hb []byte, k keypair, time uint64) []byte {
	b := slices.Clone(hb[:147])
	binary.BigEndian.PutUint64(b[115:], time)
	kid := Kid(k.pub[:])
	copy(b[139:], kid[:])
	return append(b, k.sign("heartbeat", b)...)
}

func TestHeartbeatSigners(t *testing.T) {
	b := baseChain(t)
	hb := hx(t, val(t, "vectors-0.2.json", "heartbeat")["bytes"])
	seeds := val(t, "vectors-0.2.json", "keys")["admin seeds K,A,B,C"].([]any)
	j := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs).Judge(1_796_000_000)
	t0 := binary.BigEndian.Uint64(hb[115:])
	// the keeper admin key and every voter of the start in force sign heartbeats
	for i, s := range seeds {
		if err := j.CheckHeartbeat(resignHeartbeat(hb, keyOf(hx(t, s)), t0)); err != nil {
			t.Fatalf("admin %d: %v", i, err)
		}
	}
	if err := j.CheckHeartbeat(resignHeartbeat(hb, keyOf(fill(0x55)), t0)); err != Signer {
		t.Fatalf("a stranger's heartbeat: %v", err)
	}
	// the owner key is no heartbeat signer
	o0 := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["O_0 seed"]))
	if err := j.CheckHeartbeat(resignHeartbeat(hb, o0, t0)); err != Signer {
		t.Fatalf("an owner heartbeat: %v", err)
	}
}

func TestClockHoldHeartbeat(t *testing.T) {
	b := baseChain(t)
	hb := hx(t, val(t, "vectors-0.2.json", "heartbeat")["bytes"])
	t0 := binary.BigEndian.Uint64(hb[115:])
	c := chainOf(t, b.cid, b.genesis, b.ownerStart, b.rekey, b.reqs)
	// more than D after the relay's clock: valid, kept and served, but it replaces nothing yet
	early := c.Judge(t0 - clockAhead - 1)
	if early.CheckHeartbeat(hb) != nil {
		t.Fatal("a held heartbeat is still valid")
	}
	if ok, err := early.HeartbeatReplaces(hb, nil); err != nil || ok {
		t.Fatalf("a heartbeat 3 h ahead replaced the newest: %v %v", ok, err)
	}
	on := c.Judge(t0 - clockAhead)
	if ok, err := on.HeartbeatReplaces(hb, nil); err != nil || !ok {
		t.Fatalf("a heartbeat within D: %v %v", ok, err)
	}
	k := keyOf(hx(t, val(t, "vectors-0.2.json", "keys")["admin seeds K,A,B,C"].([]any)[0]))
	older := resignHeartbeat(hb, k, t0-60)
	if ok, _ := on.HeartbeatReplaces(older, hb); ok {
		t.Fatal("an older heartbeat replaced a newer one")
	}
	if ok, _ := on.HeartbeatReplaces(hb, older); !ok {
		t.Fatal("a newer heartbeat did not replace")
	}
	if _, err := on.HeartbeatReplaces(hb[:100], nil); err != Truncated {
		t.Fatalf("a short heartbeat: %v", err)
	}
}

// V43's count 1 start is newer than the count 0 one, but not while it is more than D after the relay's clock
func TestClockHoldDescriptor(t *testing.T) {
	x := val(t, "vectors-0.8.json", "V43_descriptor_window")
	if _, ok := x["count 0 start"]; !ok {
		t.Skip("vectors-0.8.json without the draft 8 keys")
	}
	c0, err0 := ParseDescriptor(hx(t, x["count 0 start"]))
	c1, err1 := ParseDescriptor(hx(t, x["count 1 start"]))
	if err0 != nil || err1 != nil {
		t.Fatal(err0, err1)
	}
	at := c1.Time()
	if c1.NewerAt(c0, at-clockAhead) != nil {
		t.Fatal("within D")
	}
	if c1.NewerAt(c0, at-clockAhead-1) != NotNewer {
		t.Fatal("a descriptor more than D ahead replaced the held one")
	}
	if c0.NewerAt(c1, ^uint64(0)) != NotNewer {
		t.Fatal("order")
	}
}
