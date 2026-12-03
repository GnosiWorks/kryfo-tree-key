package relaycheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// the door work of 10.1: w = H(LBL("door pow") || cid || door key id || day u32 || H(LBL("door sealed") ||
// enc || ciphertext) || nonce) with at least d leading zero bits, d the gate's difficulty byte and at least
// the descriptor's difficulty for proof of work alone

func doorWith(d *Descriptor, k *DoorKey, gate byte, nonce uint64, diff byte) []byte {
	c := []byte{1}
	kid := Kid(k.Public)
	c = append(c, kid[:]...)
	c = put32(c, k.Day)
	c = append(c, gate)
	if gate == GateWork {
		c = append(c, make([]byte, 8)...)
		c = binary.BigEndian.AppendUint64(c, nonce)
		c = append(c, diff)
	} else {
		c = append(c, bytes.Repeat([]byte{0x77}, tokenLen)...)
	}
	// enc and the padded ciphertext: bytes the relay cannot open, here a fixed pattern
	for len(c) < doorContentLen {
		c = append(c, byte(len(c)*7))
	}
	return c
}

// mine counts the nonce up from 0 as a u128 until the work has d leading zero bits; the sealed hash is
// taken once, and the content found is checked through the parser's own work
func mine(t *testing.T, d *Descriptor, k *DoorKey, diff byte) (uint64, []byte) {
	x, _ := ParseDoorContent(doorWith(d, k, GateWork, 0, diff))
	sealed := hl("door sealed", x.Enc, x.Sealed)
	nonce := make([]byte, 16)
	for n := uint64(0); n < 1<<28; n++ {
		binary.BigEndian.PutUint64(nonce[8:], n)
		if zeroBits(hl("door pow", d.Cid[:], x.DoorKid[:], put32(nil, x.Day), sealed[:], nonce)) >= int(diff) {
			c := doorWith(d, k, GateWork, n, diff)
			y, _ := ParseDoorContent(c)
			if zeroBits(y.work(d.Cid)) < int(diff) {
				t.Fatal("parser's work differs")
			}
			return n, c
		}
	}
	t.Fatal("no nonce")
	return 0, nil
}

func TestDoorWork(t *testing.T) {
	d, err := ParseDescriptor(hx(t, val(t, "vectors-0.4.json", "V23a_descriptor")["descriptor"]))
	if err != nil {
		t.Fatal(err)
	}
	if d.PowAlone == 0 {
		t.Fatal("V23a has a difficulty")
	}
	k := d.DoorKeys[1]
	n, c := mine(t, d, k, d.PowAlone)
	if _, err := d.CheckDoor(c); err != nil {
		t.Fatal(err)
	}
	// the same nonce with one difficulty bit fewer than the descriptor's
	if _, err := d.CheckDoor(doorWith(d, k, GateWork, n, d.PowAlone-1)); err != Value {
		t.Fatalf("difficulty below the descriptor's: %v", err)
	}
	// a nonce whose work falls short of the difficulty it names
	for m := n + 1; ; m++ {
		c := doorWith(d, k, GateWork, m, d.PowAlone)
		x, _ := ParseDoorContent(c)
		if zeroBits(x.work(d.Cid)) < int(d.PowAlone) {
			if _, err := d.CheckDoor(c); err != Value {
				t.Fatalf("short work: %v", err)
			}
			break
		}
	}
	// the sealed bytes are in the work: one changed byte of the ciphertext breaks it
	bad := bytes.Clone(c)
	bad[doorContentLen-1] ^= 1
	x, _ := ParseDoorContent(bad)
	if zeroBits(x.work(d.Cid)) < int(d.PowAlone) {
		if _, err := d.CheckDoor(bad); err != Value {
			t.Fatalf("changed ciphertext: %v", err)
		}
	}
	// another day of the same door key id, and a kid no carried door key has
	wrong := bytes.Clone(c)
	binary.BigEndian.PutUint32(wrong[9:], k.Day+5)
	if _, err := d.CheckDoor(wrong); err != Value {
		t.Fatalf("wrong day: %v", err)
	}
	other := bytes.Clone(c)
	other[1] ^= 1
	if _, err := d.CheckDoor(other); err != NotHeld {
		t.Fatalf("unknown kid: %v", err)
	}
	// a token carries no work in version 1: the Kryfo Tree Key layer takes it, the token is the profile's
	if _, err := d.CheckDoor(doorWith(d, k, GateToken, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if zeroBits([32]byte{0, 0, 0x10}) != 19 || zeroBits([32]byte{0x80}) != 0 || zeroBits([32]byte{}) != 256 {
		t.Fatal("zero bits")
	}
}

// V21b (door half) and V23 (work): the sealed join requests through the relay's reading of the clear part,
// and the work of the first one under the V23a descriptor
func TestV21bV23DoorWork(t *testing.T) {
	d, err := ParseDescriptor(hx(t, val(t, "vectors-0.4.json", "V23a_descriptor")["descriptor"]))
	if err != nil {
		t.Fatal(err)
	}
	v := val(t, "door/door.json", "V21b_door_requests")
	if v["ok"] != true {
		t.Fatal("the seal paths differ")
	}
	in := v["inputs"].(obj)
	for _, s := range v["seals"].([]any) {
		s := s.(obj)
		raw := hx(t, s["door content"])
		if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != s["door content sha-256"] {
			t.Fatal("content sha")
		}
		c, err := ParseDoorContent(raw)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(c.DoorKid[:]) != in["door key id"] || c.Day != uint32(in["day"].(float64)) ||
			!bytes.Equal(c.Enc, hx(t, s["enc"])) || !bytes.Equal(c.Sealed, hx(t, s["ciphertext"])) {
			t.Fatal("clear part")
		}
	}
	w := val(t, "door/door.json", "V23_door_work")
	if d.PowAlone != byte(w["difficulty (V23a, proof of work alone)"].(float64)) {
		t.Fatal("difficulty")
	}
	good := hx(t, w["content"])
	c, _ := ParseDoorContent(good)
	sealed := hl("door sealed", c.Enc, c.Sealed)
	if hex.EncodeToString(sealed[:]) != w["sealed hash H(LBL(door sealed) || enc || ciphertext)"] {
		t.Fatal("sealed hash")
	}
	x := c.work(d.Cid)
	if hex.EncodeToString(x[:]) != w["w"] || zeroBits(x) != int(w["leading zero bits"].(float64)) {
		t.Fatal("work")
	}
	if binary.BigEndian.Uint64(c.GateBytes[8:16]) != uint64(w["nonce (u128, counted up from 0)"].(float64)) {
		t.Fatal("nonce")
	}
	if _, err := d.CheckDoor(good); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckDoor(hx(t, w["token content"])); err != nil {
		t.Fatal(err)
	}
	for _, r := range w["refused"].([]any) {
		r := r.(obj)
		if _, err := d.CheckDoor(hx(t, r["content"])); err != codeByName[r["error"].(string)] {
			t.Fatalf("%s: %v", r["case"], err)
		}
	}
	if _, err := d.CheckDoor(good[:len(good)-1]); err != Truncated {
		t.Fatalf("one byte short: %v", err)
	}
}
