package relaycheck

import (
	"bytes"
	"crypto/ed25519"
)

// builders for the relay's own vectors: signed objects from fixed seeds, as the vector scripts make them

type keypair struct {
	pub  [32]byte
	priv ed25519.PrivateKey
}

func keyOf(seed []byte) keypair {
	p := ed25519.NewKeyFromSeed(seed)
	var k keypair
	copy(k.pub[:], p.Public().(ed25519.PublicKey))
	k.priv = p
	return k
}

// fill is a seed of 32 equal bytes
func fill(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func (k keypair) sign(name string, msg []byte) []byte {
	return ed25519.Sign(k.priv, append(lbl(name), msg...))
}

type hdr struct {
	typ    byte
	cid    [32]byte
	pos    Pos
	prev   [32]byte
	time   uint64
	epoch  [32]byte
	period uint32
}

func (h hdr) bytes(signer [32]byte, body []byte) []byte {
	v := []byte{1, h.typ, 0}
	v = append(v, h.cid[:]...)
	v = put16(v, h.pos.Rotations)
	v = put32(v, h.pos.Term)
	v = put64(v, h.pos.Seq)
	v = append(v, h.prev[:]...)
	v = put64(v, h.time)
	v = append(v, h.epoch[:]...)
	v = put32(v, h.period)
	k := Kid(signer[:])
	v = append(v, k[:]...)
	v = put32(v, uint32(len(body)))
	bh := hl("body", body)
	return append(v, bh[:]...)
}

// build signs an entry; the trailer bytes go after the signature as they are
func build(h hdr, body []byte, k keypair, trailer []byte) []byte {
	hb := h.bytes(k.pub, body)
	w := append(append(append([]byte{}, hb...), body...), k.sign("entry sig", hb)...)
	w = put16(w, uint16(len(trailer)))
	return append(w, trailer...)
}

func idOf(w []byte) [32]byte {
	e, err := ParseEntry(w)
	if err != nil {
		panic(err)
	}
	return e.ID()
}

func ownerBody(keeper, termKey, writeKey, pinned [32]byte, voters ...[32]byte) []byte {
	v := []byte{startKindOwner, ReasonOwner}
	v = append(append(append(v, keeper[:]...), termKey[:]...), writeKey[:]...)
	v = append(v, pinned[:]...)
	v = put16(v, 360)
	v = put16(v, 20)
	v = put16(v, 120)
	v = append(v, byte(len(voters)))
	for _, x := range voters {
		v = append(v, x[:]...)
	}
	return v
}

func quorumBody(reason byte, candidate, termKey, writeKey [32]byte) []byte {
	v := []byte{startKindQuo, reason}
	return append(append(append(v, candidate[:]...), termKey[:]...), writeKey[:]...)
}

type indexed struct {
	i byte
	k keypair
}

// quorum builds a quorum start whose votes are signed by the given voters at their list indices
func quorum(h hdr, reason byte, candidate keypair, termKey, writeKey [32]byte, voters ...indexed) []byte {
	body := quorumBody(reason, candidate.pub, termKey, writeKey)
	f := voteFields(h.cid, h.pos.Rotations, h.pos.Term, candidate.pub, termKey, h.prev, reason)
	t := []byte{2}
	t = put16(t, uint16(1+65*len(voters)))
	t = append(t, byte(len(voters)))
	for _, x := range voters {
		t = append(t, x.i)
		t = append(t, x.k.sign("vote", f)...)
	}
	return build(h, body, candidate, t)
}

func rotationBody(o, pq, next [32]byte, voidTerm uint32, voidSeq uint64, pred [32]byte) []byte {
	v := append(append(append([]byte{}, o[:]...), pq[:]...), next[:]...)
	v = put32(v, voidTerm)
	v = put64(v, voidSeq)
	return append(v, pred[:]...)
}
