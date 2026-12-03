package relaycheck

import (
	"bytes"
	"testing"
)

// fuzz targets for every parser a relay runs on bytes from the network: nothing panics, and what a parser
// takes it took whole (one meaning, one encoding)

func seedEntries(f *testing.F) {
	b := baseChain(f)
	for _, w := range [][]byte{b.genesis, b.ownerStart, b.rekey, b.reqs,
		hx(f, val(f, "vectors-0.2.json", "quorum_term_start")["wire"]),
		hx(f, val(f, "vectors-0.9.json", "V44_owner_transfer")["transfer"].(obj)["wire"])} {
		f.Add(w)
	}
}

func FuzzParseEntry(f *testing.F) {
	seedEntries(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := ParseEntry(b)
		if err != nil {
			return
		}
		w := append(append(append([]byte{}, e.Header.Bytes()...), e.Body...), e.Sig[:]...)
		tr := e.Trailer.encode()
		w = put16(w, uint16(len(tr)))
		if !bytes.Equal(append(w, tr...), b) {
			t.Fatal("taken entry does not re-encode to its bytes")
		}
		ParseStartBody(e.Body)
		ParseGenesis(e.Body)
		ParseRotation(e.Body)
		ParseRekeyHeader(e.Body)
		ParseTransfer(e.Body)
		checkTransferAlone(e, e.Header.Cid)
	})
}

func FuzzChain(f *testing.F) {
	b := baseChain(f)
	f.Add(b.ownerStart, b.rekey, b.reqs)
	f.Add(hx(f, val(f, "vectors-0.2.json", "quorum_term_start")["wire"]), b.reqs, b.rekey)
	// the frozen path: a transfer and a rotation at count 1 on the owner start
	f.Add(hx(f, val(f, "vectors-0.9.json", "V44_owner_transfer")["transfer"].(obj)["wire"]),
		hx(f, val(f, "vectors-0.2.json", "owner_rotation_1")["wire"]), b.ownerStart)
	f.Fuzz(func(t *testing.T, x, y, z []byte) {
		c := NewChain(b.cid)
		c.Add(b.genesis)
		for _, w := range [][]byte{x, y, z} {
			c.Add(w)
			c.AddEvidence(w)
		}
		j := c.Judge(1_796_000_000)
		if j == nil || len(j.Path) == 0 || j.Path[0] != j.Genesis {
			t.Fatal("no state from a held genesis")
		}
		for _, w := range [][]byte{x, y, z} {
			j.CheckStart(w)
			j.CheckHeartbeat(w)
			j.CheckEvidence(w)
			j.CheckPart(w)
			j.PendingFits(w)
		}
		j.CheckPartWith(x, y)
	})
}

func FuzzParseDescriptor(f *testing.F) {
	f.Add(hx(f, val(f, "vectors-0.4.json", "V23a_descriptor")["descriptor"]))
	f.Add(hx(f, val(f, "vectors-0.8.json", "V43_descriptor_window")["descriptor"]))
	f.Add(hx(f, val(f, "vectors-0.9.json", "V47_descriptor_transfer")["mixed"]))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseDescriptor(b)
		if err == nil && (len(d.Starts) == 0 || sizeClass(len(b)) != len(b)) {
			t.Fatal("taken descriptor without a start or a size class")
		}
	})
}

func FuzzParseEvidence(f *testing.F) {
	f.Add(hx(f, val(f, "vectors-0.2.json", "fork_evidence_entries")["bytes"]))
	f.Add(hx(f, val(f, "vectors-0.2.json", "fork_evidence_votes")["bytes"]))
	f.Add(hx(f, val(f, "vectors-0.9.json", "V48_evidence_kind3")["transfer and rotation"]))
	f.Fuzz(func(t *testing.T, b []byte) {
		ev, err := ParseEvidence(b)
		if err != nil {
			return
		}
		ev.ownerSteps()
		ev.entryPair()
		ev.startPair()
		ev.checkVotes(make([]byte, 32))
	})
}

func FuzzParseSmall(f *testing.F) {
	f.Add(hx(f, val(f, "vectors-0.2.json", "heartbeat")["bytes"]))
	f.Add(hx(f, val(f, "vectors-0.2.json", "fork_evidence_votes")["vote 1"]))
	f.Add(hx(f, val(f, "vectors-0.6.json", "V38_trailer_tag3")["keeper lost, O_0"].(obj)["lost report"]))
	f.Add(hx(f, val(f, "vectors-0.2.json", "quorum_term_start")["trailer"]))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseHeartbeat(b)
		ParseVote(b)
		ParseLostReport(b)
		if tr, err := ParseTrailer(b); err == nil && !bytes.Equal(tr.encode(), b) {
			t.Fatal("taken trailer does not re-encode to its bytes")
		}
	})
}

func FuzzParsePart(f *testing.F) {
	f.Add(hx(f, val(f, "vectors-0.3.json", "V31_rebuild_seal_part")["part"]))
	f.Add(hx(f, val(f, "vectors-0.5.json", "V37_grow")["top part"]))
	f.Add(hx(f, val(f, "vectors-0.3.json", "V28_missed_epoch_list")["list part (type 4)"]))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePart(b)
		if err != nil {
			return
		}
		for k := byte(0); k <= RekeyGrow; k++ {
			p.Items(k)
		}
		for _, l := range []uint32{0, 1, 961, 962, 15376} {
			p.ListItem(l)
		}
		if len(p.Prefix) >= digestHeaderLen {
			ParseDigestHeader(p.Prefix[:digestHeaderLen])
		}
		var root [32]byte
		ParseLeafList(p.Prefix, root, 0)
	})
}

// the digest header and the leaf list on their own: a taken list is sorted and hashes to the root given
func FuzzLeafList(f *testing.F) {
	h := [32]byte{1}
	two := append(append([]byte{1, 0xFF, 0}, h[:]...), append([]byte{1, 3, 0}, h[:]...)...)
	f.Add(two)
	f.Add(make([]byte, digestHeaderLen))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseDigestHeader(b)
		var hs [][32]byte
		for i := 0; i+leafItemLen <= len(b); i += leafItemLen {
			var x [32]byte
			copy(x[:], b[i+3:i+leafItemLen])
			hs = append(hs, x)
		}
		if len(hs) < 2 {
			return
		}
		es, err := ParseLeafList(b, treeOf(hs), 0)
		if err != nil {
			return
		}
		for i := 1; i < len(es); i++ {
			if !leafLess(es[i-1], es[i]) {
				t.Fatal("taken list out of order")
			}
		}
	})
}

// a part checked against the tree of vectors/parts/parts.json, alone and with the top parts 0 of the remove
// rekey and of the 03:00 running digest, and as a top part 0 itself
func FuzzCheckPart(f *testing.F) {
	p := newPartCtx(f)
	for _, s := range partSources(f) {
		f.Add(s.b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, k := range []string{"part alone", "part e2", "top e2", "part d3", "top d3", "leaf list e2"} {
			p.verdict(k, b)
		}
	})
}
