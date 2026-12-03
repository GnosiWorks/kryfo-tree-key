package relaycheck

import (
	"bytes"
	"slices"
)

// fork evidence (12, FK-8)

const (
	EvidenceEntries = 1
	EvidenceVotes   = 2
	// two owner steps at one count, at least one a transfer: an owner dispute (4.3)
	EvidenceSteps = 3
)

func evidenceBytes(kind byte, cid [32]byte, a, b []byte) []byte {
	v := append([]byte{1, kind}, cid[:]...)
	v = put32(v, uint32(len(a)))
	v = append(v, a...)
	v = put32(v, uint32(len(b)))
	return append(v, b...)
}

type ForkEvidence struct {
	Kind byte
	Cid  [32]byte
	A, B []byte
}

func ParseEvidence(b []byte) (*ForkEvidence, error) {
	r := newReader(b)
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	k := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if k != EvidenceEntries && k != EvidenceVotes && k != EvidenceSteps {
		return nil, Value
	}
	ev := &ForkEvidence{Kind: k, Cid: r.a32()}
	n, err := r.lenU32(capEvidence)
	if err != nil {
		return nil, err
	}
	ev.A = r.take(n)
	n, err = r.lenU32(capEvidence)
	if err != nil {
		return nil, err
	}
	ev.B = r.take(n)
	if err := r.finish(); err != nil {
		return nil, err
	}
	return ev, nil
}

func headerSig(b []byte) (Header, []byte, error) {
	if len(b) != headerLen+sigLen {
		return Header{}, nil, Evidence
	}
	h, err := ParseHeader(b[:headerLen])
	if err != nil {
		return h, nil, err
	}
	return h, b[headerLen:], nil
}

// entryPair: two different headers at one position above seq 0 by one signer, signatures not checked
func (ev *ForkEvidence) entryPair() (ha, hb Header, sa, sb []byte, err error) {
	if ha, sa, err = headerSig(ev.A); err != nil {
		return
	}
	if hb, sb, err = headerSig(ev.B); err != nil {
		return
	}
	if ev.Kind != EvidenceEntries || ha.Pos.Seq == 0 || ha.Cid != ev.Cid || hb.Cid != ev.Cid ||
		ha.Pos != hb.Pos || ha.Signer != hb.Signer || ha.raw == hb.raw {
		err = Evidence
	}
	return
}

// checkEntries: both headers verify under the term key of their term
func (ev *ForkEvidence) checkEntries(termKey []byte) error {
	ha, hb, sa, sb, err := ev.entryPair()
	if err != nil {
		return err
	}
	if err := verify(termKey, "entry sig", ha.raw[:], sa); err != nil {
		return err
	}
	if err := verify(termKey, "entry sig", hb.raw[:], sb); err != nil {
		return err
	}
	if Kid(termKey) != ha.Signer {
		return Signer
	}
	return nil
}

// startPair: two different starts at one term, both owner starts or both quorum starts. an owner start
// and a quorum start at one term are no evidence (Amendment 17). validity by FK-0 is the caller's
func (ev *ForkEvidence) startPair() (*Entry, *Entry, error) {
	a, err := ParseEntry(ev.A)
	if err != nil {
		return nil, nil, err
	}
	b, err := ParseEntry(ev.B)
	if err != nil {
		return nil, nil, err
	}
	if ev.Kind != EvidenceEntries || a.Pos().Seq != 0 || a.Pos() != b.Pos() ||
		(a.Header.raw == b.Header.raw && bytes.Equal(a.Body, b.Body)) {
		return nil, nil, Evidence
	}
	sa, err := ParseStartBody(a.Body)
	if err != nil {
		return nil, nil, err
	}
	sb, err := ParseStartBody(b.Body)
	if err != nil {
		return nil, nil, err
	}
	if sa.Owner != sb.Owner || a.Header.Cid != ev.Cid || b.Header.Cid != ev.Cid {
		return nil, nil, Evidence
	}
	return a, b, nil
}

// checkVotes: two votes by one voter for one term with different content
func (ev *ForkEvidence) checkVotes(voter []byte) error {
	a, err := ParseVote(ev.A)
	if err != nil {
		return err
	}
	b, err := ParseVote(ev.B)
	if err != nil {
		return err
	}
	if ev.Kind != EvidenceVotes || !bytes.Equal(a.cid(), ev.Cid[:]) || !bytes.Equal(b.cid(), ev.Cid[:]) {
		return Evidence
	}
	if a.rotations() != b.rotations() || a.term() != b.term() || a.Voter != b.Voter || bytes.Equal(a.Fields, b.Fields) {
		return Evidence
	}
	if err := a.verify(voter); err != nil {
		return err
	}
	return b.verify(voter)
}

// ownerSteps: two owner steps at one count with different ids, at least one a transfer, each checked on its
// own (a transfer's signature and its pin where it carries one, a rotation's signature), not yet on the step
// below. a transfer without its pin, as a descriptor carries it, still needs s_n
func (ev *ForkEvidence) ownerSteps() (*Entry, *Entry, error) {
	a, err := ParseEntry(ev.A)
	if err != nil {
		return nil, nil, err
	}
	b, err := ParseEntry(ev.B)
	if err != nil {
		return nil, nil, err
	}
	if ev.Kind != EvidenceSteps || a.ID() == b.ID() || a.Pos() != b.Pos() {
		return nil, nil, Evidence
	}
	if a.Type() != TypeTransfer && b.Type() != TypeTransfer {
		return nil, nil, Evidence
	}
	for _, e := range []*Entry{a, b} {
		if e.Header.Cid != ev.Cid {
			return nil, nil, Evidence
		}
		switch e.Type() {
		case TypeTransfer:
			if _, err := checkTransferAlone(e, ev.Cid); err != nil {
				return nil, nil, err
			}
		case TypeRotation:
			if !e.Trailer.Empty() {
				return nil, nil, Trailer
			}
			x, err := ParseRotation(e.Body)
			if err != nil {
				return nil, nil, err
			}
			if err := e.verifySig(x.OwnerKey[:]); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, Evidence
		}
	}
	return a, b, nil
}

// checkOwnerSteps checks kind 3 against the step below: the commitment in force, that both rest on a
// version of it (below) and the key O(n-1) a transfer's new key must differ from
func (ev *ForkEvidence) checkOwnerSteps(commitment [32]byte, below [][32]byte, prevOwner [32]byte) error {
	a, b, err := ev.ownerSteps()
	if err != nil {
		return err
	}
	for _, e := range []*Entry{a, b} {
		prev := e.Header.Prev
		if !slices.Contains(below, prev) {
			return Predecessor
		}
		if e.Type() == TypeTransfer {
			_, err = checkTransfer(e, ev.Cid, commitment, prev, prevOwner)
		} else {
			_, err = checkRotation(e, ev.Cid, commitment, prev)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
