package relaycheck

// term start, vote, hand-off and keeper lost report (6), and the FK-0 checks members and relays both run

const (
	quorumBodyLen = 98
	voteLen       = 208
	lostReportLen = 119
)

// start reasons (6.1)
const (
	ReasonOwner    = 0
	ReasonSilence  = 1
	ReasonFork     = 2
	ReasonLost     = 3
	ReasonHandOff  = 4
	reasonCount    = 5
	startKindOwner = 1
	startKindQuo   = 2
)

type StartBody struct {
	Owner       bool
	Reason      byte
	KeeperAdmin [32]byte
	TermKey     [32]byte
	// profile: the x-only secp256k1 key the relay gates door answers on (TK-8, Amendment 25)
	WriteKey [32]byte
	// owner start only
	Pinned    [32]byte
	Silence   uint16
	Step      uint16
	VoteWait  uint16
	VoterKeys [][32]byte
}

// ParseStartBody reads a term start body (6.1): keys at issue checked, no voter key twice or equal to the
// keeper admin key
func ParseStartBody(b []byte) (*StartBody, error) {
	r := newReader(b)
	kind := r.u8()
	reason := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if reason >= reasonCount {
		return nil, Value
	}
	s := &StartBody{Reason: reason, KeeperAdmin: r.a32(), TermKey: r.a32(), WriteKey: r.a32()}
	if r.err != nil {
		return nil, r.err
	}
	if err := CheckKey(s.KeeperAdmin[:]); err != nil {
		return nil, err
	}
	if err := CheckKey(s.TermKey[:]); err != nil {
		return nil, err
	}
	switch kind {
	case startKindOwner:
		if reason != ReasonOwner {
			return nil, Value
		}
		s.Owner = true
		s.Pinned = r.a32()
		s.Silence = r.u16()
		if r.err != nil {
			return nil, r.err
		}
		if s.Silence < 60 || s.Silence > 4320 {
			return nil, Value
		}
		s.Step = r.u16()
		s.VoteWait = r.u16()
		n := int(r.u8())
		if r.err != nil {
			return nil, r.err
		}
		if n > capVoters {
			return nil, Cap
		}
		for range n {
			k := r.a32()
			if r.err != nil {
				return nil, r.err
			}
			if err := CheckKey(k[:]); err != nil {
				return nil, err
			}
			if k == s.KeeperAdmin {
				return nil, Value
			}
			for _, x := range s.VoterKeys {
				if x == k {
					return nil, Value
				}
			}
			s.VoterKeys = append(s.VoterKeys, k)
		}
	case startKindQuo:
		if reason == ReasonOwner {
			return nil, Value
		}
	default:
		return nil, Value
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return s, nil
}

// voteFields are the bytes a vote signs after its label (6.4 bytes 1 to 135)
func voteFields(cid [32]byte, rotations uint16, term uint32, candidate, termKey, base [32]byte, reason byte) []byte {
	v := make([]byte, 0, 135)
	v = append(v, cid[:]...)
	v = put16(v, rotations)
	v = put32(v, term)
	v = append(v, candidate[:]...)
	v = append(v, termKey[:]...)
	v = append(v, base[:]...)
	return append(v, reason)
}

// StandaloneVote is a vote as the admin channel and evidence carry it (6.4), 208 B
type StandaloneVote struct {
	Fields []byte
	Voter  [8]byte
	Sig    [64]byte
}

func ParseVote(b []byte) (*StandaloneVote, error) {
	r := newReader(b)
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	f := r.take(135)
	if r.err != nil {
		return nil, r.err
	}
	if f[134] >= reasonCount {
		return nil, Value
	}
	x := &StandaloneVote{Fields: f, Voter: r.a8(), Sig: r.a64()}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return x, nil
}

func (v *StandaloneVote) cid() []byte { return v.Fields[:32] }

func (v *StandaloneVote) rotations() uint16 { return uint16(v.Fields[32])<<8 | uint16(v.Fields[33]) }

func (v *StandaloneVote) term() uint32 {
	f := v.Fields
	return uint32(f[34])<<24 | uint32(f[35])<<16 | uint32(f[36])<<8 | uint32(f[37])
}

func (v *StandaloneVote) verify(voter []byte) error {
	if Kid(voter) != v.Voter {
		return Signer
	}
	return verify(voter, "vote", v.Fields, v.Sig[:])
}

// handOffFields is what a hand-off signs (6.5)
func handOffFields(cid [32]byte, rotations uint16, oldTerm uint32, base, candidate, termKey [32]byte) []byte {
	v := make([]byte, 0, 134)
	v = append(v, cid[:]...)
	v = put16(v, rotations)
	v = put32(v, oldTerm)
	v = append(v, base[:]...)
	v = append(v, candidate[:]...)
	return append(v, termKey[:]...)
}

// LostReport is the standalone keeper lost report (6.6), 119 B
type LostReport struct {
	Cid       [32]byte
	Rotations uint16
	Term      uint32
	Time      uint64
	Signer    [8]byte
	Sig       [64]byte
}

func lostFields(cid [32]byte, rotations uint16, term uint32, time uint64, signer [8]byte) []byte {
	v := make([]byte, 0, 54)
	v = append(v, cid[:]...)
	v = put16(v, rotations)
	v = put32(v, term)
	v = put64(v, time)
	return append(v, signer[:]...)
}

func ParseLostReport(b []byte) (*LostReport, error) {
	r := newReader(b)
	v := r.u8()
	if r.err != nil {
		return nil, r.err
	}
	if v != 1 {
		return nil, Version
	}
	l := &LostReport{Cid: r.a32(), Rotations: r.u16(), Term: r.u32(), Time: r.u64(), Signer: r.a8(), Sig: r.a64()}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return l, nil
}

// position, community and flags of any start, then its body
func startCommon(e *Entry, cid [32]byte) (*StartBody, error) {
	h := &e.Header
	if h.Type != TypeTermStart || h.Pos.Seq != 0 || h.Pos.Term == 0 {
		return nil, Position
	}
	if h.Cid != cid {
		return nil, Cid
	}
	if h.Flags != 0 || e.Trailer.HasCosig {
		return nil, Unsupported
	}
	return ParseStartBody(e.Body)
}

// ownerCtx is what an owner start needs from the chain
type ownerCtx struct {
	cid      [32]byte
	ownerKey []byte
	// the base entry's term; -1 where the base is not held (a descriptor)
	baseTerm int64
	pinnedOK func([32]byte) bool
}

// checkOwnerStart: signed by O_r of its rotation count, term above the base's and at most 1,000 above, a
// held pinned rotation, no trailer
func checkOwnerStart(e *Entry, c ownerCtx) (*StartBody, error) {
	s, err := startCommon(e, c.cid)
	if err != nil {
		return nil, err
	}
	if !s.Owner {
		return nil, TermStart
	}
	t := int64(e.Pos().Term)
	if c.baseTerm >= 0 && (t <= c.baseTerm || t-c.baseTerm > maxTermJump) {
		return nil, TermStart
	}
	if !c.pinnedOK(s.Pinned) {
		return nil, Predecessor
	}
	if !e.Trailer.Empty() {
		return nil, Trailer
	}
	if err := e.verifySig(c.ownerKey); err != nil {
		return nil, err
	}
	return s, nil
}

// parent is the start of the base's term, the one a quorum start is checked against (FK-0)
type parent struct {
	cid         [32]byte
	rotations   uint16
	term        uint32
	termKey     [32]byte
	keeperAdmin [32]byte
	// the voter list of the owner start the chain of quorum starts comes from
	list [][32]byte
	// indices into list still in the voter set in force
	inSet []int
	// the owner key of the start's rotation count, for a report the owner signed
	ownerKey [32]byte
}

func contains(xs []int, x int) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// checkQuorumStart: term exactly one above, the same rotations, a candidate in the set, a strict majority
// of valid votes from distinct voters, and the trigger proof reasons 3 and 4 need
func checkQuorumStart(e *Entry, p parent) (*StartBody, error) {
	s, err := startCommon(e, p.cid)
	if err != nil {
		return nil, err
	}
	if s.Owner {
		return nil, TermStart
	}
	h := &e.Header
	if h.Pos.Rotations != p.rotations || p.term == ^uint32(0) || h.Pos.Term != p.term+1 {
		return nil, TermStart
	}
	in := false
	for _, i := range p.inSet {
		if i < len(p.list) && p.list[i] == s.KeeperAdmin {
			in = true
		}
	}
	if !in {
		return nil, TermStart
	}
	if err := e.verifySig(s.KeeperAdmin[:]); err != nil {
		return nil, err
	}
	f := voteFields(h.Cid, h.Pos.Rotations, h.Pos.Term, s.KeeperAdmin, s.TermKey, h.Prev, s.Reason)
	good := 0
	for _, v := range e.Trailer.Votes {
		i := int(v.Index)
		if i >= len(p.list) || !contains(p.inSet, i) {
			return nil, Votes
		}
		if verify(p.list[i][:], "vote", f, v.Sig[:]) != nil {
			return nil, Votes
		}
		good++
	}
	if good*2 <= len(p.inSet) {
		return nil, Votes
	}
	t := &e.Trailer
	switch {
	case (s.Reason == ReasonSilence || s.Reason == ReasonFork) && t.TriggerKind == 0:
	case s.Reason == ReasonHandOff && t.TriggerKind == triggerHandOff:
		m := handOffFields(h.Cid, h.Pos.Rotations, p.term, h.Prev, s.KeeperAdmin, s.TermKey)
		if verify(p.termKey[:], "hand-off", m, t.TriggerSig[:]) != nil {
			return nil, Trigger
		}
	case s.Reason == ReasonLost && t.TriggerKind == triggerLost:
		var key [32]byte
		switch t.LostSigner {
		case Kid(p.ownerKey[:]):
			key = p.ownerKey
		case Kid(p.keeperAdmin[:]):
			key = p.keeperAdmin
		default:
			return nil, Trigger
		}
		m := lostFields(h.Cid, h.Pos.Rotations, p.term, t.LostTime, t.LostSigner)
		if verify(key[:], "keeper lost", m, t.TriggerSig[:]) != nil {
			return nil, Trigger
		}
	default:
		return nil, Trigger
	}
	return s, nil
}

// setAfter is the voter set in force after a start: an owner start's own list, a quorum start's parent set
// minus its candidate
func setAfter(list [][32]byte, inSet []int, s *StartBody) []int {
	if s.Owner {
		out := make([]int, len(s.VoterKeys))
		for i := range out {
			out[i] = i
		}
		return out
	}
	var out []int
	for _, i := range inSet {
		if i < len(list) && list[i] != s.KeeperAdmin {
			out = append(out, i)
		}
	}
	return out
}

// ownerSignedReport: the start's lost report names the owner key of its count (Amendment 21)
func ownerSignedReport(e *Entry, ownerKey []byte) bool {
	return e.Trailer.TriggerKind == triggerLost && e.Trailer.LostSigner == Kid(ownerKey)
}
