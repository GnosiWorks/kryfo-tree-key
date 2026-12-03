// Package relaycheck is the relay's checker for Kryfo Tree Key (KTK) spec 0.2: bytes in, verdict out.
// It has no network, clock, storage or randomness of its own. Time and the held objects are inputs.
package relaycheck

import "strconv"

// Code says why an object was refused. Errors carry a code only (LB-1); the numbers are spec 2.5's.
type Code uint16

const (
	Truncated   Code = 1  // shorter than its lengths say
	Trailing    Code = 2  // bytes left over after the last field
	Cap         Code = 3  // a length or count above its cap (2.4)
	Version     Code = 4  // unknown version byte
	Reserved    Code = 5  // a reserved byte or unused flag bit is not zero
	Value       Code = 6  // a field holds a value its rule does not allow
	Text        Code = 7  // text that is not zero-padded or holds a zero before the padding
	Order       Code = 8  // a list not sorted ascending or with a repeat
	Tag         Code = 9  // an unknown trailer tag, a tag twice or out of order
	RefusedType Code = 10 // an entry type a version 1 device must refuse
	UnknownType Code = 11 // a type below 0x80 this version does not know
	Cid         Code = 12 // community id does not match
	Body        Code = 13 // body length or body hash does not match the body
	Signature   Code = 14 // the signature does not verify under SIG-1
	KeyAtIssue  Code = 15 // a key at issue is not canonical or of small order (2.1)
	Signer      Code = 16 // the signer kid names the wrong key
	Position    Code = 17 // position not allowed for this type
	Prev        Code = 18 // prev does not name the entry it must
	Epoch       Code = 19 // epoch id is not the epoch in force after prev
	Period      Code = 20 // period does not follow the clock rules (5.6, 4.1)
	Commitment  Code = 21 // owner chain commitment does not match
	Predecessor Code = 22 // predecessor id does not match the held rotation
	TermStart   Code = 23 // a term start that is not valid by FK-0
	Votes       Code = 24 // votes missing, invalid or below a strict majority
	Trigger     Code = 25 // trigger proof missing, invalid or not allowed for this reason
	Trailer     Code = 26 // trailer item not allowed on this entry
	Padding     Code = 27 // padding not zero or not one size class
	Aead        Code = 28 // not used by the relay: it opens nothing
	NotHeld     Code = 29 // needs an object the caller has not given
	Unsupported Code = 30 // a feature this version does not use (co-signatures)
	Evidence    Code = 31 // fork evidence that does not show a fork
	Blob        Code = 32 // not used by the relay: it keeps no state blob
	NotNewer    Code = 33 // descriptor not newer than the one held
	Kcv         Code = 34 // not used by the relay: it derives no root
	Kem         Code = 35 // not used by the relay: it decapsulates nothing
)

var codeNames = map[Code]string{
	Truncated: "Truncated", Trailing: "Trailing", Cap: "Cap", Version: "Version", Reserved: "Reserved",
	Value: "Value", Text: "Text", Order: "Order", Tag: "Tag", RefusedType: "RefusedType",
	UnknownType: "UnknownType", Cid: "Cid", Body: "Body", Signature: "Signature", KeyAtIssue: "KeyAtIssue",
	Signer: "Signer", Position: "Position", Prev: "Prev", Epoch: "Epoch", Period: "Period",
	Commitment: "Commitment", Predecessor: "Predecessor", TermStart: "TermStart", Votes: "Votes",
	Trigger: "Trigger", Trailer: "Trailer", Padding: "Padding", Aead: "Aead", NotHeld: "NotHeld",
	Unsupported: "Unsupported", Evidence: "Evidence", Blob: "Blob", NotNewer: "NotNewer", Kcv: "Kcv", Kem: "Kem",
}

func (c Code) Error() string { return "refused: " + c.String() }

func (c Code) String() string {
	if n, ok := codeNames[c]; ok {
		return n
	}
	return "code " + strconv.Itoa(int(c))
}

// CodeOf gives the code of an error from this package, 0 for nil
func CodeOf(err error) Code {
	if err == nil {
		return 0
	}
	if c, ok := err.(Code); ok {
		return c
	}
	return Value
}
