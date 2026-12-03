package relaycheck

import "testing"

// the code table of spec 2.5, in order: numbers and names are shared with the core and the vectors
var specCodes = []string{
	"Truncated", "Trailing", "Cap", "Version", "Reserved", "Value", "Text", "Order", "Tag", "RefusedType",
	"UnknownType", "Cid", "Body", "Signature", "KeyAtIssue", "Signer", "Position", "Prev", "Epoch", "Period",
	"Commitment", "Predecessor", "TermStart", "Votes", "Trigger", "Trailer", "Padding", "Aead", "NotHeld",
	"Unsupported", "Evidence", "Blob", "NotNewer", "Kcv", "Kem",
}

func TestCodeTable(t *testing.T) {
	for i, name := range specCodes {
		c := Code(i + 1)
		if c.String() != name {
			t.Fatalf("code %d is %s, spec 2.5 says %s", i+1, c, name)
		}
	}
	if Code(len(specCodes)+1).String() != "code 36" {
		t.Fatal("a code past the table has a name")
	}
	if Kcv != 34 || Kem != 35 {
		t.Fatal("kcv or kem number")
	}
}
