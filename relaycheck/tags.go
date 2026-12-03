package relaycheck

import "strconv"

// the relay's b tag of a part (spec 9.2; the seal and list values are proposals, not in the spec yet):
// "t" for the top bucket 0xFF, "0" to "63" plain, "l" for a missed-epoch list part (0xFD), and for a rebuild
// seal (0xFE) "s" and the leaf from its window end in decimal: a member fetches the seal of its own leaf and no
// other (10.6). the tag is read from the part's own head, so it never says other than the bytes
func PartTag(p *Part) (string, bool) {
	switch {
	case p.Bucket == 0xFF:
		return "t", true
	case p.Bucket <= 63:
		return strconv.Itoa(int(p.Bucket)), true
	case p.Bucket == 0xFD && p.Type == PartMissed:
		return "l", true
	case p.Bucket == 0xFE && p.Type == PartRebuild && p.WindowEnd < 1<<maxDepth:
		return "s" + strconv.FormatUint(p.WindowEnd, 10), true
	}
	return "", false
}

// a b value in its one written form: what a relay takes in a write and in a filter. no sign, no leading
// zero, no other letters
func BucketTagOK(v string) bool {
	switch {
	case v == "t" || v == "l":
		return true
	case len(v) > 1 && v[0] == 's':
		n, err := strconv.ParseUint(v[1:], 10, 32)
		return err == nil && n < 1<<maxDepth && strconv.FormatUint(n, 10) == v[1:]
	}
	n, err := strconv.Atoi(v)
	return err == nil && n >= 0 && n <= 63 && strconv.Itoa(n) == v
}

// the b tag of an event against the part it carries: the envelope parses and its tag is exactly v
func PartTagMatches(b []byte, v string) error {
	p, err := ParsePart(b)
	if err != nil {
		return err
	}
	t, ok := PartTag(p)
	if !ok || t != v {
		return Value
	}
	return nil
}
