package relaycheck

import "bytes"

// a chain seeded from a descriptor, and the owner key an application outside the community checks against

// capOutside bounds the bytes of one outside object before its signature
const capOutside = 65536

// the labels an owner key signs outside the chain under (Kryfo profile); chain labels are refused
var outsideLabels = map[string]bool{"discover listing": true, "discover withdraw": true}

// NewChainFromDescriptor seeds a chain with what a checked descriptor carries: its genesis, its owner steps,
// each checked again on the one before, oldest first, and its starts. a transfer comes without its pin; the
// newest one's pin is the descriptor's owner start, an older one is pinned by the step resting on it (11.2),
// so the line goes on above it and evidence above a carried transfer can be checked. the starts are held as
// the chain holds any start: they count once their base is held
func NewChainFromDescriptor(d *Descriptor) (*Chain, error) {
	if d == nil || !d.checked || d.Genesis == nil || len(d.Starts) == 0 {
		return nil, NotHeld
	}
	g, err := checkGenesis(d.Genesis)
	if err != nil {
		return nil, err
	}
	if g.Cid() != d.Cid {
		return nil, Cid
	}
	if len(d.Rotations) > capRotations {
		return nil, Cap
	}
	l := newLine(d.Cid, g, d.Genesis.ID())
	for _, e := range d.Rotations {
		if err := l.add(e); err != nil {
			return nil, err
		}
	}
	rc := len(d.Rotations)
	if x := l.newestTransfer; x != nil {
		if _, err := checkPin(x, l.pins[rc], d.Cid, uint16(rc), d.Starts[0]); err != nil {
			return nil, err
		}
	}
	// the line parsed is the line held
	if rc != int(d.ownerCount) || l.keys[rc] != d.ownerKey {
		return nil, Value
	}
	c := NewChain(d.Cid)
	c.seeded = map[[32]byte]bool{}
	if _, err := c.Add(d.Genesis.Wire); err != nil {
		return nil, err
	}
	for _, x := range d.Rotations {
		e, err := ParseEntry(bytes.Clone(x.Wire))
		if err != nil {
			return nil, err
		}
		if err := c.precheckAs(e, true); err != nil {
			return nil, err
		}
		c.put(e)
		if e.Type() == TypeTransfer {
			c.seeded[e.ID()] = true
		}
	}
	for _, e := range d.Starts {
		if _, err := c.Add(e.Wire); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// OwnerKey is O(r) at the r owner steps the descriptor carries (4.3): the genesis owner key with none, else
// the key the newest step reveals (a rotation) or names (a transfer). not the starts' count: in the window
// of Amendment 16 the starts sit one count below. NotHeld for a descriptor ParseDescriptor did not check
func (d *Descriptor) OwnerKey() (uint16, [32]byte, error) {
	if d == nil || !d.checked {
		return 0, [32]byte{}, NotHeld
	}
	return d.ownerCount, d.ownerKey, nil
}

// VerifyOutside checks `Sign(O(r), label, msg)` for an object outside the chain, O(r) the descriptor's owner
// key, under SIG-1. only the outside labels are taken, so no chain signature passes as one
func (d *Descriptor) VerifyOutside(label string, msg, sig []byte) error {
	if !outsideLabels[label] {
		return Value
	}
	if len(msg) > capOutside {
		return Cap
	}
	_, key, err := d.OwnerKey()
	if err != nil {
		return err
	}
	return verify(key[:], label, msg, sig)
}
