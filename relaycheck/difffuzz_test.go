package relaycheck

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"sort"
	"sync"
	"testing"

	"filippo.io/edwards25519"
)

// the live differential fuzzer. go's fuzzer makes the inputs and the rust core
// answers each one through a helper process: the relay_diff test binary run with KTK_DIFF_HELPER set, corpus
// items as json lines on its fd 3 and verdicts back on fd 4. any accept or refuse, code, pending, insert or
// state the two give differently fails, and so does a panic in the core. relaycheck/difffuzz.sh builds the
// binary and runs every target; without KTK_DIFF_BIN they skip. go sees only its own coverage

type rustHelper struct {
	cmd *exec.Cmd
	in  *os.File
	out *bufio.Reader
	err *bytes.Buffer
}

var rust struct {
	sync.Mutex
	h *rustHelper
	x *diffCtx
}

func startRust(bin string) (*rustHelper, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	h := &rustHelper{in: inW, out: bufio.NewReaderSize(outR, 1<<20), err: new(bytes.Buffer)}
	h.cmd = exec.Command(bin, "--exact", "relay_diff_helper", "--test-threads=1", "--nocapture")
	h.cmd.Env = append(os.Environ(), "KTK_DIFF_HELPER=1")
	h.cmd.ExtraFiles = []*os.File{inR, outW}
	h.cmd.Stderr = h.err
	if err := h.cmd.Start(); err != nil {
		return nil, err
	}
	inR.Close()
	outW.Close()
	return h, nil
}

// rustAsk is the core's verdict on one item. a helper that died is started again on the next item, so a
// crasher reproduces while the fuzzer minimizes it
func rustAsk(t testing.TB, it diffItem) diffVerdict {
	t.Helper()
	bin := os.Getenv("KTK_DIFF_BIN")
	if bin == "" {
		t.Skip("KTK_DIFF_BIN not set: run relaycheck/difffuzz.sh")
	}
	rust.Lock()
	defer rust.Unlock()
	if rust.h == nil {
		h, err := startRust(bin)
		if err != nil {
			t.Fatal(err)
		}
		rust.h = h
	}
	h := rust.h
	line, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	if _, err = h.in.Write(append(line, '\n')); err == nil {
		got, err = h.out.ReadBytes('\n')
	}
	if err != nil {
		h.in.Close()
		h.cmd.Wait()
		rust.h = nil
		msg := h.err.String()
		t.Fatalf("rust core died on %s %s: %v\n%s", it.K, short(it), err, msg[max(0, len(msg)-2000):])
	}
	var v diffVerdict
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func short(it diffItem) string {
	if it.K == "held" {
		return fmt.Sprintf("now %d, %d objects %v", it.Now, len(it.O), it.O)
	}
	return it.X[:min(len(it.X), 400)]
}

func diffContext(t testing.TB) diffCtx {
	rust.Lock()
	defer rust.Unlock()
	if rust.x == nil {
		x := newDiffCtx(t)
		rust.x = &x
	}
	return *rust.x
}

// diffBoth asks both sides and fails on what TestDifferentialRust fails on
func diffBoth(t *testing.T, it diffItem) {
	w := rustAsk(t, it)
	g := goVerdict(diffContext(t), it)
	if g.H != w.H {
		t.Fatalf("item hash go %s rust %s", g.H, w.H)
	}
	if it.K == "held" {
		if !slices.Equal(g.Add, w.Add) {
			t.Fatalf("held inserts go %v rust %v on %s", g.Add, w.Add, short(it))
		}
		// through json, as the rust state comes
		var gs obj
		b, _ := json.Marshal(g.State)
		json.Unmarshal(b, &gs)
		if !reflect.DeepEqual(normal(gs), normal(w.State)) {
			t.Fatalf("held state on %s\n go   %v\n rust %v", short(it), gs, w.State)
		}
		return
	}
	if g.V != w.V || g.P != w.P {
		t.Fatalf("%s: go %v pending %v, rust %v pending %v on %s", it.K, Code(g.V), g.P, Code(w.V), w.P, short(it))
	}
}

// TestDiffHelperCorpus runs the whole differential corpus through the helper: the live path gives what the
// batch run of diff.sh gives
func TestDiffHelperCorpus(t *testing.T) {
	if os.Getenv("KTK_DIFF_BIN") == "" {
		t.Skip("KTK_DIFF_BIN not set: run relaycheck/difffuzz.sh")
	}
	c := diffCorpus(t)
	for _, it := range c {
		diffBoth(t, it)
	}
	t.Logf("%d items agree", len(c))
}

// target 1: SIG-1 (2.1). the order of the group, little-endian
var groupL = func() []byte {
	b, _ := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	return b
}()

func addLE(a, b []byte) []byte {
	out := make([]byte, 32)
	c := 0
	for i := range out {
		c += int(a[i]) + int(b[i])
		out[i] = byte(c)
		c >>= 8
	}
	return out
}

func fit(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}

// plusSmall adds a small-order point to an encoded point; it leaves bytes that do not decode as they are
func plusSmall(b []byte, i int) []byte {
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return b
	}
	q, _ := new(edwards25519.Point).SetBytes(smallOrder[i%8])
	return new(edwards25519.Point).Add(p, q).Bytes()
}

// sigCase turns one fuzz input into a (A, S, M) case: op picks a structured change, its high bits
// which small-order or non-canonical encoding
func sigCase(nc [][]byte, op byte, key, sig, msg []byte) []byte {
	a, s := fit(key, 32), fit(sig, 64)
	k := int(op >> 4)
	switch op % 12 {
	case 1:
		a = slices.Clone(smallOrder[k%8])
	case 2:
		copy(s, smallOrder[k%8])
	case 3:
		copy(s[32:], addLE(s[32:], groupL))
	case 4:
		a = plusSmall(a, k)
	case 5:
		copy(s, plusSmall(s[:32], k))
	case 6:
		a = slices.Clone(nc[k%len(nc)])
	case 7:
		copy(s[32:], addLE(groupL, fit([]byte{byte(k)}, 32)))
	case 8, 9, 10, 11:
		// a valid signature under the key with these 32 bytes as its seed, then the same changes on it
		p := ed25519.NewKeyFromSeed(a)
		a = slices.Clone(p.Public().(ed25519.PublicKey))
		s = ed25519.Sign(p, msg)
		switch op % 12 {
		case 9:
			a = plusSmall(a, k)
		case 10:
			copy(s, plusSmall(s[:32], k))
		case 11:
			copy(s[32:], addLE(s[32:], groupL))
		}
	}
	return slices.Concat(a, s, msg)
}

func FuzzDiffSig(f *testing.F) {
	if os.Getenv("KTK_DIFF_BIN") == "" {
		f.Skip("KTK_DIFF_BIN not set: run relaycheck/difffuzz.sh")
	}
	ed := load(f, "ed25519/ed-inputs.json")
	var nc [][]byte
	for _, x := range ed["keys"].([]any) {
		nc = append(nc, hx(f, x.(obj)["key"]))
	}
	for i, x := range ed["vectors"].([]any) {
		x := x.(obj)
		k, s, m := hx(f, x["key"]), hx(f, x["sig"]), hx(f, x["msg"])
		f.Add(byte(0), k, s, m)
		// every case once more under one of the changes
		f.Add(byte(1+i%11)|byte(i/11)<<4, k, s, m)
	}
	f.Fuzz(func(t *testing.T, op byte, key, sig, msg []byte) {
		if len(msg) > 4096 {
			return
		}
		diffBoth(t, diffItem{K: "sig", X: hex.EncodeToString(sigCase(nc, op, key, sig, msg))})
	})
}

func FuzzDiffKey(f *testing.F) {
	if os.Getenv("KTK_DIFF_BIN") == "" {
		f.Skip("KTK_DIFF_BIN not set: run relaycheck/difffuzz.sh")
	}
	ed := load(f, "ed25519/ed-inputs.json")
	for _, x := range ed["keys"].([]any) {
		f.Add(byte(0), hx(f, x.(obj)["key"]))
	}
	for i, x := range ed["vectors"].([]any) {
		f.Add(byte(i%12)|byte(i/12)<<4, hx(f, x.(obj)["key"]))
	}
	f.Fuzz(func(t *testing.T, op byte, key []byte) {
		k := key
		switch op % 4 {
		case 1:
			k = plusSmall(fit(key, 32), int(op>>4))
		case 2:
			k = slices.Clone(ed25519.NewKeyFromSeed(fit(key, 32)).Public().(ed25519.PublicKey))
		case 3:
			k = plusSmall(slices.Clone(ed25519.NewKeyFromSeed(fit(key, 32)).Public().(ed25519.PublicKey)), int(op>>4))
		}
		diffBoth(t, diffItem{K: "key", X: hex.EncodeToString(k)})
	})
}

// target 2: what both sides check on bytes alone (descriptor, term start, evidence, heartbeat, entries, parts)
func objectKinds(t testing.TB) []string {
	seen := map[string]bool{}
	for _, s := range slices.Concat(diffSources(t), partSources(t)) {
		if s.k != "sig" && s.k != "key" {
			seen[s.k] = true
		}
	}
	var out []string
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func FuzzDiffObject(f *testing.F) {
	if os.Getenv("KTK_DIFF_BIN") == "" {
		f.Skip("KTK_DIFF_BIN not set: run relaycheck/difffuzz.sh")
	}
	kinds := objectKinds(f)
	for _, s := range slices.Concat(diffSources(f), partSources(f)) {
		if i := slices.Index(kinds, s.k); i >= 0 {
			f.Add(byte(i), s.b)
		}
	}
	f.Fuzz(func(t *testing.T, kind byte, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		diffBoth(t, diffItem{K: kinds[int(kind)%len(kinds)], X: hex.EncodeToString(b)})
	})
}

// target 2 on held sets: the fork rule, term starts and the owner line, where a split would split a community.
// a set is the base objects of a held-set vector or a relay set, the others picked by mask (bit 63 reverses
// them), one fuzzed object put in among them, the clock moved back by up to `back` seconds
type heldBase struct {
	now        uint64
	base, rest []string
	cid        string
}

func heldBases(t testing.TB) []heldBase {
	var out []heldBase
	for _, hf := range heldFiles {
		hs := val(t, hf.file, hf.key)
		objects := hs["objects"].(obj)
		ids := make([]string, 0, len(objects))
		for id := range objects {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		var rest []string
		for _, id := range ids {
			rest = append(rest, objects[id].(string))
		}
		out = append(out, heldBase{now: uint64(hs["now"].(float64)),
			base: []string{hs["genesis"].(string), hs["term 1 owner start"].(string)}, rest: rest})
	}
	for _, rs := range relaySets(t) {
		g, _ := hex.DecodeString(rs.Objects[0])
		e, _ := ParseEntry(g)
		gb, _ := ParseGenesis(e.Body)
		cid := gb.Cid()
		out = append(out, heldBase{now: rs.Now, base: rs.Objects[:1], rest: rs.Objects[1:],
			cid: hex.EncodeToString(cid[:])})
	}
	return out
}

func FuzzDiffHeld(f *testing.F) {
	if os.Getenv("KTK_DIFF_BIN") == "" {
		f.Skip("KTK_DIFF_BIN not set: run relaycheck/difffuzz.sh")
	}
	bs := heldBases(f)
	for i, hb := range bs {
		for j, o := range hb.rest {
			w, _ := hex.DecodeString(o)
			f.Add(byte(i), ^uint64(0)>>1, uint32(0), byte(j), w)
			f.Add(byte(i), uint64(0x5555555555555555)>>uint(j%2), uint32(j*977), byte(j+1), w)
		}
	}
	f.Fuzz(func(t *testing.T, set byte, mask uint64, back uint32, at byte, w []byte) {
		if len(w) > 1<<16 {
			return
		}
		hb := bs[int(set)%len(bs)]
		var picked []string
		for i, o := range hb.rest {
			if mask>>(uint(i)%63)&1 == 1 {
				picked = append(picked, o)
			}
		}
		if mask>>63 == 1 {
			slices.Reverse(picked)
		}
		i := int(at) % (len(picked) + 1)
		picked = slices.Insert(picked, i, hex.EncodeToString(w))
		now := hb.now - uint64(back%200_000)
		diffBoth(t, diffItem{K: "held", Now: now, O: append(slices.Clone(hb.base), picked...), C: hb.cid})
	})
}
