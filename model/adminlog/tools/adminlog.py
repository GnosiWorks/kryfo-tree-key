# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v85 to v87: admin log pages over the moderator route (7.1a point 10), written from the spec text alone.
# a bit 10 holder's signed log page request goes to the keeper as door request type 4 (1,435 b), sealed to the door
# key of the day like a join; the keeper answers with one "admin log page" (220 b + entries) under the term key,
# sealed to the try's reply key under the join packet info, padded so enc and ciphertext fill 2,048 b.
# the library has no admin log code yet: these bytes are the model's, the seals go-std and openssl byte-equal.
# usage: adminlog.py keys ka.json kb.json
#        adminlog.py build ../vectors-0.2.json ../vectors-0.4.json ka-go.json ka-ossl.json kb-go.json kb-ossl.json outdir
#        adminlog.py final outdir/plain.json outdir adminlog.json
import hashlib, json, os, struct, sys, unicodedata
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def H(b): return hashlib.sha256(b).digest()
def seq(a, n): return bytes((a + i) & 0xff for i in range(n))
def kid(pub): return H(lbl("key id") + pub)[:8]
def u8(x): return bytes([x])
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)
def rd(b, o, n): return int.from_bytes(b[o:o + n], "big")
def pos(r, t, s): return u16(r) + u32(t) + u64(s)
def pub(seed): return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
def sign(seed, name, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(lbl(name) + msg)

SUITE = {"mode": 0, "kem": 0x647a, "kdf": 1, "aead": 2}
DOOR_SEED = seq(0x00, 32)    # V18: the door key of V23a, today's
HOLDER_SEED = seq(0xC1, 32)  # the bit 10 holder's role key
OTHER_SEED = seq(0xE1, 32)   # a key that is not the holder's
REPLY = {"all": (seq(0x30, 32), seq(0x50, 32)), "about": (seq(0x70, 32), seq(0x90, 32))}  # reply seed, secret
RID = {"all": seq(0x10, 16), "about": seq(0x20, 16)}
CONTENT, GATE_WORK, ENC, TAG = 3584, 17, 1120, 16
ROOM_WORK = CONTENT - 14 - GATE_WORK - ENC - TAG
REQ, PAGE_FIXED, SEALED = 1435, 220, 2048
PAGE_ROOM = SEALED - ENC - TAG  # 912
MAX_N, MAX_L, MAX_TEXT, MAX_REASON = 8, 692, 64, 160
TIME = 1795000800
KINDS = set(range(1, 16)) | {0x80}

class Refused(Exception):
    pass

def keyrun(seed, path):
    json.dump({"suite": SUITE, "seed": seed.hex(), "plaintext": "00",
               "cases": [{"name": "key", "info": "", "randomness": seq(0x10, 64).hex()}],
               "x25519_low_order_u": []}, open(path, "w"), indent=1)

def pk_of(a, b):
    x, y = json.load(open(a))["pk"], json.load(open(b))["pk"]
    assert x == y and len(x) == 2432, "the two paths give two public keys"
    return bytes.fromhex(x)

# a. the request
def request(seed, cid, secret, reply_pk, rid, time, cursor, filt, fkey, frm, to, typ=4, kid_of=None, label="admin log request"):
    b = (u8(1) + u8(typ) + cid + secret + reply_pk + kid(pub(kid_of or seed)) + rid + u64(time) + u64(cursor)
         + u8(filt) + fkey + u64(frm) + u64(to))
    assert len(b) == 1371
    return b + sign(seed, label, b)

LOW_U = [bytes(32), (1).to_bytes(32, "little"), ((1 << 255) - 20).to_bytes(32, "little")]

def mlkem_ok(ek):
    # the modulus check of FIPS 203: every 12-bit coefficient of the 1,152 B t-hat below q
    for i in range(0, 1152, 3):
        a, b_, c = ek[i], ek[i + 1], ek[i + 2]
        if (a | (b_ & 0x0f) << 8) >= 3329 or (b_ >> 4 | c << 4) >= 3329:
            return False
    return True

def read_request(pt, holder_pub):
    """the log reader on an opened door plaintext (padding included): returns the parsed request"""
    if len(pt) < REQ:
        raise Refused("Truncated")
    if any(pt[REQ:]):
        raise Refused("Padding")
    b = pt[:REQ]
    if b[0] != 1:
        raise Refused("Version")
    if b[1] != 4:
        raise Refused("Value")
    rk = b[66:1282]
    x = bytearray(rk[-32:])
    x[31] &= 0x7f
    if bytes(x) in LOW_U or not mlkem_ok(rk[:1184]):
        raise Refused("KeyAtIssue")
    filt, fkey, frm, to = b[1322], b[1323:1355], rd(b, 1355, 8), rd(b, 1363, 8)
    if filt > 2 or (filt == 0) != (fkey == bytes(32)):
        raise Refused("Value")
    if frm and to and frm > to:
        raise Refused("Value")
    if b[1282:1290] != kid(holder_pub):
        raise Refused("Signer")
    try:
        Ed25519PublicKey.from_public_bytes(holder_pub).verify(b[1371:], lbl("admin log request") + b[:1371])
    except Exception:
        raise Refused("Signature")
    return {"cid": b[2:34], "secret": b[34:66], "reply key": rk, "rid": b[1290:1306], "time": rd(b, 1306, 8),
            "cursor": rd(b, 1314, 8), "filter": filt, "key": fkey, "from": frm, "to": to,
            "hash": H(lbl("door request") + b)}

# c. entries and d. the page
def entry(sq, time, rid, kind, actor, subject, value, text=b"", reason=b""):
    return (u64(sq) + u64(time) + rid + u8(kind) + actor + subject + u64(value) + u8(len(text)) + text
            + u8(len(reason)) + reason)

def page(cid, rhash, rid, verdict, reason, head, time, nxt, entries, term_seed, count=None, length=None):
    e = b"".join(entries)
    b = (u8(1) + cid + rhash + rid + u8(verdict) + u8(reason) + head + u64(time) + u64(nxt)
         + u8(len(entries) if count is None else count) + u16(len(e) if length is None else length) + e
         + kid(pub(term_seed)))
    return b + sign(term_seed, "admin log page", b)

def name_ok(t):
    try:
        s = t.decode()
    except UnicodeDecodeError:
        return False
    return "\x00" not in s and unicodedata.is_normalized("NFC", s)

def read_entries(e, n):
    out, o = [], 0
    for _ in range(n):
        if len(e) - o < 83:
            raise Refused("Truncated")
        kind, tl = e[o + 32], e[o + 81]
        if kind not in KINDS:
            raise Refused("Value")
        if tl > MAX_TEXT:
            raise Refused("Cap")
        if tl and kind not in (3, 11):
            raise Refused("Value")
        if len(e) - o < 83 + tl:
            raise Refused("Truncated")
        text = e[o + 82:o + 82 + tl]
        rl = e[o + 82 + tl]
        if rl > MAX_REASON:
            raise Refused("Cap")
        if len(e) - o < 83 + tl + rl:
            raise Refused("Truncated")
        reason = e[o + 83 + tl:o + 83 + tl + rl]
        if not name_ok(text) or not name_ok(reason):
            raise Refused("Text")
        out.append({"seq": rd(e, o, 8), "time": rd(e, o + 8, 8), "kind": kind, "actor": e[o + 33:o + 41],
                    "subject": e[o + 41:o + 73]})
        o += 83 + tl + rl
    if o != len(e):
        raise Refused("Trailing")
    return out

def read_page(sealed_len, p, req, terms):
    """the holder on an opened answer (padding included), against its request and the term keys it holds"""
    if sealed_len != SEALED or len(p) != PAGE_ROOM:
        raise Refused("Padding")
    if p[0] != 1:
        raise Refused("Version")
    if p[1:33] != req["cid"]:
        raise Refused("Cid")
    if p[33:65] != req["hash"] or p[65:81] != req["rid"]:
        raise Refused("Value")
    verdict, reason, nxt, n, L = p[81], p[82], rd(p, 137, 8), p[145], rd(p, 146, 2)
    if verdict not in (1, 2) or (verdict == 1 and reason) or (verdict == 2 and reason not in (1, 4, 5)):
        raise Refused("Value")
    if n > MAX_N or L > MAX_L:
        raise Refused("Cap")
    if verdict == 2 and (n or L or nxt):
        raise Refused("Value")
    if 148 + L + 72 > len(p):
        raise Refused("Truncated")
    es = read_entries(p[148:148 + L], n)
    for i, x in enumerate(es):
        if (i and x["seq"] >= es[i - 1]["seq"]) or (req["cursor"] and x["seq"] > req["cursor"]):
            raise Refused("Order")
        if req["filter"] == 1 and x["subject"] != req["key"]:
            raise Refused("Value")
        if req["filter"] == 2 and x["actor"] != kid(req["key"]):
            raise Refused("Value")
        if (req["from"] and x["time"] < req["from"]) or (req["to"] and x["time"] > req["to"]):
            raise Refused("Value")
    end = 148 + L
    sk = p[end:end + 8]
    if sk not in terms:
        raise Refused("Signer")
    try:
        Ed25519PublicKey.from_public_bytes(terms[sk]).verify(p[end + 8:end + 72], lbl("admin log page") + p[:end + 8])
    except Exception:
        raise Refused("Signature")
    if any(p[end + 72:]):
        raise Refused("Padding")
    return {"verdict": verdict, "reason": reason, "next": nxt, "entries": es}

def seal_in(seed, pt, info, rnd, path):
    json.dump({"suite": SUITE, "seed": seed.hex(), "plaintext": pt.hex(),
               "cases": [{"name": "seal", "info": info.hex(), "randomness": rnd.hex()}],
               "x25519_low_order_u": []}, open(path, "w"), indent=1)

def must(f, err):
    try:
        f()
    except Refused as e:
        assert str(e) == err, (str(e), err)
        return
    raise AssertionError("taken, want " + err)

def build(v2p, v4p, ka_go, ka_ossl, kb_go, kb_ossl, out):
    v2, v4 = json.load(open(v2p)), json.load(open(v4p))
    keys = v2["keys"]["value"]
    cid = bytes.fromhex(v2["genesis"]["value"]["cid"])
    term1, term2 = bytes.fromhex(keys["term key 1 seed"]), bytes.fromhex(keys["term key 2 seed"])
    terms = {kid(pub(term1)): pub(term1)}
    head = pos(0, 1, 2) + bytes.fromhex(v2["requests_entry"]["value"]["entry id"])
    assert bytes.fromhex(v2["requests_entry"]["value"]["header"])[35:49] == pos(0, 1, 2)
    owner = bytes.fromhex(keys["O_0"])
    admin_k = bytes.fromhex(keys["admin keys K,A,B,C"][0])
    day = v4["inputs"]["value"]["day"]
    d = bytes.fromhex(v4["V23a_descriptor"]["value"]["descriptor"])
    at = 1 + 32 + 8 + 350
    assert d[at] == 0
    at += 1
    n_starts = d[at]
    at += 1
    for _ in range(n_starts):
        at += 2 + struct.unpack(">H", d[at:at + 2])[0]
    dk = d[at + 1294:at + 2 * 1294]
    door_kid, door_day, door_pk = dk[:8], struct.unpack(">I", dk[8:12])[0], dk[14:14 + 1216]
    assert door_day == day and kid(door_pk) == door_kid
    door_info = lbl("door") + cid + door_kid + u32(day)
    pks = {"all": pk_of(ka_go, ka_ossl), "about": pk_of(kb_go, kb_ossl)}
    hp = pub(HOLDER_SEED)
    about = pub(seq(0xD1, 32))  # the member the second request is about
    t_from, t_to = TIME - 86400, TIME - 3600
    args = {
        "all": dict(time=TIME, cursor=0, filt=0, fkey=bytes(32), frm=0, to=0),
        "about": dict(time=TIME + 60, cursor=40, filt=1, fkey=about, frm=t_from, to=t_to),
    }
    reqs = {k: request(HOLDER_SEED, cid, REPLY[k][1], pks[k], RID[k], **args[k]) for k in ("all", "about")}
    gate = b"\x01" + bytes(16) + b"\x00"
    plain = {"cid": cid.hex(), "door key id": door_kid.hex(), "day": day, "door seed (V18)": DOOR_SEED.hex(),
             "door public key sha-256": H(door_pk).hex(), "door info": door_info.hex(),
             "holder seed": HOLDER_SEED.hex(), "holder key": hp.hex(), "holder kid": kid(hp).hex(),
             "about key": about.hex(), "term key 1 seed (V5)": term1.hex(), "term key 1": pub(term1).hex(),
             "head (the V5 requests entry)": head.hex(), "gate bytes": gate.hex(),
             "room inside the seal (work gate)": ROOM_WORK, "requests": [], "pages": []}
    parsed = {}
    for i, name in enumerate(["all", "about"]):
        rs, sec = REPLY[name]
        req = reqs[name]
        assert len(req) == REQ
        padded = req + bytes(ROOM_WORK - REQ)
        parsed[name] = read_request(padded, hp)
        rnd = seq(0xA0 + i, 64)
        seal_in(DOOR_SEED, padded, door_info, rnd, os.path.join(out, "rq-%s.json" % name))
        plain["requests"].append({
            "name": name, **{k: (v.hex() if isinstance(v, bytes) else v) for k, v in args[name].items()},
            "request id": RID[name].hex(), "reply seed": rs.hex(), "reply secret": sec.hex(),
            "reply key": pks[name].hex(), "reply tag": H(lbl("reply") + cid + sec)[:16].hex(),
            "request": req.hex(), "request length": len(req), "request hash": parsed[name]["hash"].hex(),
            "randomness": rnd.hex()})
    # the keeper's log: plain entries (83 b) and the largest (307 b)
    act = kid(admin_k)
    rid_of = lambda i: H(b"request" + u32(i))[:16]
    plain8 = [
        entry(50, TIME - 100, rid_of(50), 4, act, H(b"line head" + u32(1)), 1),
        entry(49, TIME - 200, rid_of(49), 5, act, pub(seq(0x21, 32)), TIME + 3600),
        entry(48, TIME - 300, rid_of(48), 6, act, pub(seq(0x22, 32)), 0),
        entry(47, TIME - 400, bytes(16), 0x80, bytes(8), pub(seq(0x23, 32)), 0),
        entry(46, TIME - 500, rid_of(46), 1, kid(owner), pub(seq(0x24, 32)), 3),
        entry(45, TIME - 600, rid_of(45), 13, kid(owner), pub(seq(0x25, 32)), 2),
        entry(44, TIME - 700, rid_of(44), 9, kid(pub(seq(0x26, 32))), pub(seq(0x26, 32)), 0),
        entry(43, TIME - 800, rid_of(43), 10, act, H(b"line head" + u32(1)), 0),
    ]
    assert all(len(e) == 83 for e in plain8)
    # no reasons in pages until a reason path is decided (7.1a point 10 f): the largest entry today is 147 b
    name64 = ("Kryfo night owls and early birds meeting room for every member " + "x")[:64].encode()
    big2 = [entry(60, TIME - 50, rid_of(60), 3, kid(owner), bytes(32), 0x0100, name64),
            entry(59, TIME - 60, rid_of(59), 3, act, bytes(32), 0x0100, name64)]
    assert all(len(e) == 147 for e in big2)
    last = [entry(39, t_to - 10, rid_of(39), 5, act, about, TIME),
            entry(12, t_from + 10, rid_of(12), 1, kid(owner), about, 2)]
    pages = [
        ("eight entries", "all", 1, 0, 42, plain8),
        ("two entries of the largest size, no reasons", "all", 1, 0, 58, big2),
        ("the last page", "about", 1, 0, 0, last),
        ("refused, no permission", "about", 2, 1, 0, []),
    ]
    for i, (name, rq, verdict, reason, nxt, es) in enumerate(pages):
        r = parsed[rq]
        a = page(cid, r["hash"], r["rid"], verdict, reason, head, TIME + 100 + i, nxt, es, term1)
        padded = a + bytes(PAGE_ROOM - len(a))
        got = read_page(SEALED, padded, r, terms)
        assert got["next"] == nxt and len(got["entries"]) == len(es)
        jinfo = lbl("join packet") + cid + r["hash"]
        rnd = seq(0xC0 + i, 64)
        seal_in(REPLY[rq][0], padded, jinfo, rnd, os.path.join(out, "pg-%d.json" % i))
        plain["pages"].append({"name": name, "request": rq, "verdict": verdict, "reason": reason, "next cursor": nxt,
                               "time": TIME + 100 + i, "entries": [e.hex() for e in es], "page": a.hex(),
                               "page length": len(a), "join packet info": jinfo.hex(), "randomness": rnd.hex(),
                               "seal": "pg-%d" % i})
    # v87, requests: each plaintext read by the log reader with the holder key
    rr = []
    A = args["all"]
    def rq(case, pt, err, key=hp):
        must(lambda: read_request(pt, key), err)
        rr.append({"case": case, "plaintext": pt.hex(), "holder key": key.hex(), "error": err})
    base = lambda **k: request(HOLDER_SEED, cid, REPLY["all"][1], pks["all"], RID["all"], **{**A, **k})
    good = reqs["all"]
    rq("1,434 B", good[:-1], "Truncated")
    rq("a non-zero byte after the request", good + b"\x01", "Padding")
    rq("type 3 at the log reader", base(typ=3), "Value")
    rq("filter 3", base(filt=3, fkey=about), "Value")
    rq("a filter key with filter 0", base(fkey=about), "Value")
    rq("no filter key with filter 1", base(filt=1), "Value")
    rq("from above to", base(frm=t_to, to=t_from), "Value")
    rq("signed under the label request", base(label="request"), "Signature")
    rq("signed by another key under the holder's kid", request(OTHER_SEED, cid, REPLY["all"][1], pks["all"],
       RID["all"], kid_of=HOLDER_SEED, **A), "Signature")
    rq("a kid not the given key", request(OTHER_SEED, cid, REPLY["all"][1], pks["all"], RID["all"], **A), "Signer")
    rk = bytearray(pks["all"])
    rk[-32:] = bytes(32)
    rq("a reply key with an all-zero X25519 half", request(HOLDER_SEED, cid, REPLY["all"][1], bytes(rk), RID["all"], **A),
       "KeyAtIssue")
    rk = bytearray(pks["all"])
    rk[0:2] = b"\xff\x0f"
    rq("a reply key with an ML-KEM coefficient of 4,095", request(HOLDER_SEED, cid, REPLY["all"][1], bytes(rk),
       RID["all"], **A), "KeyAtIssue")
    # v87, pages: padded plaintexts against the "all" request (or "about" where named) and term key 1
    pr = []
    def pg(case, a, err, rqn="all", pad=None, length=SEALED):
        p = a + (pad if pad is not None else bytes(max(0, PAGE_ROOM - len(a))))
        must(lambda: read_page(length, p, parsed[rqn], terms), err)
        pr.append({"case": case, "request": rqn, "padded page": p.hex(), "sealed length": length, "error": err})
    R, Q = parsed["all"], parsed["about"]
    P = lambda es, **k: page(cid, k.pop("rh", R["hash"]), k.pop("rid", R["rid"]), k.pop("v", 1), k.pop("rs", 0), head,
                             TIME, k.pop("nxt", 42), es, k.pop("ts", term1), **k)
    pg("count 9", P(plain8, count=9), "Cap")
    pg("entries length 693", P(plain8, length=693), "Cap")
    pg("reason 161", P([entry(60, TIME, rid_of(60), 3, act, bytes(32), 0x0100, b"n", b"r" * 161)]), "Cap")
    pg("text 65", P([entry(60, TIME, rid_of(60), 3, act, bytes(32), 0x0100, b"n" * 65)]), "Cap")
    for k in (0, 16, 0x81):
        pg("kind %d" % k, P([entry(60, TIME, rid_of(60), k, act, pub(seq(0x21, 32)), 0)]), "Value")
    pg("seq not falling", P([plain8[1], plain8[0]]), "Order")
    pg("seq above the cursor", P([entry(41, t_to - 5, rid_of(41), 5, act, about, TIME)], rh=Q["hash"], rid=Q["rid"], nxt=0),
       "Order", rqn="about")
    pg("an entry outside the filter", P([entry(38, t_to - 20, rid_of(38), 5, act, pub(seq(0x21, 32)), TIME)], rh=Q["hash"], rid=Q["rid"], nxt=0), "Value", rqn="about")
    pg("an entry outside the time bounds", P([entry(30, t_to + 5, rid_of(30), 5, act, about, TIME)], rh=Q["hash"],
       rid=Q["rid"], nxt=0), "Value", rqn="about")
    pg("refused with entries", P(plain8[:1], v=2, rs=1, nxt=0), "Value")
    for r_ in (2, 3):
        pg("refused with reason %d" % r_, P([], v=2, rs=r_, nxt=0), "Value")
    pg("verdict 3", P([], v=3, nxt=0), "Value")
    pg("another request hash", P(plain8, rh=H(b"other")), "Value")
    pg("another request id", P(plain8, rid=seq(0x11, 16)), "Value")
    pg("signed by term key 2, a kid no term key held", P(plain8, ts=term2), "Signer")
    bad = bytearray(P(plain8))
    bad[-1] ^= 1
    pg("one signature bit flipped", bytes(bad), "Signature")
    g = P(plain8)
    pg("a non-zero byte in the padding", g, "Padding", pad=bytes(PAGE_ROOM - len(g) - 1) + b"\x01")
    pg("sealed page one byte short (2,047 B)", g, "Padding", length=SEALED - 1)
    pg("sealed page one byte long (2,049 B)", g, "Padding", length=SEALED + 1)
    plain["refused requests"], plain["refused pages"] = rr, pr
    json.dump(plain, open(os.path.join(out, "plain.json"), "w"), indent=1)

def seals(out, name):
    a = json.load(open(os.path.join(out, name + "-go.json")))
    b = json.load(open(os.path.join(out, name + "-ossl.json")))
    ca, cb = a["cases"][0], b["cases"][0]
    assert ca["enc"] == cb["enc"] and ca["ct"] == cb["ct"] and ca["ss"] == cb["ss"] and a["pk"] == b["pk"], \
        "go crypto/hpke and the openssl path differ: " + name
    return bytes.fromhex(ca["enc"]), bytes.fromhex(ca["ct"]), [a.get("version", a["impl"]), b["version"]]

def final(plain_p, out, dst):
    p = json.load(open(plain_p))
    gate = bytes.fromhex(p["gate bytes"])
    door_kid, day = bytes.fromhex(p["door key id"]), p["day"]
    paths = None
    for r in p["requests"]:
        enc, ct, paths = seals(out, "rq-" + r["name"])
        c = b"\x01" + door_kid + u32(day) + gate + enc + ct
        assert len(c) == CONTENT
        r.update({"enc": enc.hex(), "door content": c.hex(), "door content sha-256": H(c).hex()})
    for a in p["pages"]:
        enc, ct, paths = seals(out, a.pop("seal"))
        s = enc + ct
        assert len(s) == SEALED
        a.update({"sealed page": s.hex(), "sealed page sha-256": H(s).hex()})
    inputs = {k: v for k, v in p.items() if k not in ("requests", "pages", "refused requests", "refused pages")}
    src = ("script: python cryptography from the spec text (7.1a point 10: signatures, requests, entries, pages, "
           "the reader checks); seals by go crypto/hpke and the openssl 3.5 composed path, byte-equal. "
           "library built (adminlog.rs, ktk_log_request, ktk_log_open, ktk_log_page, ktk_log_page_open)")
    out_j = {
        "V85_log_page_requests": {"value": {"inputs": inputs, "requests": p["requests"], "paths": paths,
            "library": "built",
            "rule": "door request type 4 (7.1a point 10 a): version 1, type 4, cid, reply secret, reply key (1,216), "
                    "holder kid, request id, time, cursor, filter, filter key, from, to, Sign(holder, admin log "
                    "request, bytes 0 to 1,370); 1,435 B, zero-padded inside the seal to the room the gate leaves; "
                    "request hash = H(LBL(door request) || the 1,435 B); reply tag = first 16 B of "
                    "H(LBL(reply) || cid || reply secret)"}, "source": src},
        "V86_admin_log_pages": {"value": {"pages": p["pages"], "paths": paths, "library": "built",
            "rule": "admin log page (7.1a point 10 d): version 1, cid, request hash, request id, verdict, reason, head "
                    "(46), time, next cursor, count, entries length u16, entries (c), signer kid, Sign(term key, "
                    "admin log page, bytes 0 to 155 + L); zero-padded inside the seal to the request's reply key "
                    "under LBL(join packet) || cid || request hash so enc and ciphertext fill 2,048 B. No entry "
                    "carries a reason (7.1a point 10 f: reasons stay empty until a reason path is decided), so the "
                    "largest is 147 B (a setting with a 64 B name); the reader still caps a reason at 160 B (V87)"}, "source": src},
        "V87_log_route_refusals": {"value": {"requests": p["refused requests"], "pages": p["refused pages"],
            "library": "built",
            "rule": "requests: each plaintext (padding as given) read by the log reader with the holder key given; "
                    "pages: each padded page sealed to the named request's reply key under its join packet info "
                    "with any randomness, cut or grown to the sealed length, opened with the reply seed and checked "
                    "against that V85 request and term key 1. One fault per case; the check order is the core's "
                    "(adminlog.rs)"}, "source": "script: python cryptography from the spec text"},
    }
    json.dump(out_j, open(dst, "w"), indent=1)
    open(dst, "a").write("\n")
    print("ok", [r["door content sha-256"][:16] for r in p["requests"]], [a["sealed page sha-256"][:16] for a in p["pages"]],
          len(p["refused requests"]), len(p["refused pages"]))

if __name__ == "__main__":
    c = sys.argv[1]
    if c == "keys":
        keyrun(REPLY["all"][0], sys.argv[2])
        keyrun(REPLY["about"][0], sys.argv[3])
    elif c == "build":
        build(*sys.argv[2:9])
    else:
        final(*sys.argv[2:5])
