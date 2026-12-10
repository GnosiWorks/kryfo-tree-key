# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v72 to v74: the moderator route (7.1a), written from the spec text. a moderator's signed request (7.1)
# goes to the keeper as door request type 3, sealed to the door key of the day like a join (2.3, 10.1); the keeper
# answers applied or refused (209 b, "moderator answer" under the term key), sealed to the try's reply key under
# the join packet info and padded so enc and ciphertext fill 2,048 b.
# usage: modroute.py keys ka.json kb.json
#        modroute.py build ../vectors-0.2.json ../vectors-0.4.json ka-go.json ka-ossl.json kb-go.json kb-ossl.json outdir
#        modroute.py final outdir/plain.json outdir modroute.json
import hashlib, json, os, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def H(b): return hashlib.sha256(b).digest()
def seq(a, n): return bytes((a + i) & 0xff for i in range(n))
def kid(pub): return H(lbl("key id") + pub)[:8]
def u8(x): return bytes([x])
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)
def pos(r, t, s): return u16(r) + u32(t) + u64(s)
def pub(seed): return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
def sign(seed, name, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(lbl(name) + msg)

SUITE = {"mode": 0, "kem": 0x647a, "kdf": 1, "aead": 2}
DOOR_SEED = seq(0x00, 32)  # V18: the door key of V23a, today's
MOD_SEED = seq(0xB1, 32)   # the moderator's role key
REPLY = {"timeout": (seq(0x30, 32), seq(0x50, 32)), "ban": (seq(0x70, 32), seq(0x90, 32))}  # reply seed, secret
CONTENT, GATE_WORK, ENC, TAG = 3584, 17, 1120, 16
ROOM_WORK = CONTENT - 14 - GATE_WORK - ENC - TAG
FIXED, REQ_MIN, REQ_MAX, PLAIN_CAP = 1284, 179, 796, 2080
ANSWER, SEALED = 209, 2048
ANSWER_ROOM = SEALED - ENC - TAG
TIME = 1795000800

def keyrun(seed, path):
    json.dump({"suite": SUITE, "seed": seed.hex(), "plaintext": "00",
               "cases": [{"name": "key", "info": "", "randomness": seq(0x10, 64).hex()}],
               "x25519_low_order_u": []}, open(path, "w"), indent=1)

def pk_of(a, b):
    x, y = json.load(open(a))["pk"], json.load(open(b))["pk"]
    assert x == y and len(x) == 2432, "the two paths give two public keys"
    return bytes.fromhex(x)

def request(seed, action, cid, made_at, time, rid, body):
    """7.1: version, action, cid, made at (46), signer kid, time, request id, body length, body, signature"""
    b = u8(1) + u8(action) + cid + made_at + kid(pub(seed)) + u64(time) + rid + u16(len(body)) + body
    return b + sign(seed, "request", b)

def heads(tag, n):
    return sorted(H(tag + u32(i)) for i in range(n))

def ban(n, delete_all=1): return u8(delete_all) + u8(n) + b"".join(heads(b"line head", n))
def keys_list(n): return u8(n) + b"".join(sorted(pub(H(b"member" + u32(i))) for i in range(n)))

def mod_plain(cid, secret, reply_pk, req, typ=3):
    """door request type 3: version, type, cid, reply secret, reply key (1,216), request length, request"""
    return u8(1) + u8(typ) + cid + secret + reply_pk + u16(len(req)) + req

def answer(cid, rhash, rid, verdict, reason, head, time, term_seed):
    b = u8(1) + cid + rhash + rid + u8(verdict) + u8(reason) + head + u64(time) + kid(pub(term_seed))
    assert len(b) == 145
    return b + sign(term_seed, "moderator answer", b)

def seal_in(seed, pt, info, rnd, path):
    json.dump({"suite": SUITE, "seed": seed.hex(), "plaintext": pt.hex(),
               "cases": [{"name": "seal", "info": info.hex(), "randomness": rnd.hex()}],
               "x25519_low_order_u": []}, open(path, "w"), indent=1)

def build(v2p, v4p, ka_go, ka_ossl, kb_go, kb_ossl, out):
    v2, v4 = json.load(open(v2p)), json.load(open(v4p))
    keys = v2["keys"]["value"]
    cid = bytes.fromhex(v2["genesis"]["value"]["cid"])
    term1, term2 = bytes.fromhex(keys["term key 1 seed"]), bytes.fromhex(keys["term key 2 seed"])
    start = pos(0, 1, 0) + bytes.fromhex(v2["owner_term_start"]["value"]["entry id"])
    entry = pos(0, 1, 2) + bytes.fromhex(v2["requests_entry"]["value"]["entry id"])
    assert bytes.fromhex(v2["requests_entry"]["value"]["header"])[35:49] == pos(0, 1, 2)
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
    pks = {"timeout": pk_of(ka_go, ka_ossl), "ban": pk_of(kb_go, kb_ossl)}
    target = pub(seq(0xD1, 32))
    reqs = {
        "timeout": request(MOD_SEED, 5, cid, start, TIME, seq(0x10, 16), target + u64(TIME + 3600)),
        "ban": request(MOD_SEED, 4, cid, start, TIME + 60, seq(0x20, 16), ban(19)),
    }
    assert len(reqs["timeout"]) == 218 and len(reqs["ban"]) == 788
    gate = b"\x01" + bytes(16) + b"\x00"
    plain = {"cid": cid.hex(), "door key id": door_kid.hex(), "day": day, "door seed (V18)": DOOR_SEED.hex(),
             "door public key sha-256": H(door_pk).hex(), "door info": door_info.hex(),
             "moderator seed": MOD_SEED.hex(), "moderator key": pub(MOD_SEED).hex(),
             "moderator kid": kid(pub(MOD_SEED)).hex(), "timeout target": target.hex(),
             "term key 1 seed (V5)": term1.hex(), "term key 1": pub(term1).hex(),
             "made at (the V5 owner term start)": start.hex(), "gate bytes": gate.hex(),
             "room inside the seal (work gate)": ROOM_WORK, "requests": [], "answers": []}
    for i, name in enumerate(["timeout", "ban"]):
        rs, sec = REPLY[name]
        req = reqs[name]
        pt = mod_plain(cid, sec, pks[name], req)
        assert len(pt) == FIXED + len(req) <= PLAIN_CAP
        rnd = seq(0xA0 + i, 64)
        seal_in(DOOR_SEED, pt + bytes(ROOM_WORK - len(pt)), door_info, rnd, os.path.join(out, "rq-%s.json" % name))
        plain["requests"].append({
            "name": name, "reply seed": rs.hex(), "reply secret": sec.hex(), "reply key": pks[name].hex(),
            "reply tag": H(lbl("reply") + cid + sec)[:16].hex(), "request": req.hex(), "request length": len(req),
            "plaintext": pt.hex(), "plaintext length": len(pt), "request hash": H(lbl("door request") + pt).hex(),
            "randomness": rnd.hex()})
    t = plain["requests"][0]
    rhash, rid = bytes.fromhex(t["request hash"]), seq(0x10, 16)
    jinfo = lbl("join packet") + cid + rhash
    for i, (name, verdict, reason, time) in enumerate([("applied", 1, 0, TIME + 100), ("refused", 2, 2, TIME + 101)]):
        a = answer(cid, rhash, rid, verdict, reason, entry, time, term1)
        assert len(a) == ANSWER
        rnd = seq(0xC0 + i, 64)
        seal_in(REPLY["timeout"][0], a + bytes(ANSWER_ROOM - len(a)), jinfo, rnd, os.path.join(out, "an-%s.json" % name))
        plain["answers"].append({"name": name, "verdict": verdict, "reason": reason, "head": entry.hex(),
                                 "time": time, "answer": a.hex(), "join packet info": jinfo.hex(),
                                 "randomness": rnd.hex()})
    # refusals: request side (plaintexts without padding, read by the type 3 parser)
    sec, pk = REPLY["timeout"][1], pks["timeout"]
    r_refused = []
    def rq(case, req, err, typ=3, length=None):
        pt = mod_plain(cid, sec, pk, req, typ)
        if length is not None:
            pt = pt[:FIXED - 2] + u16(length) + req
        r_refused.append({"case": case, "plaintext": pt.hex(), "error": err})
    for act, body, nm in [(4, ban(20), "a ban of 20 line heads"), (10, ban(20)[1:], "a lift of 20 line heads"),
                          (6, keys_list(20), "a remove of 20 pseudonym keys")]:
        q = request(MOD_SEED, act, cid, start, TIME, seq(0x40, 16), body)
        assert len(q) > REQ_MAX
        rq(nm + " (%d B)" % len(q), q, "Cap")
    for act, body, nm in [(4, ban(19), "a ban of 19"), (10, ban(19)[1:], "a lift of 19"), (6, keys_list(19), "a remove of 19")]:
        assert len(request(MOD_SEED, act, cid, start, TIME, seq(0x40, 16), body)) <= REQ_MAX, nm
    leave = request(MOD_SEED, 9, cid, start, TIME, seq(0x41, 16), b"")
    assert len(leave) == 178
    rq("request length 178 (a leave), under 179", leave, "Value")
    rq("a byte after the request inside its length", reqs["timeout"] + b"\x00", "Trailing",
       length=len(reqs["timeout"]) + 1)
    rq("door request type 4", reqs["timeout"], "Value", typ=4)
    # answer side: answer plaintexts padded inside the seal, sealed to the timeout try's reply key by the reader
    a_refused = []
    def an(case, a, err, pad=None, length=SEALED):
        p = a + (pad if pad is not None else bytes(ANSWER_ROOM - len(a)))
        a_refused.append({"case": case, "padded answer": p.hex(), "sealed length": length, "error": err})
    an("another request hash", answer(cid, H(b"other"), rid, 1, 0, entry, TIME, term1), "Value")
    an("another request id", answer(cid, rhash, seq(0x11, 16), 1, 0, entry, TIME, term1), "Value")
    for v, r_, nm in [(0, 0, "verdict 0"), (3, 0, "verdict 3"), (1, 1, "applied with reason 1"),
                      (2, 0, "refused with reason 0"), (2, 6, "refused with reason 6")]:
        an(nm, answer(cid, rhash, rid, v, r_, entry, TIME, term1), "Value")
    an("signed by term key 2, checked with term key 1", answer(cid, rhash, rid, 1, 0, entry, TIME, term2), "Signer")
    bad = bytearray(answer(cid, rhash, rid, 1, 0, entry, TIME, term1))
    bad[-1] ^= 1
    an("one signature bit flipped", bytes(bad), "Signature")
    good = answer(cid, rhash, rid, 1, 0, entry, TIME, term1)
    an("a non-zero byte in the padding", good, "Padding", pad=bytes(ANSWER_ROOM - ANSWER - 1) + b"\x01")
    an("sealed answer one byte short (2,047 B)", good, "Padding", length=SEALED - 1)
    an("sealed answer one byte long (2,049 B)", good, "Padding", length=SEALED + 1)
    plain["refused requests"], plain["refused answers"] = r_refused, a_refused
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
    for a in p["answers"]:
        enc, ct, paths = seals(out, "an-" + a["name"])
        s = enc + ct
        assert len(s) == SEALED
        a.update({"sealed answer": s.hex(), "sealed answer sha-256": H(s).hex()})
    inputs = {k: v for k, v in p.items() if k not in ("requests", "answers", "refused requests", "refused answers")}
    src = ("script: python cryptography from the spec text (ed25519 signatures, the plaintexts, the answers); seals "
           "by go crypto/hpke and the openssl 3.5 composed path, byte-equal")
    out_j = {
        "V72_moderator_requests": {"value": {"inputs": inputs, "requests": p["requests"], "paths": paths, "ok": True,
            "rule": "door request type 3 (7.1a): version 1, type 3, cid, reply secret, reply key (1,216), request length "
                    "u16 (179 to 796), the request (7.1); zero-padded inside the seal to the room the gate leaves; "
                    "request hash = H(LBL(door request) || plaintext without padding); reply tag = first 16 B of "
                    "H(LBL(reply) || cid || reply secret)"}, "source": src},
        "V73_moderator_answers": {"value": {"request": "timeout", "answers": p["answers"], "paths": paths, "ok": True,
            "rule": "moderator answer (209 B): version 1, cid, request hash, request id, verdict (1 applied, 2 refused), "
                    "reason, head (46), time u64, signer kid, Sign(term key, moderator answer, bytes 0 to 144); "
                    "zero-padded inside the seal to the timeout try's reply key under LBL(join packet) || cid || "
                    "request hash so enc and ciphertext fill 2,048 B"}, "source": src},
        "V74_moderator_route_refusals": {"value": {"requests": p["refused requests"], "answers": p["refused answers"],
            "rule": "requests: each plaintext (no padding) read as door request type 3; answers: each padded answer "
                    "sealed to the timeout try's reply key under its join packet info with any randomness, cut or "
                    "grown to the sealed length, opened with the reply seed and checked against the V72 timeout "
                    "request and term key 1"}, "source": "script: python cryptography from the spec text"},
    }
    json.dump(out_j, open(dst, "w"), indent=1)
    print("ok", [r["door content sha-256"][:16] for r in p["requests"]], [a["sealed answer sha-256"][:16] for a in p["answers"]])

if __name__ == "__main__":
    c = sys.argv[1]
    if c == "keys":
        keyrun(REPLY["timeout"][0], sys.argv[2])
        keyrun(REPLY["ban"][0], sys.argv[3])
    elif c == "build":
        build(*sys.argv[2:9])
    else:
        final(*sys.argv[2:5])
