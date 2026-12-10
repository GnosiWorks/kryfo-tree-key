# SPDX-License-Identifier: AGPL-3.0-only
# x-wing in hpke base mode built from openssl 3.5 (ml-kem-768 and x25519 in libcrypto, through the cli),
# hashlib (shake256, sha3-256), hmac (hkdf) and cryptography (aes-256-gcm). independent of go and rustcrypto.
# usage: openssl_path.py inputs.json out.json [foreign.json] ; works in a temp dir given by $XW_TMP
import hashlib, hmac, json, os, subprocess, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TMP = os.environ["XW_TMP"]
LABEL = b"\\.//^\\"
assert LABEL == bytes([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c])

def f(n):
    return os.path.join(TMP, n)

def run(*a):
    r = subprocess.run(["openssl", *a], capture_output=True)
    return r.returncode, r.stderr.decode(errors="replace").strip()

def rd(n):
    return open(f(n), "rb").read()

def wr(n, b):
    open(f(n), "wb").write(b)

def x_priv(sk, name):
    wr(name, bytes.fromhex("302e020100300506032b656e04220420") + sk)

def x_pub_raw(name):
    c, e = run("pkey", "-in", f(name), "-inform", "DER", "-pubout", "-outform", "DER", "-out", f(name + ".pub"))
    assert c == 0, e
    return rd(name + ".pub")[-32:]

def x_dh(priv_name, peer_raw):
    wr("peer.der", bytes.fromhex("302a300506032b656e032100") + peer_raw)
    if os.path.exists(f("dh.bin")):
        os.remove(f("dh.bin"))
    c, e = run("pkeyutl", "-derive", "-inkey", f(priv_name), "-keyform", "DER", "-peerkey", f("peer.der"),
               "-peerform", "DER", "-out", f("dh.bin"))
    return (rd("dh.bin"), "") if c == 0 else (None, e.splitlines()[-1] if e else "error %d" % c)

def keygen(seed):
    x = hashlib.shake_256(seed).digest(96)
    c, e = run("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + x[:64].hex(), "-out", f("m.pem"))
    assert c == 0, e
    c, e = run("pkey", "-in", f("m.pem"), "-pubout", "-outform", "DER", "-out", f("m.pub"))
    assert c == 0, e
    pk_m = rd("m.pub")[-1184:]
    x_priv(x[64:], "x.der")
    pk_x = x_pub_raw("x.der")
    return pk_m, pk_x

def encap(pk_m, pk_x, rnd):
    wr("mpub.der", rd("m.pub"))
    c, e = run("pkeyutl", "-encap", "-pubin", "-inkey", f("mpub.der"), "-keyform", "DER",
               "-pkeyopt", "hexikme:" + rnd[:32].hex(), "-out", f("ct.bin"), "-secret", f("ss.bin"))
    assert c == 0, e
    ct_m, ss_m = rd("ct.bin"), rd("ss.bin")
    x_priv(rnd[32:], "e.der")
    ct_x = x_pub_raw("e.der")
    ss_x, err = x_dh("e.der", pk_x)
    assert ss_x is not None, err
    return ct_m + ct_x, hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + LABEL).digest()

def decap(enc, pk_x):
    if len(enc) != 1120:
        return None, "bad enc length"
    wr("dct.bin", enc[:1088])
    c, e = run("pkeyutl", "-decap", "-inkey", f("m.pem"), "-in", f("dct.bin"), "-secret", f("dss.bin"))
    if c != 0:
        return None, e
    ss_x, err = x_dh("x.der", enc[1088:])
    if ss_x is None:
        return None, "openssl x25519 derive: " + err
    if ss_x == bytes(32):
        return None, "all-zero x25519 output (refused by this harness, openssl returned it)"
    return hashlib.sha3_256(rd("dss.bin") + ss_x + enc[1088:] + pk_x + LABEL).digest(), ""

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]

SUITE = b"HPKE" + (0x647a).to_bytes(2, "big") + (1).to_bytes(2, "big") + (2).to_bytes(2, "big")

def lx(salt, label, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + SUITE + label + ikm)

def lexp(prk, label, info, n):
    return hkdf_expand(prk, n.to_bytes(2, "big") + b"HPKE-v1" + SUITE + label + info, n)

def schedule(ss, info):
    ksc = b"\x00" + lx(b"", b"psk_id_hash", b"") + lx(b"", b"info_hash", info)
    secret = lx(ss, b"secret", b"")
    return lexp(secret, b"key", ksc, 32), lexp(secret, b"base_nonce", ksc, 12)

def main():
    inp = json.load(open(sys.argv[1]))
    seed = bytes.fromhex(inp["seed"])
    pt = bytes.fromhex(inp["plaintext"])
    pk_m, pk_x = keygen(seed)
    r = {"impl": "openssl", "pk": (pk_m + pk_x).hex(), "cases": [], "low_order": [], "random_seals": [],
         "opened": []}
    v = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    r["version"] = v + "; python " + sys.version.split()[0] + " hashlib/hmac; cryptography (aes-gcm)"
    first_enc = None
    for c in inp["cases"]:
        info, rnd = bytes.fromhex(c["info"]), bytes.fromhex(c["randomness"])
        enc, ss = encap(pk_m, pk_x, rnd)
        key, nonce = schedule(ss, info)
        ct = AESGCM(key).encrypt(nonce, pt, b"")
        ss2, err = decap(enc, pk_x)
        assert ss2 == ss, err
        k2, n2 = schedule(ss2, info)
        assert AESGCM(k2).decrypt(n2, ct, b"") == pt
        first_enc = first_enc or enc
        r["cases"].append({"name": c["name"], "enc": enc.hex(), "ss": ss.hex(), "key": key.hex(),
                           "nonce": nonce.hex(), "ct": ct.hex()})
        enc_r, ss_r = encap(pk_m, pk_x, os.urandom(64))
        kr, nr = schedule(ss_r, info)
        r["random_seals"].append({"name": c["name"], "enc": enc_r.hex(), "ct": AESGCM(kr).encrypt(nr, pt, b"").hex()})
    for u in inp["x25519_low_order_u"]:
        ss, err = decap(first_enc[:1088] + bytes.fromhex(u), pk_x)
        r["low_order"].append({"u": u, "refused": ss is None, "err": err})
    if len(sys.argv) > 3:
        infos = {c["name"]: bytes.fromhex(c["info"]) for c in inp["cases"]}
        for s in json.load(open(sys.argv[3])):
            ss, err = decap(bytes.fromhex(s["enc"]), pk_x)
            ok = False
            if ss is not None:
                k, n = schedule(ss, infos[s["name"]])
                try:
                    ok = AESGCM(k).decrypt(n, bytes.fromhex(s["ct"]), b"") == pt
                except Exception as e:
                    err = str(e)
            r["opened"].append({"from": s["from"], "name": s["name"], "ok": ok, "err": err})
    json.dump(r, open(sys.argv[2], "w"), indent=1)

main()
