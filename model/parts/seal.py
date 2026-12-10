# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v21b (c): the join packet seal from both paths, compared, then written into the parts vectors.
# usage: seal.py parts.json seal-in.json seal-go.json seal-ossl.json out.json
import hashlib, json, sys

out, sin, go, ossl = (json.load(open(p)) for p in sys.argv[1:5])
a, b = go["cases"][0], ossl["cases"][0]
assert go["pk"] == ossl["pk"], "the two paths give two public keys"
assert (a["enc"], a["ct"], a["ss"]) == (b["enc"], b["ct"], b["ss"]), "the two seals differ"
jp = out["V21b_join_packet"]["value"]
req = bytes.fromhex(jp["join request (V21b (a) fields, this cid)"])
assert req[162:1378].hex() == go["pk"], "the request names another x-wing key"
wire = bytes.fromhex(a["enc"]) + bytes.fromhex(a["ct"])
assert len(bytes.fromhex(a["enc"])) == 1120 and len(wire) % 256 == 0
jp.update({"info": sin["cases"][0]["info"], "enc": a["enc"], "ciphertext": a["ct"], "kem shared secret": a["ss"],
           "hpke key": b["key"], "base nonce": b["nonce"], "sealed length": len(wire),
           "sealed sha-256": hashlib.sha256(wire).hexdigest(), "paths": [go["version"], ossl["version"]]})
out["V21b_join_packet"]["source"] = "script: python cryptography (signatures), tree/tree.py (keys); seal: " + \
    "go crypto/hpke and openssl composed, byte-equal"
json.dump(out, open(sys.argv[5], "w"), indent=1)
print("ok", len(wire))
