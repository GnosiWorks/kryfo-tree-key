# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v21: the rebuild seal item from the cross-checked seal. usage: item.py plain.json out-a.json out-b.json v21.json
import hashlib, json, struct, sys
p = json.load(open(sys.argv[1]))
a, b = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
ca, cb = a["cases"][0], b["cases"][0]
ok = a["pk"] == b["pk"] and ca["enc"] == cb["enc"] and ca["ct"] == cb["ct"] and ca["ss"] == cb["ss"]
item = struct.pack(">I", p["leaf"]) + bytes.fromhex(ca["enc"]) + bytes.fromhex(ca["ct"])
assert len(item) == 1466
json.dump(dict(p, **{"ok": ok, "paths": [a.get("version", a["impl"]), b["impl"] + " 3.5.5 composed path"],
                     "member rebuild public key sha256": hashlib.sha256(bytes.fromhex(a["pk"])).hexdigest(),
                     "kem shared secret": ca["ss"], "hpke key": cb["key"], "base nonce": cb["nonce"],
                     "item (leaf u32 || enc || ct)": item.hex(), "item length": len(item),
                     "item sha256": hashlib.sha256(item).hexdigest()}), open(sys.argv[4], "w"), indent=1)
print(ok, hashlib.sha256(item).hexdigest(), ca["ss"])
