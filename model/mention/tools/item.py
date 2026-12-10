# SPDX-License-Identifier: AGPL-3.0-only
# Kryfo Tree Key spec 0.2, v32 seal: the 1,280 b mention wrap content from the cross-checked seal.
# usage: item.py plain.json out-a.json out-b.json v32seal.json
import hashlib, json, struct, sys
p = json.load(open(sys.argv[1]))
a, b = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
ca, cb = a["cases"][0], b["cases"][0]
ok = a["pk"] == b["pk"] and ca["enc"] == cb["enc"] and ca["ct"] == cb["ct"] and ca["ss"] == cb["ss"]
w = b"\x01" + bytes.fromhex(p["address"]) + struct.pack(">I", p["day"]) + bytes.fromhex(ca["enc"]) + bytes.fromhex(ca["ct"])
assert len(w) == 1280
json.dump(dict(p, **{"ok": ok, "paths": [a.get("version", a["impl"]), b["impl"] + " 3.5.5 composed path"],
                     "kem shared secret": ca["ss"], "hpke key": cb["key"], "base nonce": cb["nonce"],
                     "wrap content": w.hex(), "wrap length": len(w), "wrap sha256": hashlib.sha256(w).hexdigest()}),
          open(sys.argv[4], "w"), indent=1)
print(ok, hashlib.sha256(w).hexdigest(), ca["ss"])
