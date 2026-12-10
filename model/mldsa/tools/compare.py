# SPDX-License-Identifier: AGPL-3.0-only
# compares the ml-dsa-65 public keys of every path; writes mldsa-cross.json with the agreed keys.
# usage: compare.py seeds.json out-a.json out-b.json ... cross.json
import hashlib, json, sys
seeds = json.load(open(sys.argv[1]))
outs = [json.load(open(p)) for p in sys.argv[2:-1]]
keys = []
ok = True
for i, r in enumerate(seeds["seeds"]):
    pks = {o["impl"]: o["keys"][i]["pk"] for o in outs}
    assert all(o["keys"][i]["k"] == r["k"] for o in outs)
    same = len(set(pks.values())) == 1
    ok &= same
    pk = next(iter(pks.values()))
    keys.append({"k": r["k"], "q_k": r["q_k"], "pk": pk, "sha256(pk)": hashlib.sha256(bytes.fromhex(pk)).hexdigest(),
                 "agree": same})
res = {"ok": ok, "paths": [o["impl"] + ": " + o["version"] for o in outs], "keys": keys}
json.dump(res, open(sys.argv[-1], "w"), indent=1)
print('"ok":', ok, len(keys))
