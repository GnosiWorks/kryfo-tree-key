# SPDX-License-Identifier: AGPL-3.0-only
# per column, which vectors disagree with the 2.1 rule (own curve code), grouped by cctv flag set
import json, sys, collections
inp = json.load(open(sys.argv[1]))
outs = [json.load(open(p)) for p in sys.argv[2:-1]]
exp = {v["id"]: v for v in inp["vectors"]}
rep = {"versions": {o["impl"]: o["version"] for o in outs}, "columns": {}, "keys": {}}
for o in outs:
    for col in [k for k in o["vectors"][0] if k != "id"]:
        acc, dis = 0, collections.Counter()
        ex = []
        for r in o["vectors"]:
            e = exp[r["id"]]
            acc += r[col]
            if r[col] != e["rule_2_1"]:
                dis[("accepts" if r[col] else "refuses") + " " + ",".join(sorted(e["flags"])) if e["flags"] else r["id"]] += 1
                if len(ex) < 3:
                    ex.append(r["id"])
        rep["columns"][col] = {"accepted": acc, "of": len(o["vectors"]), "disagree_with_2_1": sum(dis.values()),
                               "by_flags": dict(dis), "examples": ex}
    for k in o.get("keys", []):
        rep["keys"].setdefault(k["id"], {}).update({a: b for a, b in k.items() if a != "id"})
rep["rule_2_1_accepted"] = sum(v["rule_2_1"] for v in inp["vectors"])
json.dump(rep, open(sys.argv[-1], "w"), indent=1)
print(json.dumps(rep["columns"], indent=1))
kk = rep["keys"]; print(len(kk), "extra keys;", {c: sum(1 for v in kk.values() if v.get(c)) for c in next(iter(kk.values()))})
