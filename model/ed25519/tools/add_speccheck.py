# SPDX-License-Identifier: AGPL-3.0-only
# appends the 12 ed25519-speccheck vectors ("taming the many eddsas" companion) to ed-inputs.json
import json, sys
exec(open(sys.argv[3]).read().split("cctv = json.load")[0])
d = json.load(open(sys.argv[1]))
d["vectors"] = [v for v in d["vectors"] if not v["id"].startswith("speccheck")]
for i, c in enumerate(json.load(open(sys.argv[2]))):
    pub, sig, msg = bytes.fromhex(c["pub_key"]), bytes.fromhex(c["signature"]), bytes.fromhex(c["message"])
    ok, why = ktk_verify(pub, msg, sig)
    try:
        cof = cofactored(pub, msg, sig) and int.from_bytes(sig[32:], "little") < L
    except Exception:
        cof = False
    d["vectors"].append({"id": "speccheck %d" % i, "key": c["pub_key"], "sig": c["signature"], "msg": c["message"],
                         "flags": [], "rule_2_1": ok, "rule_2_1_reason": why, "cofactored": cof})
    print(i, ok, why, cof)
json.dump(d, open(sys.argv[1], "w"), indent=1)
