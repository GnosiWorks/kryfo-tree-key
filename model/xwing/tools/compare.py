# SPDX-License-Identifier: AGPL-3.0-only
# compares the x-wing outputs: public key, enc, kem shared secret, ciphertext per case; low-order refusals;
# cross opening of every random seal. writes the summary json given as the last argument.
import json, sys, hashlib
outs = [json.load(open(p)) for p in sys.argv[1:-1]]
rep = {"impls": {o["impl"]: o["version"] for o in outs}, "pk_sha256": {}, "cases": {}, "low_order": {}, "opened": {}, "ok": True}
for o in outs:
    rep["pk_sha256"][o["impl"]] = hashlib.sha256(bytes.fromhex(o["pk"])).hexdigest()
if len(set(rep["pk_sha256"].values())) != 1:
    rep["ok"] = False
for i, c in enumerate(outs[0]["cases"]):
    row = {}
    for f in ("enc", "ss", "ct", "key", "nonce"):
        vals = {o["impl"]: o["cases"][i].get(f) for o in outs if o["cases"][i].get(f)}
        same = len(set(vals.values())) == 1
        row[f] = {"equal": same, "by": sorted(vals), "value": next(iter(vals.values())) if f != "enc" else hashlib.sha256(bytes.fromhex(next(iter(vals.values())))).hexdigest()}
        rep["ok"] &= same
    rep["cases"][c["name"]] = row
for o in outs:
    lo = o["low_order"]
    rep["low_order"][o["impl"]] = {"refused": sum(x["refused"] for x in lo), "of": len(lo),
                                   "errors": sorted(set(x["err"][:80] for x in lo))}
    if "plain_XWing_refused" in lo[0]:
        rep["low_order"]["rust-hpke plain XWing"] = {"refused": sum(x["plain_XWing_refused"] for x in lo), "of": len(lo)}
    rep["ok"] &= all(x["refused"] for x in lo)
    if o.get("opened"):
        rep["opened"][o["impl"]] = {"ok": sum(x["ok"] for x in o["opened"]), "of": len(o["opened"])}
        rep["ok"] &= all(x["ok"] for x in o["opened"])
json.dump(rep, open(sys.argv[-1], "w"), indent=1)
print(json.dumps(rep, indent=1)[:6000])
