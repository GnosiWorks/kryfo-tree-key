# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 ed25519 cross-check inputs: cctv set, the V14 cases, and non-canonical y >= p keys of points that
# are not small order. expected answers from the 2.1 rule in the same own curve code as model/vectors.py.
import hashlib, json, sys
# ed25519 curve code
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)  # sqrt(-1)


def inv(x): return pow(x, P - 2, P)


def xrecover(y):
    xx = (y * y - 1) * inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * I % P
    if (x * x - xx) % P != 0:
        return None
    return x


def add(p1, p2):
    (x1, y1), (x2, y2) = p1, p2
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * inv(1 + t) % P
    y3 = (y1 * y2 + x1 * x2) * inv(1 - t) % P
    return (x3, y3)


ID = (0, 1)


def mul(k, pt):
    r, q = ID, pt
    while k > 0:
        if k & 1:
            r = add(r, q)
        q = add(q, q)
        k >>= 1
    return r


By = 4 * inv(5) % P
Bx = xrecover(By)
if Bx & 1:
    Bx = P - Bx
BASE = (Bx, By)


def enc(pt):
    x, y = pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def dec_raw(b):
    # returns (point, canonical) or (None, False); rfc 8032 5.1.3 plus the y < p check
    v = int.from_bytes(b, "little")
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    canonical = y < P
    y %= P
    x = xrecover(y)
    if x is None:
        return None, False
    if x == 0 and sign == 1:
        return (0, y), False
    if (x & 1) != sign:
        x = P - x
    return (x, y), canonical


def small_order(pt):
    return mul(8, pt) == ID


def ktk_verify(pub, msg, sig):
    # the 2.1 rule: canonical A and R, neither small order, S < L, cofactorless equation
    A, ca = dec_raw(pub)
    R, cr = dec_raw(sig[:32])
    if A is None or R is None or not ca or not cr:
        return False, "non-canonical or not a point"
    if small_order(A) or small_order(R):
        return False, "small order"
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False, "S not below L"
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    ok = mul(S, BASE) == add(R, mul(k, A))
    return ok, "equation" if ok else "equation fails"


def cofactored(pub, msg, sig):
    A, _ = dec_raw(pub)
    R, _ = dec_raw(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    return mul(8, mul(S, BASE)) == mul(8, add(R, mul(k, A)))



cctv = json.load(open(sys.argv[1]))
v02 = json.load(open(sys.argv[2]))
vec = []
for v in cctv:
    vec.append({"id": "cctv %d" % v["number"], "key": v["key"], "sig": v["sig"], "msg": v["msg"].encode().hex(),
                "flags": v["flags"] or []})
def V(name):
    x = v02[name]
    return x.get("value", x)
s = V("ed25519_S_plus_L")
vec.append({"id": "V14 S+L", "key": s["pub"], "sig": s["sig"], "msg": s["msg"], "flags": ["S_not_canonical"]})
m = V("ed25519_mixed_order_A")
for k, c in m["cases"].items():
    vec.append({"id": "V14 mixed-order A, " + k, "key": m["pub"], "sig": c["sig"], "msg": c["msg"],
                "flags": ["low_order_component_A"] + (["low_order_residue"] if k != "k mod 8 = 0" else [])})
# non-canonical encodings (y + p) of points that are on the curve and not small order: y in 2..18
extra_keys = []
for y in range(2, 19):
    x = xrecover(y)
    if x is None:
        continue
    for sign in (0, 1):
        pt = (x if (x & 1) == sign else P - x, y)
        if small_order(pt):
            continue
        prime = mul(L, pt) == ID
        nc = ((y + P) | (sign << 255)).to_bytes(32, "little")
        extra_keys.append({"id": "noncanonical A y=%d+p sign %d (%s)" % (y, sign, "prime order" if prime else "mixed order"),
                           "key": nc.hex(), "canonical": enc(pt).hex()})
for v in vec:
    pub, sig, msg = bytes.fromhex(v["key"]), bytes.fromhex(v["sig"]), bytes.fromhex(v["msg"])
    ok, why = ktk_verify(pub, msg, sig)
    v["rule_2_1"] = ok
    v["rule_2_1_reason"] = why
    try:
        v["cofactored"] = cofactored(pub, msg, sig) and int.from_bytes(sig[32:], "little") < L
    except Exception:
        v["cofactored"] = False
json.dump({"vectors": vec, "keys": extra_keys}, open(sys.argv[3], "w"), indent=1)
print(len(vec), "vectors", len(extra_keys), "extra keys", sum(v["rule_2_1"] for v in vec), "accepted by 2.1")
