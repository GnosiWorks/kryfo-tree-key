# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 x-wing cross-check inputs: one key seed, the three per-use infos of spec 2.3, fixed randomness,
# plus every x25519 low-order u encoding for the non-contributory test.
import json, sys

def lbl(x):
    return b"ktk/1 " + x.encode() + b"\x00"

def seq(a, n):
    return bytes((a + i) & 0xff for i in range(n))

def u32(n):
    return n.to_bytes(4, "big")

CID = bytes.fromhex("5a7d07efd22b5f7e5b950dd851f961be2269d21099bc1337a0158e34b25dd624")  # fixed test cid (the V5 cid)
P = 2**255 - 19
pt = b"ktk/1 test plaintext"
cases = [
    # the earlier V18 case, kept so its published hex stays checkable
    {"name": "v18", "info": b"ktk/1 join packet\x00" + b"\x11" * 32 + b"\x22" * 32, "rnd": seq(0x20, 64)},
    {"name": "door", "info": lbl("door") + CID + seq(0x01, 8) + u32(20000), "rnd": seq(0x60, 64)},
    {"name": "join packet", "info": lbl("join packet") + CID + seq(0x40, 32), "rnd": seq(0xa0, 64)},
    {"name": "rebuild key", "info": lbl("rebuild") + CID + seq(0x60, 32) + u32(7), "rnd": seq(0xe0, 64)},
]
# x25519 points of small order (u = 0, 1, p-1 and the two order-8 u), their encodings above p, and all
# of those with bit 255 set (x25519 ignores that bit)
o8 = [325606250916557431795983626356110631294008115727848805560023387167927233504,
      39382357235489614581723060781553021112529911719440698176882885853963445705823]
vals = [0, 1, P - 1] + o8 + [P, P + 1]
low = []
for v in vals:
    for hi in (0, 1):
        b = bytearray(v.to_bytes(32, "little"))
        b[31] |= hi << 7
        low.append(bytes(b).hex())
out = {
    "suite": {"mode": 0, "kem": 0x647a, "kdf": 1, "aead": 2},
    "seed": seq(0x00, 32).hex(),
    "plaintext": pt.hex(),
    "cases": [{"name": c["name"], "info": c["info"].hex(), "randomness": c["rnd"].hex()} for c in cases],
    "x25519_low_order_u": low,
}
json.dump(out, open(sys.argv[1], "w"), indent=1)
