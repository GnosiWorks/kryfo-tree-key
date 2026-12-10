# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 v21: one rebuild seal (10.6) after the term 2 quorum start of vectors-0.2.json.
# writes inputs.json in the x-wing harness format (one case) and plain.json with the plaintext parts.
# usage: inputs.py ../vectors-0.2.json inputs.json plain.json
import hashlib, json, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def H(b): return hashlib.sha256(b).digest()
def seq(a, n): return bytes((a + i) & 0xff for i in range(n))
def kid(pub): return H(lbl("key id") + pub)[:8]

v = json.load(open(sys.argv[1]))
cid = bytes.fromhex(v["genesis"]["value"]["cid"])
prev = bytes.fromhex(v["quorum_term_start"]["value"]["entry id"])  # the rebuild rekey's prev: the term 2 start
tk2_seed = bytes.fromhex(v["keys"]["value"]["term key 2 seed"])
tk2 = bytes.fromhex(v["keys"]["value"]["term key 2"])
leaf = 7
member_seed = seq(0x00, 32)  # the member's rebuild key: x-wing seed of its last join request
mc = Ed25519PrivateKey.from_private_bytes(seq(0xB1, 32)).public_key().public_bytes_raw()
name = "Ada".encode() + bytes(61)
cert_pre = (b"\x01" + cid + mc + H(b"mention key") + H(lbl("rollover") + seq(0x70, 32)) + b"\x01"
            + struct.pack(">I", 2) + struct.pack(">Q", 1795030000) + kid(tk2) + name + seq(0x90, 16))
assert len(cert_pre) == 230
cert = cert_pre + Ed25519PrivateKey.from_private_bytes(tk2_seed).sign(lbl("certificate") + cert_pre)
leaf_key = seq(0xD0, 32)
pt = leaf_key + cert
assert len(pt) == 326
info = lbl("rebuild") + cid + prev + struct.pack(">I", leaf)
json.dump({"suite": {"mode": 0, "kem": 0x647a, "kdf": 1, "aead": 2}, "seed": member_seed.hex(), "plaintext": pt.hex(),
           "cases": [{"name": "rebuild seal", "info": info.hex(), "randomness": seq(0x30, 64).hex()}],
           "x25519_low_order_u": []}, open(sys.argv[2], "w"), indent=1)
json.dump({"cid": cid.hex(), "prev": prev.hex(), "leaf": leaf, "member x-wing seed": member_seed.hex(),
           "Mc": mc.hex(), "fresh leaf key": leaf_key.hex(), "certificate (term 2)": cert.hex(), "info": info.hex()},
          open(sys.argv[3], "w"), indent=1)
