# SPDX-License-Identifier: AGPL-3.0-only
# ktk 0.2 owner chain [q10 a1]: the 64 ml-dsa-65 seeds q_k = HKDF(s_k, empty salt, LBL("owner pq key")),
# from the fixed inputs of vectors.py (S, genesis salt, O_0). usage: seeds.py out.json
import hashlib, json, struct, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def lbl(x): return b"ktk/1 " + x.encode() + b"\x00"
def hkdf(ikm, salt, info): return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)
def seq(a, n): return bytes((a + i) & 0xff for i in range(n))
def pub(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)

O0, GSALT, S = pub(seq(0x01, 32)), seq(0xA0, 16), seq(0xC0, 32)
rows = []
for k in range(1, 65):
    s = hkdf(S, GSALT + O0, lbl("owner key") + struct.pack(">I", k))
    q = hkdf(s, b"", lbl("owner pq key"))
    rows.append({"k": k, "s_k": s.hex(), "q_k": q.hex()})
json.dump({"O_0": O0.hex(), "genesis salt": GSALT.hex(), "S": S.hex(), "seeds": rows}, open(sys.argv[1], "w"), indent=1)
