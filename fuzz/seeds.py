"""seed corpora for the cargo-fuzz targets, from the test vectors and the ffi test corpus.

usage: python3 -I fuzz/seeds.py <dumped> <vectors> <out>

<dumped> is what `KTK_FUZZ_SEEDS=<dumped> cargo test -p kryfo-ktk-ffi --release write_fuzz_seeds -- --ignored`
wrote. every hex string of the vectors, every ffi input and output and every framed field inside them goes in
a pool; each target gets the pool under its first bytes (selectors), plus the seeds made for it. libFuzzer's
-merge keeps the ones that add coverage (run.sh).
"""

import hashlib
import json
import os
import re
import struct
import sys

HEX = re.compile(r"^(?:[0-9a-f]{2}){16,}$")
MAX_ITEM = 1 << 20
FFI_CID = bytes([0x31]) * 32


def split(b):
    """framed fields (u32 LE length, bytes) that use b up exactly, else None"""
    out, i = [], 0
    while i < len(b):
        if i + 4 > len(b):
            return None
        n = struct.unpack_from("<I", b, i)[0]
        i += 4
        if n > len(b) - i:
            return None
        out.append(b[i : i + n])
        i += n
    return out if out else None


def walk_json(v, pool):
    if isinstance(v, dict):
        for x in v.values():
            walk_json(x, pool)
    elif isinstance(v, list):
        for x in v:
            walk_json(x, pool)
    elif isinstance(v, str) and len(v) % 2 == 0 and HEX.match(v):
        pool.add(bytes.fromhex(v))


def add_split(b, pool, depth=0):
    if len(b) <= MAX_ITEM:
        pool.add(b)
    if depth < 3:
        for f in split(b) or []:
            if len(f) >= 4:
                add_split(f, pool, depth + 1)


def families(path):
    fams = {}
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        f, calls = line.split(":", 1)
        fams[f.strip()] = calls.split()
    return fams


def put(out, target, b):
    d = os.path.join(out, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, hashlib.sha1(b).hexdigest()), "wb") as f:
        f.write(b)


def main():
    dumped, vectors, out = sys.argv[1:4]
    here = os.path.dirname(os.path.abspath(__file__))
    pool = set()
    for root, _, files in os.walk(vectors):
        for n in files:
            if n.endswith(".json"):
                walk_json(json.load(open(os.path.join(root, n))), pool)
    ffi_dir = os.path.join(dumped, "ffi")
    ins = {}
    for n in sorted(os.listdir(ffi_dir)):
        b = open(os.path.join(ffi_dir, n), "rb").read()
        add_split(b, pool)
        if n.endswith(".in"):
            ins.setdefault(n[4:-3], []).append(b)
    pool = [b for b in pool if len(b) <= MAX_ITEM]

    # the c abi families: raw, and the same fields with u16 lengths (selector | 0x80)
    for fam, calls in families(os.path.join(here, "families.txt")).items():
        for k, c in enumerate(calls):
            for b in ins.get(c, []):
                put(out, "ffi_" + fam, bytes([k]) + b)
                fs = split(b) if b else []
                if fs is not None and all(len(f) < 65536 for f in fs):
                    put(out, "ffi_" + fam, bytes([0x80 | k]) + b"".join(struct.pack("<H", len(f)) + f for f in fs))

    # the core targets: the pool under their selectors
    z = bytes
    for b in pool:
        v1 = b[:1] == b"\x01"
        if v1 and len(b) >= 34:
            for s in (0, 4, 8, 12, 1, 5, 2, 6):
                put(out, "tree", z([s]) + b)
            for s in (0, 1):
                put(out, "state", z([s]) + b)
        if len(b) % 52 == 0:
            for d in (3, 8, 18):
                put(out, "wrap", z([0, d]) + b)
        if 100 <= len(b) <= 200:
            put(out, "wrap", z([1]) + b)
        if len(b) == 3584:
            put(out, "door", z([0]) + b)
        if v1 and len(b) >= 64:
            for s in (1, 2, 3, 4, 5):
                put(out, "door", z([s]) + b)
        if len(b) >= 145 and len(b) % 35 != 0:
            for s in (0, 1, 5, 9):
                put(out, "part", z([s]) + b)
        if len(b) % 35 == 0:
            for s in (2, 3):
                put(out, "part", z([s]) + b)
        if v1 and 200 <= len(b) <= 4096:
            put(out, "checkpoint", struct.pack("<I", 1795003600) + b)
        if v1 and len(b) == 428:
            put(out, "digest", z([0]) + b)
            put(out, "digest", z([1]) + z(32 + 96) + b)
        if len(b) == 4455:
            for s in (0, 2):
                put(out, "capsule", z([s]) + z(2 + 32) + b)
        if v1 and len(b) >= 101:
            put(out, "post", z([0]) + z(32 + 32 + 16 + 38 + 2) + b)
    # tree mode 3: a member path blob taking wraps, under a rekey reference at its depth and a later period
    wraps = sorted((b for b in pool if len(b) % 52 == 0), key=len)[:8]
    for b in pool:
        if b[:1] == b"\x01" and len(b) > 43 and b[33] == 2 and len(b) < 65536:
            depth, period = b[34], struct.unpack(">I", b[39:43])[0]
            for kind in (1, 2, 4):
                ref = z([kind, depth]) + z(16 + 32) + struct.pack("<I", period + 1) + z(16) + z([0]) + struct.pack("<I", 4)
                for w in wraps[:3] or [b""]:
                    put(out, "tree", z([3]) + ref + struct.pack("<H", len(b)) + b + w[: 52 * 4])
    for t in ("post", "capsule", "door"):
        d = os.path.join(dumped, t)
        for n in sorted(os.listdir(d)):
            put(out, t, open(os.path.join(d, n), "rb").read())
    for t in sorted(os.listdir(out)):
        print(t, len(os.listdir(os.path.join(out, t))))


if __name__ == "__main__":
    main()
