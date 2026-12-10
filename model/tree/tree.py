#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# reference for the key tree of spec 0.2 (1.5, 8.1 to 8.5, 8.9): keeper tree, member paths, path rekeys,
# grows, rebuild wraps, ticks, buckets, parts root, keys from the root. fixed inputs, written to tree.json.
# a private tree (community type 1) puts every join in a path rekey; a public one hands out the current path.
# fresh keys, salts and contexts are inputs; epoch ids are fixed inputs, not entry ids of real entries.
# run: python3 -I tree.py
import hashlib
import hmac
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_DEPTH = 18
TOP_LEVELS = 6
WRAP = 52
# keeper-local split: items per part when one bucket outgrows a 64 KB part (header 81, signature 64)
PART_ITEMS = (65536 - 81 - 64) // WRAP


def lbl(x):
    return b"ktk/1 " + x.encode() + b"\x00"


def H(b):
    return hashlib.sha256(b).digest()


def hkdf(ikm, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def u8(x): return struct.pack(">B", x)
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)


def aead(key, pt, aad):
    return AESGCM(key).encrypt(bytes(12), pt, aad)


def aead_open(key, ct, aad):
    return AESGCM(key).decrypt(bytes(12), ct, aad)


def mth(leaves):
    if len(leaves) == 0:
        return H(b"")
    if len(leaves) == 1:
        return H(b"\x00" + leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return H(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


def rnd(tag, i):
    # the caller's random bytes for these vectors
    return H(b"tree vectors " + tag.encode() + u32(i))


# node maths (8.2, 8.3, 8.9)

def level(v):
    return v.bit_length() - 1


def bucket(child):
    l = level(child)
    if l <= TOP_LEVELS:
        return 0xFF
    return (child >> (l - TOP_LEVELS)) - (1 << TOP_LEVELS)


def grow_map(v):
    return v + (1 << level(v))


def path(depth, leaf):
    v = (1 << depth) + leaf
    out = []
    while v >= 1:
        out.append(v)
        v >>= 1
    return out


# keys (1.5, 8.2, 8.5)

def tick(cid, k):
    return H(lbl("tick") + cid + k)


def tick_n(cid, k, n):
    for _ in range(n):
        k = tick(cid, k)
    return k


def wrap_key(u, salt, cid, kind, ctx, child):
    return hkdf(u, salt, lbl("wrap") + cid + u8(kind) + ctx + u32(child))


def wrap_aad(cid, kind, ctx, child):
    return cid + u8(kind) + ctx + u32(child)


def seal_wrap(u, salt, cid, kind, ctx, child, pt):
    return u32(child) + aead(wrap_key(u, salt, cid, kind, ctx, child), pt, wrap_aad(cid, kind, ctx, child))


def open_wrap(u, salt, cid, kind, ctx, item):
    child = struct.unpack(">I", item[:4])[0]
    return aead_open(wrap_key(u, salt, cid, kind, ctx, child), item[4:], wrap_aad(cid, kind, ctx, child))


def kcv(root, cid, period):
    return hmac.new(root, lbl("root check") + cid + u32(period), hashlib.sha256).digest()[:16]


def rekey_salt(root, caller):
    # the published salt S: a caller salt drawn twice still gives each fresh root its own S
    return hkdf(root, caller, lbl("rekey salt"))[:16]


def fresh_key(draw, caller, cid, kind, prev, v, op):
    # the key node v takes: the caller's draw bound to the operation, so a replayed draw under another
    # operation gives other keys
    return hkdf(draw, caller, lbl("fresh key") + cid + u8(kind) + prev + u32(v) + op)


def read_auth_seed(root, salt, cid):
    return hkdf(root, salt, lbl("read-auth") + cid)


def history_secret(root, salt, cid, prev):
    return hkdf(root, salt, lbl("history") + cid + prev)


def history_link(hs, cid, prev, back):
    # the previous epoch's content key and history secret under this epoch's history secret
    prev_ck, prev_hs = back
    return aead(hs, prev_ck + prev_hs, cid + prev)


def open_history_link(hs, cid, prev, link):
    pt = aead_open(hs, link, cid + prev)
    return pt[:32], pt[32:]


def epoch_keys(root, cid, er):
    return {"content": hkdf(root, cid, lbl("content") + er), "log": hkdf(root, cid, lbl("log") + er),
            "mention": hkdf(root, cid, lbl("mention") + er),
            "room 00..0f": hkdf(root, cid, lbl("room") + bytes(range(16)) + er)}


def parts(items):
    # items sorted by child; one leaf per part, top part first, then buckets ascending (8.3, 8.4)
    by = {}
    for it in items:
        by.setdefault(bucket(struct.unpack(">I", it[:4])[0]), []).append(it)
    order = ([0xFF] if 0xFF in by else []) + sorted(b for b in by if b != 0xFF)
    out = []
    for b in order:
        its = by[b]
        chunks = [its[i:i + PART_ITEMS] for i in range(0, len(its), PART_ITEMS)]
        for i, c in enumerate(chunks):
            out.append({"bucket": b, "index": i, "count": len(chunks), "items": b"".join(c)})
    return out


def body(salt, kind, display, depth, wraps, prts, ra_pub, kcv_, link):
    return (salt + u8(kind) + u32(display) + u8(depth) + u32(wraps) + u16(len(prts)) + mth([p["items"] for p in prts])
            + ra_pub + kcv_ + u8(len(link)) + link)


# keeper tree

class Keeper:
    def __init__(self, cid, depth, private, history=False):
        self.cid = cid
        self.depth = depth
        self.private = private
        self.history = history
        self.keys = {}      # node: (key, period it is held at)
        self.occ = set()    # occupied leaves
        self.period = 0
        self.rekeyed = None  # the period of the last rekey

    def join_needs_rekey(self, p):
        # history off: a public join in a period that had a rekey goes into a path rekey (8.2)
        return not self.history and self.rekeyed == p

    def cap(self):
        return 1 << self.depth

    def key_at(self, v, p):
        k, q = self.keys[v]
        assert p >= q
        return tick_n(self.cid, k, p - q)

    def count(self, v):
        # members under node v
        l = level(v)
        lo = (v << (self.depth - l)) - self.cap()
        hi = lo + (1 << (self.depth - l))
        return sum(1 for j in self.occ if lo <= j < hi)

    def op(self, removed, joins, p, held):
        # H(LBL("rekey op") || depth || taken leaves before (bit j % 8 of byte j / 8) || removed || joined ||
        # period || held count, then per held wrap key its child u32 and key, ascending by child)
        m = bytearray((self.cap() + 7) // 8)
        for j in self.occ:
            m[j // 8] |= 1 << (j % 8)
        b = lbl("rekey op") + u8(self.depth) + bytes(m) + u32(len(removed)) + b"".join(u32(j) for j in removed)
        b += u32(len(joins)) + b"".join(u32(j) + k for j, k in joins)
        b += u32(p) + u32(len(held)) + b"".join(u32(c) + k for c, k in sorted(held))
        return H(b)

    def at(self, p):
        assert p >= self.period
        self.period = p

    def rekey_out(self, kind, caller, salt, ctx, p, wraps, root, prev_ck, display):
        items = sorted(wraps)
        prts = parts(items)
        hs = history_secret(root, salt, self.cid, ctx)
        link = history_link(hs, self.cid, ctx, prev_ck) if prev_ck is not None else b""
        k = kcv(root, self.cid, p)
        ra = read_auth_seed(root, salt, self.cid)
        b = body(salt, kind, display, self.depth, len(items), prts, bytes(range(0xAB, 0xAB + 32)), k, link)
        return {"kind": kind, "period": p, "prev": ctx, "caller salt": caller, "salt": salt, "depth": self.depth,
                "wraps": items, "parts": prts, "parts root": mth([x["items"] for x in prts]),
                "root": root, "KCV": k, "read-auth seed": ra, "history secret": hs, "history link": link, "body": b}

    def rebuild(self, fresh, caller, ctx, p, prev_ck, display):
        # kind 3: fresh keys for every node (ascending node id), every inner node wrapped under both children
        self.at(p)
        n = 2 * self.cap() - 1
        assert len(fresh) == n
        # every wrap of a rebuild goes under a fresh key: nothing held
        op = self.op([], [], p, [])
        self.keys = {v: (fresh_key(fresh[v - 1], caller, self.cid, 3, ctx, v, op), p) for v in range(1, 2 * self.cap())}
        salt = rekey_salt(self.keys[1][0], caller)
        wraps = []
        for v in range(1, self.cap()):
            for c in (2 * v, 2 * v + 1):
                wraps.append(seal_wrap(self.keys[c][0], salt, self.cid, 1, ctx, c, self.keys[v][0]))
        # free leaves keep no key
        for j in range(self.cap()):
            if j not in self.occ:
                del self.keys[self.cap() + j]
        self.rekeyed = p
        return self.rekey_out(3, caller, salt, ctx, p, wraps, self.keys[1][0], prev_ck, display)

    def join(self, leaf, leaf_key, p):
        # public trees only: the joiner gets the current path, unless its period had a rekey
        assert not self.private and not self.join_needs_rekey(p)
        self.at(p)
        assert 0 <= leaf < self.cap() and leaf not in self.occ
        self.occ.add(leaf)
        self.keys[self.cap() + leaf] = (leaf_key, p)
        return [self.key_at(v, p) for v in path(self.depth, leaf)]

    def fresh_nodes(self, leaves):
        s = set()
        for j in leaves:
            v = (self.cap() + j) >> 1
            while v >= 1:
                s.add(v)
                v >>= 1
        return sorted(s)

    def remove(self, leaves, fresh, salt, ctx, p, prev_ck, display):
        return self.path_rekey(leaves, [], fresh, salt, ctx, p, prev_ck, display)

    def path_rekey(self, leaves, joins, fresh, caller, ctx, p, prev_ck, display):
        # kind 1: every ancestor of a removed or joined leaf gets a fresh key (ascending node id), wrapped
        # bottom-up under each child that has a member under it who held the tree before and stays; the
        # joiners get their path from the join packet, so a join has the shape of a removal
        self.at(p)
        joined = [j for j, _ in joins]
        assert leaves == sorted(set(leaves)) and all(j in self.occ for j in leaves)
        assert joined == sorted(set(joined)) and all(0 <= j < self.cap() and j not in self.occ for j in joined)
        assert leaves or joined
        nodes = self.fresh_nodes(leaves + joined)
        assert len(fresh) == len(nodes) and nodes[0] == 1
        # the held keys the wraps go under: children of fresh nodes that are not fresh, with a member under
        # them who stays
        stay = self.occ - set(leaves)
        def stays(c):
            l = level(c)
            lo = (c << (self.depth - l)) - self.cap()
            return any(lo <= j < lo + (1 << (self.depth - l)) for j in stay)
        held = [(c, self.key_at(c, p)) for v in nodes for c in (2 * v, 2 * v + 1) if c not in nodes and stays(c)]
        op = self.op(leaves, joins, p, held)
        new = {v: fresh_key(k, caller, self.cid, 1, ctx, v, op) for v, k in zip(nodes, fresh)}
        salt = rekey_salt(new[1], caller)
        for j in leaves:
            self.occ.discard(j)
            del self.keys[self.cap() + j]
        wraps = []
        for v in sorted(nodes, reverse=True):
            for c in (2 * v, 2 * v + 1):
                if self.count(c) == 0:
                    continue
                u = new[c] if c in new else self.key_at(c, p)
                wraps.append(seal_wrap(u, salt, self.cid, 1, ctx, c, new[v]))
        for v in nodes:
            self.keys[v] = (new[v], p)
        for j, k in joins:
            assert k != bytes(32)
            self.occ.add(j)
            self.keys[self.cap() + j] = (fresh_key(k, caller, self.cid, 1, ctx, self.cap() + j, op), p)
        self.rekeyed = p
        return self.rekey_out(1, caller, salt, ctx, p, wraps, new[1], prev_ck, display)

    def path_keys(self, leaf, p):
        assert leaf in self.occ
        return [self.key_at(v, p) for v in path(self.depth, leaf)]

    def grow(self, fresh, caller, ctx, p, prev_ck, display):
        # kind 4: old v becomes v + 2^level, fresh node 1 and every node under node 3 (ascending node id)
        self.at(p)
        assert self.depth < MAX_DEPTH
        old_root = self.key_at(1, p)
        # the old root becomes node 2, the one held key a grow wraps under
        op = self.op([], [], p, [(2, old_root)])
        self.keys = {grow_map(v): kq for v, kq in self.keys.items()}
        self.depth += 1
        half = [1] + [v for v in range(2, 2 * self.cap()) if (v >> (level(v) - 1)) == 3]
        assert len(fresh) == len(half)
        for v, k in zip(half, fresh):
            self.keys[v] = (fresh_key(k, caller, self.cid, 4, ctx, v, op), p)
        new_root = self.keys[1][0]
        salt = rekey_salt(new_root, caller)
        wraps = [seal_wrap(old_root, salt, self.cid, 1, ctx, 2, new_root),
                 seal_wrap(self.keys[3][0], salt, self.cid, 1, ctx, 3, new_root)]
        # the empty half's leaves are free: no key kept
        for j in range(self.cap() // 2, self.cap()):
            del self.keys[self.cap() + j]
        self.rekeyed = p
        return self.rekey_out(4, caller, salt, ctx, p, wraps, new_root, prev_ck, display)

    def grow_fresh_count(self):
        return 1 << (self.depth + 1)


# member path

class Member:
    def __init__(self, cid, depth, leaf, p, keys):
        self.cid, self.depth, self.leaf, self.period, self.keys = cid, depth, leaf, p, list(keys)

    def nodes(self):
        return path(self.depth, self.leaf)

    def advance(self, p):
        assert p >= self.period
        self.keys = [tick_n(self.cid, k, p - self.period) for k in self.keys]
        self.period = p

    def bucket(self):
        if self.depth <= TOP_LEVELS:
            return 0xFF
        return bucket((1 << self.depth) + self.leaf)

    def apply(self, r, wraps):
        # wraps: what this member fetched (top part and its bucket)
        self.advance(r["period"])
        by = {struct.unpack(">I", w[:4])[0]: w for w in wraps}
        if r["kind"] == 4:
            assert r["depth"] == self.depth + 1
            self.depth += 1
            root = open_wrap(self.keys[-1], r["salt"], self.cid, 1, r["prev"], by[2])
            self.keys.append(root)
        else:
            assert r["kind"] == 1 and r["depth"] == self.depth
            fresh = {c >> 1 for c in by}
            ns = self.nodes()
            for i in range(len(ns) - 1):
                c = ns[i]
                if (c >> 1) in fresh:
                    self.keys[i + 1] = open_wrap(self.keys[i], r["salt"], self.cid, 1, r["prev"], by[c])
        assert kcv(self.keys[-1], self.cid, r["period"]) == r["KCV"]

    @staticmethod
    def from_rebuild(cid, r, leaf, leaf_key, wraps):
        m = Member(cid, r["depth"], leaf, r["period"], [leaf_key])
        by = {struct.unpack(">I", w[:4])[0]: w for w in wraps}
        for c in m.nodes()[:-1]:
            m.keys.append(open_wrap(m.keys[-1], r["salt"], cid, 1, r["prev"], by[c]))
        assert kcv(m.keys[-1], cid, r["period"]) == r["KCV"]
        return m


def fetched(r, m):
    b = m.bucket()
    return [w for w in r["wraps"] if bucket(struct.unpack(">I", w[:4])[0]) in (0xFF, b)]


def hx(b):
    return b.hex()


def dump_rekey(r):
    return {"kind": r["kind"], "period": r["period"], "prev": hx(r["prev"]), "caller salt": hx(r["caller salt"]),
            "salt S": hx(r["salt"]),
            "depth": r["depth"], "wrap items": [hx(w) for w in r["wraps"]],
            "parts": [{"bucket": p["bucket"], "index": p["index"], "count": p["count"], "items": hx(p["items"])}
                      for p in r["parts"]],
            "parts root": hx(r["parts root"]), "root": hx(r["root"]), "KCV": hx(r["KCV"]),
            "read-auth seed": hx(r["read-auth seed"]), "history secret": hx(r["history secret"]),
            "history link": hx(r["history link"]),
            "body": hx(r["body"])}


def opens_any(cid, keys, held_at, rekeys):
    # does any key, ticked forward to a rekey's period, open any wrap of these rekeys
    for r in rekeys:
        for k in keys:
            if r["period"] < held_at:
                continue
            kk = tick_n(cid, k, r["period"] - held_at)
            for w in r["wraps"]:
                try:
                    open_wrap(kk, r["salt"], cid, 1, r["prev"], w)
                except Exception:
                    continue
                return True
    return False


def scenario(name, cid, depth, steps, history, private=False):
    # steps: (op, args); every member is checked against the keeper after every step
    kp = Keeper(cid, depth, private, history)
    members = {}
    done = []       # every rekey so far
    roots = set()   # every root so far
    out = []
    display = 0
    prev_ck = None
    n = 0
    for op, a in steps:
        n += 1
        rec = {"op": op}
        p = a.get("period", 0)
        ctx = rnd(name + " prev", n)
        # the caller's salt; the rekey publishes salt S from it and the fresh root
        salt = rnd(name + " salt", n)[:16]
        eid = rnd(name + " epoch id", n)
        pck = prev_ck if history else None
        if op == "rebuild":
            display += 1
            fresh = [rnd(name + " fresh %d" % n, i) for i in range(2 * kp.cap() - 1)]
            for j in a["leaves"]:
                kp.occ.add(j)
            r = kp.rebuild(fresh, salt, ctx, p, pck, display)
            members = {j: Member.from_rebuild(cid, r, j, kp.keys[kp.cap() + j][0], fetched(r, Member(cid, kp.depth, j, p, [])))
                       for j in a["leaves"]}
            rec.update({"leaves": a["leaves"], "fresh keys": [hx(k) for k in fresh]})
        elif op == "join":
            k = rnd(name + " leaf key", n)
            keys = kp.join(a["leaf"], k, p)
            members[a["leaf"]] = Member(cid, kp.depth, a["leaf"], p, keys)
            rec.update({"leaf": a["leaf"], "period": p, "leaf key": hx(k), "path keys": [hx(x) for x in keys]})
            out.append(rec)
            continue
        elif op == "advance":
            for m in members.values():
                m.advance(p)
            rec.update({"period": p, "members": {str(j): [hx(x) for x in m.keys] for j, m in sorted(members.items())}})
            out.append(rec)
            continue
        elif op == "remove":
            display += 1
            nodes = kp.fresh_nodes(a["leaves"])
            fresh = [rnd(name + " fresh %d" % n, i) for i in range(len(nodes))]
            r = kp.remove(a["leaves"], fresh, salt, ctx, p, pck, display)
            gone = {j: members.pop(j) for j in a["leaves"]}
            for m in members.values():
                m.apply(r, fetched(r, m))
            for g in gone.values():
                g.advance(p)
                for w in r["wraps"]:
                    for k in g.keys:
                        try:
                            open_wrap(k, r["salt"], cid, 1, ctx, w)
                        except Exception:
                            continue
                        raise SystemExit("a removed member opened a wrap")
            rec.update({"leaves": a["leaves"], "fresh nodes": nodes, "fresh keys": [hx(k) for k in fresh]})
        elif op == "join rekey":
            # a private tree, or a public history-off one in a period that had a rekey: removals (maybe
            # none) and joins in one path rekey
            display += 1
            leaves, joined = a.get("leaves", []), a["joins"]
            nodes = kp.fresh_nodes(leaves + joined)
            fresh = [rnd(name + " fresh %d" % n, i) for i in range(len(nodes))]
            lks = [rnd(name + " leaf key %d" % n, j) for j in joined]
            r = kp.path_rekey(leaves, list(zip(joined, lks)), fresh, salt, ctx, p, pck, display)
            gone = {j: members.pop(j) for j in leaves}
            for m in members.values():
                m.apply(r, fetched(r, m))
            for g in gone.values():
                g.advance(p)
                if opens_any(cid, g.keys, p, [r]):
                    raise SystemExit("a removed member opened a wrap")
            joiners = {}
            for j in joined:
                keys = kp.path_keys(j, p)
                # a joiner holds no key of the tree before its join and opens no earlier wrap
                if keys[-1] in roots or opens_any(cid, keys, p, done):
                    raise SystemExit("a joiner reached back before its join")
                joiners[j] = keys
                members[j] = Member(cid, kp.depth, j, p, keys)
            rec.update({"leaves": leaves, "joins": joined, "fresh nodes": nodes,
                        "fresh keys": [hx(k) for k in fresh], "leaf keys": [hx(k) for k in lks],
                        "path keys": {str(j): [hx(x) for x in ks] for j, ks in joiners.items()}})
        elif op == "grow":
            display += 1
            fresh = [rnd(name + " fresh %d" % n, i) for i in range(kp.grow_fresh_count())]
            r = kp.grow(fresh, salt, ctx, p, pck, display)
            for m in members.values():
                m.apply(r, fetched(r, m))
            rec.update({"fresh keys": [hx(k) for k in fresh]})
        done.append(r)
        roots.add(r["root"])
        rec["display epoch number"] = display
        rec["rekey"] = dump_rekey(r)
        er = eid + u32(p)
        rec["epoch id (fixed input)"] = hx(eid)
        sched = epoch_keys(r["root"], cid, er)
        rec["key schedule"] = {k: hx(v) for k, v in sched.items()}
        if history and done[:-1]:
            # walk every link back to the first keying from this root alone
            hs = history_secret(r["root"], r["salt"], cid, r["prev"])
            for old, older in zip(reversed(done[1:]), reversed(done[:-1])):
                ck, hs = open_history_link(hs, cid, old["prev"], old["history link"])
                assert ck == older["content"] and hs == older["history secret"], (name, n)
        r["content"] = sched["content"]
        prev_ck = (sched["content"], r["history secret"])
        for m in members.values():
            assert m.keys[-1] == r["root"], (name, n)
            assert m.keys == [kp.key_at(v, p) for v in m.nodes()]
        rec["members"] = {str(j): [hx(x) for x in m.keys] for j, m in sorted(members.items())}
        out.append(rec)
    return {"cid": hx(cid), "depth": depth, "history": history, "mode": "private" if private else "public",
            "steps": out}


CID = bytes.fromhex("44be560fd505de97ec2b8d4e722a0aa2fc78fc77e7060368ff9702780326e12a")   # V5
CID_OFF = bytes.fromhex("8d95745b69610c6017f9acbe38232c38c0a66017b934e9f1726e611353b6ec8e")  # V28

OUT = {
    "about": {"value": "key tree reference (spec 0.2 1.5, 8.1 to 8.5, 8.9): random bytes are SHA-256 of "
                       "'tree vectors <tag>' and a u32 counter; epoch ids and prevs are fixed inputs; "
                       "read-auth public key in each body is ab..ca, as in V8; salt S is the first 16 B of "
                       "HKDF(fresh root, salt = caller salt, LBL('rekey salt')); 'fresh keys' are the caller's "
                       "draws, and node v takes HKDF(draw, salt = caller salt, LBL('fresh key') || cid || kind || "
                       "prev || v || op), op = H(LBL('rekey op') || depth || taken leaves before || removed count "
                       "and leaves || joined count, leaves and keys || period || held count, then per held wrap key its child "
                       "and key, ascending by child); a joined leaf takes the same from its 'leaf keys' draw",
              "source": "script: hashlib, hmac, python cryptography 46 (hkdf, aes-gcm)"},
    "small history on": {"value": scenario("small", CID, 3, [
        ("rebuild", {"leaves": [0, 1]}),
        ("join", {"leaf": 2}), ("join", {"leaf": 3}), ("join", {"leaf": 5}), ("join", {"leaf": 6}),
        ("remove", {"leaves": [2]}),
        ("remove", {"leaves": [3]}),
        ("join", {"leaf": 2}),
        ("remove", {"leaves": [0, 5]}),
        ("grow", {}),
        ("join", {"leaf": 9}), ("join", {"leaf": 8}),
        ("remove", {"leaves": [1, 9]}),
        ("remove", {"leaves": [6, 8]}),
        ("remove", {"leaves": [2]}),
    ], True), "source": "script"},
    "ticks history off": {"value": scenario("ticks", CID_OFF, 2, [
        ("rebuild", {"leaves": [0, 1, 2], "period": 7}),
        ("advance", {"period": 9}),
        ("join", {"leaf": 3, "period": 9}),
        ("remove", {"leaves": [1], "period": 10}),
        ("advance", {"period": 12}),
        ("remove", {"leaves": [3], "period": 13}),
        ("grow", {"period": 15}),
        ("join", {"leaf": 6, "period": 16}),
        ("remove", {"leaves": [0], "period": 16}),
    ], False), "source": "script"},
    "buckets depth 8": {"value": scenario("buckets", CID, 8, [
        ("rebuild", {"leaves": [0, 3, 4, 7, 100, 101, 200, 255]}),
        ("remove", {"leaves": [3, 101, 255]}),
        ("join", {"leaf": 64}),
        ("remove", {"leaves": [4]}),
    ], True), "source": "script"},
    "private joins history off": {"value": scenario("private", CID_OFF, 2, [
        ("rebuild", {"leaves": [0, 1], "period": 5}),
        ("join rekey", {"joins": [3], "period": 5}),
        ("advance", {"period": 6}),
        ("join rekey", {"leaves": [0], "joins": [2], "period": 6}),
        ("grow", {"period": 7}),
        ("join rekey", {"joins": [5, 6], "period": 7}),
        ("remove", {"leaves": [3], "period": 8}),
        ("join rekey", {"joins": [3], "period": 8}),
        ("remove", {"leaves": [1, 6], "period": 9}),
    ], False, private=True), "source": "script"},
    "public joins history off": {"value": scenario("public joins", CID_OFF, 2, [
        ("rebuild", {"leaves": [0, 1, 2], "period": 5}),
        ("remove", {"leaves": [1], "period": 5}),
        ("join rekey", {"joins": [1], "period": 5}),
        ("advance", {"period": 6}),
        ("join", {"leaf": 3, "period": 6}),
        ("remove", {"leaves": [0], "period": 6}),
        ("join rekey", {"leaves": [2], "joins": [0], "period": 6}),
    ], False), "source": "script"},
    "private buckets depth 8": {"value": scenario("private buckets", CID_OFF, 8, [
        ("rebuild", {"leaves": [0, 3, 100, 200]}),
        ("join rekey", {"joins": [64, 255]}),
        ("join rekey", {"leaves": [3], "joins": [101]}),
        ("remove", {"leaves": [64]}),
    ], False, private=True), "source": "script"},
}

with open(os.path.join(HERE, "tree.json"), "w") as f:
    json.dump(OUT, f, indent=1)
print("ok", {k: len(v["value"]["steps"]) for k, v in OUT.items() if "steps" in v["value"]})
