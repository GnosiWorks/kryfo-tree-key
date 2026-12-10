#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# kryfo tree key 0.2, v65: the admin channel card (7.1a, kryfo profile), written from the spec text.
# a card binds a device's channel key (x25519) and its signal card (opaque bytes) to the role key the roles log
# names, for one community. seat 1 (admin seat), the only seat: the grant of the role key (7.1 action 1) carries
# the card hash. moderators sit on no channel (amendment 38): seat 2 is refused like 0 and 3.
# inputs: the v5 genesis cid, O_0 and the admin seeds of vectors-0.2.json; fixed channel seeds and bundles.
# run: python3 -I card.py <vectors-0.2.json> <out.json>
import hashlib
import json
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw
BUNDLE_MOST = 8192
P = 2**255 - 19


def lbl(name):
    return b"ktk/1 " + name.encode() + b"\x00"


def H(b):
    return hashlib.sha256(b).digest()


def hx(b):
    return b.hex()


def ed_pub(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(*RAW)


def sign(seed, name, b):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(lbl(name) + b)


def kid(pub):
    return H(lbl("key id") + pub)[:8]


def x_pub(seed):
    return X25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(*RAW)


def card_body(seat, cid, role_key, channel_key, made, bundle):
    assert seat == 1 and 1 <= len(bundle) <= BUNDLE_MOST
    return (bytes([1, seat]) + cid + role_key + channel_key + struct.pack(">Q", made)
            + struct.pack(">H", len(bundle)) + bundle)


def card(seat, cid, seed, channel_key, made, bundle):
    b = card_body(seat, cid, ed_pub(seed), channel_key, made, bundle)
    return b + sign(seed, "admin channel card", b)


def card_hash(c):
    return H(lbl("admin channel card") + c)


def small_order_x25519():
    # 2.3: the u of small order and their encodings p and p + 1, each also with bit 255 set: 14 encodings
    us = [0, 1, P - 1,
          int.from_bytes(bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"), "little"),
          int.from_bytes(bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"), "little"),
          P, P + 1]
    out = []
    for u in us:
        for top in (0, 1 << 255):
            out.append((u | top).to_bytes(32, "little"))
    # every one gives an all-zero share (cryptography refuses the exchange)
    k = X25519PrivateKey.from_private_bytes(bytes(range(32)))
    for e in out:
        try:
            k.exchange(X25519PublicKey.from_public_bytes(e))
            raise SystemExit("share not refused: " + e.hex())
        except ValueError:
            pass
    return out


def main(v2_path, out_path):
    v2 = json.load(open(v2_path))
    keys = v2["keys"]["value"]
    cid = bytes.fromhex(v2["genesis"]["value"]["cid"])
    o0 = bytes.fromhex(keys["O_0 seed"])
    adm = [bytes.fromhex(s) for s in keys["admin seeds K,A,B,C"]]
    seed_a = adm[1]
    ch1 = x_pub(bytes([0xc1] * 32))
    ch2 = x_pub(bytes([0xc2] * 32))
    made = 1_795_000_000
    bundle = b"signal card of device 1 for this seat " + bytes(range(26))
    bundle_most = bytes((i * 7) & 0xFF for i in range(BUNDLE_MOST))

    full = card(1, cid, seed_a, ch1, made, bundle)
    big = card(1, cid, seed_a, ch2, made + 120, bundle_most)
    a_key = ed_pub(seed_a)

    # the grant of A as keeper-capable admin (role 5) by O_0, carrying the card hash (7.1 action 1)
    made_at = struct.pack(">HIQ", 0, 1, 1) + bytes([0x22] * 32)
    body = a_key + bytes([5]) + card_hash(full)
    req = (bytes([1, 1]) + cid + made_at + kid(ed_pub(o0)) + struct.pack(">Q", made - 600)
           + bytes(range(0x40, 0x50)) + struct.pack(">H", len(body)) + body)
    grant = req + sign(o0, "request", req)
    assert grant[114 + 33:114 + 65] == card_hash(full)

    def resign(b, seed, name="admin channel card"):
        return b + sign(seed, name, b)

    n = len(full)
    body_full = full[:-64]
    other_cid = bytes([0x99] * 32)
    swapped = bytearray(body_full)
    swapped[34:66], swapped[66:98] = body_full[66:98], body_full[34:66]
    refusals = [
        # name, card, cid, role key, grant hash, code
        ("wrong label", resign(body_full, seed_a, "request"), cid, a_key, card_hash(full), 14),
        ("wrong label, hash label as signature", resign(body_full, seed_a, "admin channel card hash"), cid,
         a_key, card_hash(full), 14),
        ("wrong community: checked for another cid", full, other_cid, a_key, card_hash(full), 12),
        ("wrong community: signed for another cid", card(1, other_cid, seed_a, ch1, made, bundle), cid, a_key,
         card_hash(full), 12),
        ("role key and channel key swapped", resign(bytes(swapped), seed_a), cid, a_key, card_hash(full), 16),
        ("channel key swapped after signing", body_full[:66] + ch2 + body_full[98:] + full[-64:], cid, a_key,
         card_hash(full), 14),
        ("another admin's card for this grant", card(1, cid, adm[2], ch1, made, bundle), cid, a_key,
         card_hash(full), 16),
        ("truncated: one byte short", full[:-1], cid, a_key, card_hash(full), 1),
        ("truncated: header only", full[:107], cid, a_key, card_hash(full), 1),
        ("trailing byte", full + b"\x00", cid, a_key, card_hash(full), 2),
        ("version 2", resign(bytes([2]) + body_full[1:], seed_a), cid, a_key, card_hash(full), 4),
        ("seat kind 0", resign(bytes([1, 0]) + body_full[2:], seed_a), cid, a_key, card_hash(full), 6),
        ("seat kind 3", resign(bytes([1, 3]) + body_full[2:], seed_a), cid, a_key, card_hash(full), 6),
        ("bundle length 0", resign(body_full[:106] + b"\x00\x00", seed_a), cid, a_key, card_hash(full), 6),
        ("bundle length over the cap", body_full[:106] + struct.pack(">H", BUNDLE_MOST + 1)
         + bytes(BUNDLE_MOST + 1) + bytes(64), cid, a_key, card_hash(full), 3),
        ("small-order channel key", resign(body_full[:66] + bytes(32) + body_full[98:], seed_a), cid, a_key,
         card_hash(full), 15),
        ("signature byte changed", full[:-1] + bytes([full[-1] ^ 1]), cid, a_key, card_hash(full), 14),
        ("hash the grant does not carry", full, cid, a_key, card_hash(big), 21),
        ("admin seat with a grant of zero", full, cid, a_key, bytes(32), 21),
        ("seat kind 2 (no seat for moderators)", resign(bytes([1, 2]) + body_full[2:], seed_a), cid, a_key,
         card_hash(full), 6),
    ]
    assert n == 172 + len(bundle)

    out = {
        "source": "model/card/card.py (python cryptography), spec 0.2 7.1a",
        "inputs": {
            "cid": hx(cid), "O_0 seed": hx(o0), "admin seed A": hx(seed_a),
            "channel seed 1": hx(bytes([0xc1] * 32)), "channel seed 2": hx(bytes([0xc2] * 32)),
            "channel key 1": hx(ch1), "channel key 2": hx(ch2), "made": made, "bundle": hx(bundle),
            "bundle most": "byte i = (7 i) mod 256, 8,192 B",
        },
        "cards": [
            {"name": "admin seat", "seat": 1, "role key": hx(a_key), "channel key": hx(ch1), "made": made,
             "bundle": hx(bundle), "card": hx(full), "hash": hx(card_hash(full)), "length": len(full)},
            {"name": "admin seat, largest bundle", "seat": 1, "role key": hx(a_key), "channel key": hx(ch2),
             "made": made + 120, "bundle seed": "bundle most", "card": hx(big), "hash": hx(card_hash(big)),
             "length": len(big)},
        ],
        "grant": {"signer": "O_0", "request": hx(grant), "card hash at": 147, "length": len(grant)},
        "refusals": [
            {"name": r[0], "card": hx(r[1]), "cid": hx(r[2]), "role key": hx(r[3]), "grant hash": hx(r[4]),
             "code": r[5]} for r in refusals
        ],
        "small order channel keys": [hx(e) for e in small_order_x25519()],
    }
    with open(out_path, "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
