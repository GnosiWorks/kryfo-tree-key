//! late member keys (spec 18 O-5) through the c abi: records after each keying, the keeper's pieces, the
//! member's checks against its own join packet and the chain, fail closed after a grow

use ktk::sig::Keypair;

use crate::tests::{
    CID, CTX, Ext, Rk, TERM_SEED, ffi, fields, first_keying, join_request, list, rekey, term_pub,
};
use crate::wire::Writer;
use crate::*;

const NOW: u64 = 1_790_000_100;

fn root(r: &Rk) -> Vec<u8> {
    let mut w = Writer::default();
    CTX(&mut w).bytes(&r.keeper).bytes(&r.wire);
    fields(&ffi(ktk_late_root, &w.done()).unwrap())[0].clone()
}

/// the keeper's join packet for the request at a leaf, at period 5: enc, ciphertext
fn packet(r: &Rk, leaf: u32, request: &[u8], period: u32) -> (Vec<u8>, Vec<u8>) {
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(&r.keeper)
        .bytes(&TERM_SEED)
        .u32(0)
        .u32(leaf)
        .bytes(request)
        .u32(period)
        .u32(3)
        .u32(1)
        .u32(1)
        .u64(NOW)
        .bytes(b"Late")
        .bytes(&[5; 16])
        .bytes(&ktk::types::Pos::new(0, 1, 3).bytes())
        .bytes(&r.epoch)
        .bytes(&[0xAA; 32])
        .bytes(&list(&[]))
        .bytes(&list(&[]));
    let p = fields(&ffi(ktk_keeper_join_packet, &w.done()).unwrap());
    (p[1].clone(), p[2].clone())
}

pub(crate) fn list_in(
    r: &Rk,
    seed: &[u8; 32],
    leaf: u32,
    request: &[u8],
    period: u32,
    records: &[Vec<u8>],
) -> Vec<u8> {
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(&r.keeper)
        .bytes(seed)
        .u32(leaf)
        .bytes(request)
        .u32(period)
        .u64(NOW);
    w.bytes(&list(records));
    w.done().to_vec()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn open_in(
    xw: &[u8],
    request: &[u8],
    enc: &[u8],
    ct: &[u8],
    term: &[u8],
    pieces: &[Vec<u8>],
    wires: &[Vec<u8>],
) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(0)
        .bytes(xw)
        .bytes(request)
        .bytes(enc)
        .bytes(ct)
        .bytes(term)
        .bytes(&list(pieces))
        .bytes(&list(wires));
    w.done().to_vec()
}

struct World {
    rks: Vec<Rk>,
    records: Vec<Vec<u8>>,
    request: Vec<u8>,
    xw: [u8; 32],
    enc: Vec<u8>,
    ct: Vec<u8>,
}

/// first keying at leaves 0 to 2 (leaf 3 the late seat), a removal, then the late join at leaf 3
fn world() -> World {
    let r1 = first_keying(2, &[0, 1, 2]);
    let r2 = rekey(&r1.keeper, 1, &[1], &[], 2, &r1.epoch, 4).unwrap();
    let r3 = rekey(&r2.keeper, 1, &[], &[3], 3, &r2.epoch, 5).unwrap();
    let j = join_request(&CID);
    let (enc, ct) = packet(&r3, 3, &j.request, 5);
    let records = vec![root(&r1), root(&r2), root(&r3)];
    World {
        rks: vec![r1, r2, r3],
        records,
        request: j.request,
        xw: j.xw,
        enc,
        ct,
    }
}

impl World {
    fn pieces(&self) -> Result<Vec<Vec<u8>>, i32> {
        let last = self.rks.last().unwrap();
        ffi(
            ktk_late_list,
            &list_in(last, &TERM_SEED, 3, &self.request, 5, &self.records),
        )
        .map(|o| fields(&fields(&o)[0]))
    }

    fn wires(&self) -> Vec<Vec<u8>> {
        self.rks.iter().map(|r| r.wire.clone()).collect()
    }

    fn open(&self, pieces: &[Vec<u8>], wires: &[Vec<u8>], term: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
        let inp = open_in(&self.xw, &self.request, &self.enc, &self.ct, term, pieces, wires);
        ffi(ktk_late_open, &inp).map(|o| fields(&fields(&o)[0]))
    }
}

#[test]
fn round_trip() {
    let w = world();
    assert!(w.records.iter().all(|r| r.len() == 131));
    let pieces = w.pieces().unwrap();
    assert_eq!(pieces.len(), 1);
    assert_eq!(pieces[0].len(), 512, "185 + 2 + 2 x 68 fills the 512 B class");
    let got = w.open(&pieces, &w.wires(), &term_pub()).unwrap();
    assert_eq!(got.len(), 2);
    for (e, r) in got.iter().zip(&w.rks) {
        assert_eq!(e.len(), 68);
        assert_eq!(e[..32], r.epoch[..]);
    }
    assert_eq!(u32::from_be_bytes(got[1][32..36].try_into().unwrap()), 4);
    // the record of the first keying holds the same entry
    assert_eq!(w.records[0][63..], got[0][..]);
    // a resend is the same bytes
    assert_eq!(w.pieces().unwrap(), pieces);
    // the entries open with ktk_missed_keys
    let mk = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&got[1])
        .u32(6)
        .bytes(&list(&[]))
        .done();
    assert_eq!(fields(&ffi(ktk_missed_keys, &mk).unwrap()).len(), 4);
}

#[test]
fn refusals() {
    let w = world();
    let pieces = w.pieces().unwrap();
    let wires = w.wires();
    // another term key: the packet does not open under it
    assert!(
        w.open(&pieces, &wires, &Keypair::from_seed(&[0x55; 32]).public())
            .is_err()
    );
    // a header missing, or one too many
    assert_eq!(w.open(&pieces, &wires[1..], &term_pub()), Err(KTK_ERR_VALUE));
    assert_eq!(w.open(&pieces, &wires[..2], &term_pub()), Err(KTK_ERR_VALUE));
    // a piece bent: the signature
    let mut bent = pieces.clone();
    bent[0][200] ^= 1;
    assert_eq!(w.open(&bent, &wires, &term_pub()), Err(KTK_ERR_SIGNATURE));
    assert_eq!(w.open(&[], &wires, &term_pub()), Err(KTK_ERR_VALUE));
    // the keeper: the newest record left out, another term key; a list for leaf 0 is made (who is late is the
    // caller's, C1), leaf 1 is free
    let last = w.rks.last().unwrap();
    assert_eq!(
        ffi(
            ktk_late_list,
            &list_in(last, &TERM_SEED, 3, &w.request, 5, &w.records[..2])
        ),
        Err(KTK_ERR_EPOCH)
    );
    assert_eq!(
        ffi(
            ktk_late_list,
            &list_in(last, &[0x55; 32], 3, &w.request, 5, &w.records)
        ),
        Err(KTK_ERR_SIGNER)
    );
    assert_eq!(
        ffi(
            ktk_late_list,
            &list_in(last, &TERM_SEED, 0, &w.request, 5, &w.records)
        )
        .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        ffi(
            ktk_late_list,
            &list_in(last, &TERM_SEED, 1, &w.request, 5, &w.records)
        ),
        Err(KTK_ERR_NOT_HELD)
    );
    // a record of an older rekey against the newer blob
    let mut x = Writer::default();
    CTX(&mut x).bytes(&last.keeper).bytes(&w.rks[0].wire);
    assert_eq!(ffi(ktk_late_root, &x.done()), Err(KTK_ERR_EPOCH));
}

/// a grow with no path through node 2 since: no list; a removal through node 2 opens the way again
#[test]
fn fail_closed_after_a_grow() {
    let r1 = first_keying(1, &[0]);
    let r2 = rekey(&r1.keeper, 4, &[], &[], 2, &r1.epoch, 4).unwrap();
    let r3 = rekey(&r2.keeper, 1, &[], &[3], 3, &r2.epoch, 5).unwrap();
    let j = join_request(&CID);
    let recs = vec![root(&r1), root(&r2), root(&r3)];
    assert_eq!(
        ffi(ktk_late_list, &list_in(&r3, &TERM_SEED, 3, &j.request, 5, &recs)),
        Err(KTK_ERR_LIVE_ROOT)
    );
    let r1 = first_keying(1, &[0, 1]);
    let r2 = rekey(&r1.keeper, 4, &[], &[], 2, &r1.epoch, 4).unwrap();
    let r3 = rekey(&r2.keeper, 1, &[1], &[], 3, &r2.epoch, 5).unwrap();
    let r4 = rekey(&r3.keeper, 1, &[], &[3], 4, &r3.epoch, 6).unwrap();
    let recs = vec![root(&r1), root(&r2), root(&r3), root(&r4)];
    let o = ffi(ktk_late_list, &list_in(&r4, &TERM_SEED, 3, &j.request, 6, &recs)).unwrap();
    assert_eq!(fields(&fields(&o)[0]).len(), 1);
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let w = world();
    let last = w.rks.last().unwrap();
    let pieces = w.pieces().unwrap();
    let mut root_in = Writer::default();
    CTX(&mut root_in).bytes(&last.keeper).bytes(&last.wire);
    vec![
        ("late_root", ktk_late_root as Ext, root_in.done().to_vec()),
        (
            "late_list",
            ktk_late_list,
            list_in(last, &TERM_SEED, 3, &w.request, 5, &w.records),
        ),
        (
            "late_open",
            ktk_late_open,
            open_in(&w.xw, &w.request, &w.enc, &w.ct, &term_pub(), &pieces, &w.wires()),
        ),
    ]
}
