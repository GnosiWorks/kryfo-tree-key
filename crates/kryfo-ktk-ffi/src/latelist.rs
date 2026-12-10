//! late member keys of a moved group (spec 18 O-5): the keeper's records and list, the member's checks. the
//! `tl` goes over the pairwise session only, in 12,288 B pieces

use ktk::door::{JoinPacket, Request};
use ktk::entry::Entry;
use ktk::latelist::{self, HeaderRef, KeeperInput, MAX_ENTRIES, MAX_PIECES, MemberInput, Record};
use ktk::sig::Keypair;
use ktk::xwing::ENC_LEN;
use zeroize::Zeroizing;

use crate::door::history;
use crate::tree::{Keeper, mode};
use crate::wire::{Reader, Writer};
use crate::{Code, KTK_ERR_LIVE_ROOT, Out, VALUE};

/// in: cid, community type u32, history u32, keeper blob, rekey entry (wire: the keeper's newest, as
/// ktk_keeper_first_keying or ktk_keeper_rekey gave it). out: record (131 B)
pub(crate) fn late_root(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let k = Keeper::from_blob(r.bytes()?, &cid, m, h)?;
    let e = Entry::parse(r.bytes()?)?;
    r.end()?;
    let newest = k.newest_rekey()?;
    if e.id() != newest.epoch {
        return Err(ktk::Error::Epoch.into());
    }
    let rec = Record::of(&cid, &e, &newest.root)?;
    let mut w = Writer::default();
    w.bytes(&rec.encode());
    Ok(w.done())
}

/// in: cid, community type u32, history u32, keeper blob (after the late join's own path rekey), term key
/// seed, leaf u32, request (the late member's join request), period u32 (its join packet's), now u64, list of
/// records. out: list of pieces
pub(crate) fn late_list(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let k = Keeper::from_blob(r.bytes()?, &cid, m, h)?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let leaf = r.u32()?;
    let req = Request::parse(r.bytes()?)?;
    let period = r.u32()?;
    let now = r.u64()?;
    let recs = r.list(MAX_ENTRIES + 1)?;
    r.end()?;
    if !matches!(req, Request::Join(_)) {
        return Err(VALUE);
    }
    if req.cid() != &cid {
        return Err(ktk::Error::Cid.into());
    }
    req.verify()?;
    let records = recs
        .into_iter()
        .map(Record::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let term = Keypair::from_seed(&seed);
    let (newest, _) = k.newest()?;
    let rh = req.hash();
    let x = KeeperInput {
        tree: &k.tree,
        newest: &newest,
        term: &term,
        leaf,
        request_hash: &rh,
        period,
        now,
    };
    latelist::keeper_checks(&x, &records)?;
    if latelist::live_root(&k.tree, &records[..records.len() - 1], period)? {
        return Err(Code(KTK_ERR_LIVE_ROOT));
    }
    let tl = Zeroizing::new(latelist::keeper_build(&x, &records)?);
    let mut w = Writer::default();
    w.list(latelist::cut(&tl)?);
    Ok(w.done())
}

/// in: cid, history u32, x-wing seed, request, enc, ciphertext (the join packet, as for
/// ktk_join_packet_open), term key, list of pieces, list of rekey entries (wire). out: list of entries (68 B)
pub(crate) fn late_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let s: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let req = Request::parse(r.bytes()?)?;
    let enc: [u8; ENC_LEN] = r.array()?;
    let ct = r.bytes()?;
    let term = r.array()?;
    let pieces = r.list(MAX_PIECES)?;
    let wires = r.list(MAX_ENTRIES + 1)?;
    r.end()?;
    if req.cid() != &cid {
        return Err(ktk::Error::Cid.into());
    }
    let p = JoinPacket::open(&s, &req, &enc, ct, &term, h)?;
    let tl = Zeroizing::new(latelist::join(&pieces)?);
    let headers = wires
        .into_iter()
        .map(|w| HeaderRef::checked(&cid, &term, w))
        .collect::<Result<Vec<_>, _>>()?;
    let leaf_key: Zeroizing<[u8; 32]> = Zeroizing::new(*p.path.first().ok_or(VALUE)?);
    let x = MemberInput {
        cid: &cid,
        er: &p.er,
        request_hash: &p.request_hash,
        leaf_key: &leaf_key,
        term: &term,
    };
    let es = latelist::open(&x, &tl, &headers)?;
    let items: Vec<Zeroizing<Vec<u8>>> = es
        .iter()
        .map(|e| {
            let mut v = Zeroizing::new(Vec::with_capacity(latelist::ENTRY_LEN));
            v.extend_from_slice(&e.epoch);
            v.extend_from_slice(&e.period.to_be_bytes());
            v.extend_from_slice(&*e.root);
            v
        })
        .collect();
    let mut w = Writer::default();
    w.list(items.iter().map(|v| v.as_slice()));
    Ok(w.done())
}
