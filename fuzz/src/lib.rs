//! shared parts of the cargo-fuzz targets: an input reader that never fails, the fixtures from the vectors,
//! and the c abi calls by family (families.txt)

use std::sync::OnceLock;

use serde_json::Value;

/// reads a fuzz input front to back; past the end it gives zeros and empty slices
pub struct In<'a>(pub &'a [u8]);

impl<'a> In<'a> {
    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }

    pub fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        let b = self.bytes(N);
        a[..b.len()].copy_from_slice(b);
        a
    }

    pub fn u8(&mut self) -> u8 {
        self.arr::<1>()[0]
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.arr())
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.arr())
    }

    pub fn rest(self) -> &'a [u8] {
        self.0
    }
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn a<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().expect("width")
}

/// the vectors the targets take their keys and objects from
pub struct Fix {
    /// term key 1 (vectors 0.2)
    pub tk1: [u8; 32],
    /// V21b: the door's cid, key id, day and seed, the joiner's x-wing seed and its request
    pub door_cid: [u8; 32],
    pub door_kid: [u8; 8],
    pub door_day: u32,
    pub door_seed: [u8; 32],
    pub joiner_seed: [u8; 32],
    pub request: Vec<u8>,
    /// the x-wing public keys of the two seeds, made once: a key generation per run costs more than the run
    pub door_public: [u8; ktk::xwing::PUBLIC_LEN],
    pub joiner_public: [u8; ktk::xwing::PUBLIC_LEN],
    /// parts.json: the chain's cid, its rekeys, the top parts 0 of E2 and of the 03:00 digest, two roots
    pub parts_cid: [u8; 32],
    pub rekeys: Vec<([u8; 32], ktk::rekey::RekeyHeader)>,
    pub top_e2: Vec<u8>,
    pub top_d3: Vec<u8>,
    pub root_e1: [u8; 32],
    pub root_e2: [u8; 32],
    /// V22a: the window end's root (the digest extras key's input)
    pub end_root: [u8; 32],
}

pub fn fix() -> &'static Fix {
    static F: OnceLock<Fix> = OnceLock::new();
    F.get_or_init(|| {
        let v2: Value = serde_json::from_str(include_str!("../../vectors/vectors-0.2.json")).expect("v2");
        let door: Value = serde_json::from_str(include_str!("../../vectors/door/door.json")).expect("door");
        let parts: Value =
            serde_json::from_str(include_str!("../../vectors/parts/parts.json")).expect("parts");
        let days: Value = serde_json::from_str(include_str!("../../vectors/days/days.json")).expect("days");
        let tk1 = ktk::sig::Keypair::from_seed(&a(&v2["keys"]["value"]["term key 1 seed"])).public();
        let d = &door["V21b_door_requests"]["value"];
        let c = &parts["chain"]["value"];
        let rekeys = c["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"]
            .as_array()
            .expect("entries")
            .iter()
            .map(|e| ktk::entry::Entry::parse(&hx(&e["wire"])).expect("entry"))
            .filter(|e| e.header.prefix.etype == 0x0A)
            .map(|e| (e.id(), ktk::rekey::RekeyHeader::parse(&e.body).expect("rekey")))
            .collect();
        let v23 = &parts["V23_parts"]["value"];
        let e2 = &v23["remove leaves 64 and 200 (E2)"];
        Fix {
            tk1,
            door_cid: a(&d["inputs"]["cid"]),
            door_kid: a(&d["inputs"]["door key id"]),
            door_day: d["inputs"]["day"].as_u64().expect("day") as u32,
            door_seed: a(&d["inputs"]["door seed (V18)"]),
            joiner_seed: a(&d["inputs"]["joiner x-wing seed"]),
            request: hx(&d["seals"][0]["request"]),
            door_public: ktk::xwing::public_key(&a(&d["inputs"]["door seed (V18)"])).expect("door key"),
            joiner_public: ktk::xwing::public_key(&a(&d["inputs"]["joiner x-wing seed"]))
                .expect("joiner key"),
            parts_cid: a(&c["cid (V28, history off)"]),
            rekeys,
            top_e2: hx(&e2["parts"][0]),
            top_d3: hx(&parts["V22b_running_digests"]["value"]["hour 3"]["parts"][0]),
            root_e1: a(&v23["first keying (E1)"]["parts root"]),
            root_e2: a(&e2["parts root"]),
            end_root: a(&days["V22a_daily_digest"]["value"]["end root"]),
        }
    })
}

/// the parts.json chain as a member or relay holds it
pub struct Held;

impl ktk::part::Held for Held {
    fn rekey(&self, id: &[u8; 32]) -> Option<(ktk::rekey::RekeyHeader, [u8; 32])> {
        let f = fix();
        f.rekeys.iter().find(|x| x.0 == *id).map(|x| (x.1.clone(), f.tk1))
    }

    fn term_key(&self, rotations: u16, term: u32, signer: &[u8; 8]) -> Option<[u8; 32]> {
        let f = fix();
        (rotations == 0 && term == 1 && ktk::label::kid(&f.tk1) == *signer).then_some(f.tk1)
    }
}

pub type Ext = unsafe extern "C" fn(*const u8, usize, *mut *mut u8, *mut usize) -> i32;

/// every call of the c abi that takes an input, by name
pub fn by_name(n: &str) -> Option<Ext> {
    use kryfo_ktk_ffi::*;
    Some(match n {
        "version" => ktk_version as Ext,
        "store_new" => ktk_store_new,
        "store_insert" => ktk_store_insert,
        "store_state" => ktk_store_state,
        "store_on_chain" => ktk_store_on_chain,
        "door_again" => ktk_door_again,
        "entry_open" => ktk_entry_open,
        "door_key" => ktk_door_key,
        "join_request" => ktk_join_request,
        "door_seal" => ktk_door_seal,
        "door_open" => ktk_door_open,
        "join_packet_open" => ktk_join_packet_open,
        "reply_tag" => ktk_reply_tag,
        "member_info" => ktk_member_info,
        "member_apply" => ktk_member_apply,
        "member_rebuilt" => ktk_member_rebuilt,
        "member_advance" => ktk_member_advance,
        "member_read_auth" => ktk_member_read_auth,
        "epoch_keys" => ktk_epoch_keys,
        "post_key" => ktk_post_key,
        "read_auth_key" => ktk_read_auth_key,
        "keeper_info" => ktk_keeper_info,
        "keeper_first_keying" => ktk_keeper_first_keying,
        "keeper_rekey" => ktk_keeper_rekey,
        "keeper_rebuild_seals" => ktk_keeper_rebuild_seals,
        "keeper_join_packet" => ktk_keeper_join_packet,
        "owner_key" => ktk_owner_key,
        "owner_chain" => ktk_owner_chain,
        "transfer_prepare" => ktk_transfer_prepare,
        "transfer_pin" => ktk_transfer_pin,
        "transfer_sign" => ktk_transfer_sign,
        "transfer_check_file" => ktk_transfer_check_file,
        "keeper_due" => ktk_keeper_due,
        "keeper_prepare" => ktk_keeper_prepare,
        "keeper_heartbeat" => ktk_keeper_heartbeat,
        "keeper_apply" => ktk_keeper_apply,
        "keeper_rekeyed" => ktk_keeper_rekeyed,
        "keeper_removal" => ktk_keeper_removal,
        "keeper_door_check" => ktk_keeper_door_check,
        "keeper_dispute" => ktk_keeper_dispute,
        "dispute_check" => ktk_dispute_check,
        "keeper_signer_check" => ktk_keeper_signer_check,
        "door_rollover_check" => ktk_door_rollover_check,
        "request_sign" => ktk_request_sign,
        "rollover_request" => ktk_rollover_request,
        "term_key_new" => ktk_term_key_new,
        "lost_report_sign" => ktk_lost_report_sign,
        "term_start_owner" => ktk_term_start_owner,
        "term_start_quorum" => ktk_term_start_quorum,
        "descriptor_check" => ktk_descriptor_check,
        "descriptor_newer" => ktk_descriptor_newer,
        "descriptor_sign" => ktk_descriptor_sign,
        "capsule_seal" => ktk_capsule_seal,
        "capsule_open" => ktk_capsule_open,
        "digest_check" => ktk_digest_check,
        "vote_sign" => ktk_vote_sign,
        "hand_off_sign" => ktk_hand_off_sign,
        "post_seal" => ktk_post_seal,
        "post_open" => ktk_post_open,
        "keeper_window_open" => ktk_keeper_window_open,
        "keeper_digest" => ktk_keeper_digest,
        "member_digest" => ktk_member_digest,
        "missed_keys" => ktk_missed_keys,
        "checkpoint_read" => ktk_checkpoint_read,
        "parts_sign" => ktk_parts_sign,
        "part_open" => ktk_part_open,
        "keeper_checkpoint" => ktk_keeper_checkpoint,
        "card_sign" => ktk_card_sign,
        "card_check" => ktk_card_check,
        "mod_request" => ktk_mod_request,
        "mod_open" => ktk_mod_open,
        "mod_answer" => ktk_mod_answer,
        "mod_answer_open" => ktk_mod_answer_open,
        "keeper_entry" => ktk_keeper_entry,
        "keeper_repair_stamp" => ktk_keeper_repair_stamp,
        "keeper_repair" => ktk_keeper_repair,
        "continuity_check" => ktk_continuity_check,
        "keeper_certificates" => ktk_keeper_certificates,
        "genesis" => ktk_genesis,
        "keeper_mention_seed" => ktk_keeper_mention_seed,
        "owner_pq_keys" => ktk_owner_pq_keys,
        "descriptor_newer_at" => ktk_descriptor_newer_at,
        "descriptor_current" => ktk_descriptor_current,
        "heartbeat_newest" => ktk_heartbeat_newest,
        "digest_newest" => ktk_digest_newest,
        "log_request" => ktk_log_request,
        "log_open" => ktk_log_open,
        "log_page" => ktk_log_page,
        "log_page_open" => ktk_log_page_open,
        "late_root" => ktk_late_root,
        "late_list" => ktk_late_list,
        "late_open" => ktk_late_open,
        "outside_sign" => ktk_outside_sign,
        _ => return None,
    })
}

/// the calls of one family, in the order of families.txt
pub fn family(name: &str) -> &'static [(&'static str, Ext)] {
    static ALL: OnceLock<Vec<(String, Vec<(&'static str, Ext)>)>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        include_str!("../families.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let (f, calls) = l.split_once(':').expect("family: calls");
                let calls = calls
                    .split_whitespace()
                    .map(|c| {
                        let c: &'static str = Box::leak(c.to_string().into_boxed_str());
                        (c, by_name(c).unwrap_or_else(|| panic!("no call {c}")))
                    })
                    .collect();
                (f.trim().to_string(), calls)
            })
            .collect()
    });
    all.iter()
        .find(|x| x.0 == name)
        .map(|x| x.1.as_slice())
        .expect("family")
}

/// one call: an output or a refusal code, never a panic at the boundary (98), an internal failure (99) or
/// an unknown code; an error hands out no buffer
pub fn call(name: &str, f: Ext, inp: &[u8]) {
    let mut p: *mut u8 = std::ptr::null_mut();
    let mut n = 0usize;
    // SAFETY: inp is a live slice, p and n are writable locals
    let rc = unsafe { f(inp.as_ptr(), inp.len(), &mut p, &mut n) };
    let sound = rc == 0 || (1..=35).contains(&rc) || [90, 91, 92, 93, 94, 95].contains(&rc);
    if !sound {
        eprintln!("ktk_{name} gave {rc} on {} input bytes", inp.len());
        panic!("ktk_{name} gave {rc}");
    }
    if rc != 0 {
        assert!(p.is_null() && n == 0, "ktk_{name}: an error hands out no buffer");
        return;
    }
    if !p.is_null() {
        // SAFETY: on success p holds n bytes made by the call; read once, then freed once
        let v = unsafe { std::slice::from_raw_parts(p, n) };
        std::hint::black_box(v);
        // SAFETY: p and n as the call handed them out
        unsafe { kryfo_ktk_ffi::ktk_free(p, n) };
    } else {
        assert_eq!(n, 0, "ktk_{name}: no buffer, no length");
    }
}

/// a family target's input: the first byte picks the call. below 0x80 the rest goes in as it is; from 0x80
/// on the rest is fields with a u16 LE length each, framed here with the abi's u32 lengths, so a cut or a
/// grown field keeps every later one in place
pub fn run_family(name: &str, data: &[u8]) {
    let calls = family(name);
    let mut i = In(data);
    let sel = i.u8();
    let (c, f) = calls[usize::from(sel & 0x7f) % calls.len()];
    if sel & 0x80 == 0 {
        call(c, f, i.rest());
        return;
    }
    let mut framed = Vec::with_capacity(data.len() + 64);
    while !i.0.is_empty() {
        let n = usize::from(i.u16());
        let b = i.bytes(n);
        framed.extend_from_slice(&(b.len() as u32).to_le_bytes());
        framed.extend_from_slice(b);
    }
    call(c, f, &framed);
}
