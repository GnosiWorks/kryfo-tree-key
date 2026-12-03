//! stage 1: replay, the property checks on the stand-in rule, and the two rejected draft rules caught.

mod scenarios;

use kryfo_ktk_sim::plan::Plan;
use kryfo_ktk_sim::rng::{self, Rng, block};
use kryfo_ktk_sim::standin::{StandIn, Variant};
use kryfo_ktk_sim::{run, shrink};

/// seeds per test run; the ignored `scan` runs more
const SEEDS: u64 = 150;
/// the planted bugs must show within this many seeds
const HUNT: u64 = 1000;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn chacha20_rfc8439_keystream() {
    // RFC 8439 2.4.2: key 00..1f, nonce 000000000000004a00000000, counter from 1
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = unhex("000000000000004a00000000").try_into().unwrap();
    let want = unhex(
        "224f51f3401bd9e12fde276fb8631ded8c131f823d2c06
         e27e4fcaec9ef3cf788a3b0aa372600a92b57974cded2b
         9334794cba40c63e34cdea212c4cf07d41b769a6749f3f
         630f4122cafe28ec4dc47e26d4346d70b98c73f3e9c53a
         c40c5945398b6eda1a832c89c167eacd901d7e2bf363",
    );
    let mut got = block(&key, 1, &nonce).to_vec();
    got.extend_from_slice(&block(&key, 2, &nonce));
    assert_eq!(&got[..want.len()], &want[..]);
}

#[test]
fn rng_streams_differ_and_repeat() {
    let a: [u8; 32] = Rng::new(7, rng::WORLD).bytes();
    let b: [u8; 32] = Rng::new(7, rng::WORLD).bytes();
    let c: [u8; 32] = Rng::new(7, rng::CHECK).bytes();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

fn spec() -> StandIn {
    StandIn::new(Variant::Spec)
}

#[test]
fn replay_is_byte_identical() {
    scenarios::replay_is_byte_identical(spec);
}

#[test]
fn spec_rule_clean_on_many_seeds() {
    let (bad, flags) = scenarios::scan(|s| scenarios::outcome(s, spec()), (0, SEEDS));
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    scenarios::assert_faults_seen(&flags);
}

fn first_failure(v: Variant) -> Option<(u64, &'static str)> {
    (0..HUNT).find_map(|seed| run(seed, StandIn::new(v)).failure.map(|f| (seed, f.inv)))
}

/// since amendment 17 point 1 can catch walk-lower before the fence does, so the fence is hunted on
/// its own seed
#[test]
fn walk_lower_is_caught_by_the_fence() {
    let (seed, inv) = first_failure(Variant::WalkLower).expect("walk-lower not caught");
    assert!(["16 fence", "1 top start"].contains(&inv), "seed {seed}: {inv}");
    let seed = (0..HUNT)
        .find(|s| run(*s, StandIn::new(Variant::WalkLower)).failure.map(|f| f.inv) == Some("16 fence"))
        .expect("walk-lower never crosses the fence");
    let spec = run(seed, StandIn::new(Variant::Spec));
    assert!(spec.failure.is_none(), "{}", spec.explain());
    let small = shrink(seed, || StandIn::new(Variant::WalkLower)).unwrap();
    assert_eq!(small.failure.unwrap().inv, "16 fence");
    assert!(small.plan.faults.len() <= Plan::draw(seed).faults.len());
}

#[test]
fn any_term_is_caught_by_authority() {
    let (seed, inv) = first_failure(Variant::AnyTerm).expect("any-term not caught");
    assert_eq!(inv, "7 authority", "seed {seed}");
    let spec = run(seed, StandIn::new(Variant::Spec));
    assert!(spec.failure.is_none(), "{}", spec.explain());
}

#[test]
fn takeover_after_keeper_loss() {
    scenarios::takeover_after_keeper_loss(spec, 20);
}

#[test]
fn stolen_keeper_is_fenced_after_the_lost_report() {
    scenarios::stolen_keeper_is_fenced_after_the_lost_report(spec, 20);
}

#[test]
fn false_takeover_heals() {
    scenarios::false_takeover_heals(spec, 20);
}

#[test]
fn partition_alone_is_no_silence() {
    scenarios::partition_alone_is_no_silence(spec, 20);
}

#[test]
fn relays_withholding_heartbeats_never_start_a_vote() {
    scenarios::relays_withholding_heartbeats_never_start_a_vote(spec, 20);
}

/// longer runs: `KTK_SEEDS=0..10000 cargo test --release -- --ignored scan`
#[test]
#[ignore]
fn scan() {
    let (bad, _) = scenarios::scan(|s| scenarios::outcome(s, spec()), scenarios::seeds("0..1000"));
    assert!(bad.is_empty(), "{} failing seeds:\n{}", bad.len(), bad.join("\n"));
}
