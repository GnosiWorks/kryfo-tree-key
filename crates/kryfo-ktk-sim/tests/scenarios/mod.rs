//! the stage 1 scenario set, for any chain: the stand-in and the core run the same runs.
#![allow(dead_code)]

use kryfo_ktk_sim::Chain;
use kryfo_ktk_sim::check::Flag;
use kryfo_ktk_sim::plan::{Fault, HOUR, Plan, RelayMode};
use kryfo_ktk_sim::{run, run_plan};
use std::collections::{BTreeMap, BTreeSet};

pub fn replay_is_byte_identical<C: Chain>(make: impl Fn() -> C) {
    for seed in [1u64, 42, 977, 31_337] {
        let a = run(seed, make());
        let b = run(seed, make());
        assert_eq!(a.log, b.log, "seed {seed}");
        assert_eq!(a.digest(), b.digest());
        assert!(a.log.len() > 100, "seed {seed} did too little");
    }
    assert_ne!(run(1, make()).digest(), run(2, make()).digest());
}

/// the faults the planted bugs need do happen
pub fn assert_faults_seen(flags: &BTreeMap<Flag, u32>) {
    for f in [
        Flag::Takeover,
        Flag::DoubleVote,
        Flag::OwnerSameTerm,
        Flag::StaleVoters,
        Flag::Equivocation,
        Flag::OldKeeperWrites,
    ] {
        assert!(
            flags.get(&f).copied().unwrap_or(0) > 0,
            "{f:?} never happened: {flags:?}"
        );
    }
}

pub fn plan(faults: Vec<(u64, Fault)>) -> Plan {
    Plan {
        admins: 4,
        spare: 0,
        members: 2,
        relays: vec![
            RelayMode::Honest,
            RelayMode::Lossy {
                drop: 200,
                dup: 100,
                delay: HOUR,
            },
        ],
        skews: vec![0, 60, -60, 120, -120, 30, -30],
        faults,
    }
}

pub fn takeover_after_keeper_loss<C: Chain>(make: impl Fn() -> C, n: u64) {
    for seed in 0..n {
        let r = run_plan(seed, make(), plan(vec![(10 * HOUR, Fault::KeeperLost)]));
        assert!(r.failure.is_none(), "{}", r.explain());
        assert!(r.flags.contains(&Flag::Takeover), "seed {seed}: no takeover");
    }
}

pub fn stolen_keeper_is_fenced_after_the_lost_report<C: Chain>(make: impl Fn() -> C, n: u64) {
    for seed in 0..n {
        let r = run_plan(seed, make(), plan(vec![(6 * HOUR, Fault::Steal)]));
        assert!(r.failure.is_none(), "{}", r.explain());
        assert!(
            r.flags.contains(&Flag::Takeover) && r.flags.contains(&Flag::OldKeeperWrites),
            "seed {seed}"
        );
    }
}

/// the admin channel cut off from a working keeper while the only relay hides its entries from admins
pub fn false_takeover_heals<C: Chain>(make: impl Fn() -> C, n: u64) {
    for seed in 0..n {
        let mut p = plan(vec![(6 * HOUR, Fault::Partition { secs: 12 * HOUR })]);
        p.relays = vec![RelayMode::WithholdFromAdmins];
        let r = run_plan(seed, make(), p);
        assert!(r.failure.is_none(), "{}", r.explain());
        assert!(r.flags.contains(&Flag::Takeover), "seed {seed}");
    }
}

/// TK-3: the keeper still writes to the relays, so the voters do not vote
pub fn partition_alone_is_no_silence<C: Chain>(make: impl Fn() -> C, n: u64) {
    for seed in 0..n {
        let r = run_plan(
            seed,
            make(),
            plan(vec![(6 * HOUR, Fault::Partition { secs: 12 * HOUR })]),
        );
        assert!(r.failure.is_none(), "{}", r.explain());
        assert!(!r.flags.contains(&Flag::Takeover), "seed {seed}");
    }
}

pub fn relays_withholding_heartbeats_never_start_a_vote<C: Chain>(make: impl Fn() -> C, n: u64) {
    for seed in 0..n {
        let mut p = plan(Vec::new());
        p.relays = vec![RelayMode::WithholdFromAdmins];
        let r = run_plan(seed, make(), p);
        assert!(r.failure.is_none(), "{}", r.explain());
        assert!(
            !r.flags.contains(&Flag::Takeover),
            "seed {seed}: a relay caused a takeover"
        );
    }
}

/// the seed range from `KTK_SEEDS` (`a..b`), else `default`
pub fn seeds(default: &str) -> (u64, u64) {
    let spec = std::env::var("KTK_SEEDS").unwrap_or_else(|_| default.into());
    let (a, b) = spec.split_once("..").expect("KTK_SEEDS is a..b");
    (a.parse().expect("a number"), b.parse().expect("a number"))
}

/// what one seed gave: the failure or difference found, and the flags
pub type Outcome = (Option<String>, BTreeSet<Flag>);

/// one seed on a chain: the invariant failure, if any
pub fn outcome<C: Chain>(seed: u64, c: C) -> Outcome {
    let r = run(seed, c);
    (r.failure.as_ref().map(|_| r.explain()), r.flags)
}

/// runs the range on every core the machine has (`KTK_THREADS` caps it); returns the failing seeds and
/// how often each flag came up
pub fn scan(one: impl Fn(u64) -> Outcome + Sync, (a, b): (u64, u64)) -> (Vec<String>, BTreeMap<Flag, u32>) {
    let n = std::env::var("KTK_THREADS")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |x| x.get()))
        .max(1) as u64;
    let one = &one;
    let mut all: Vec<(u64, Outcome)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..n)
            .map(|k| {
                s.spawn(move || {
                    (a..b)
                        .filter(|seed| seed % n == k)
                        .map(|seed| (seed, one(seed)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter()
            .flat_map(|h| h.join().expect("a scan thread"))
            .collect()
    });
    all.sort_by_key(|x| x.0);
    let mut flags = BTreeMap::new();
    let mut bad = Vec::new();
    for (seed, (fail, fl)) in all {
        if let Some(f) = fail {
            bad.push(format!("seed {seed}: {f}"));
        }
        for f in fl {
            *flags.entry(f).or_insert(0u32) += 1;
        }
    }
    (bad, flags)
}
