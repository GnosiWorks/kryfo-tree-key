//! stage 2: the key tree on the core. seeds replay exactly, the tree invariants hold on random and fixed
//! runs in both modes and both history settings, and each planted bug is caught.

use kryfo_ktk::tree::{History, Mode};
use kryfo_ktk_sim::plan::HOUR;
use kryfo_ktk_sim::tree::{Bug, Fault, Relay, TreePlan, TreeReport, run_tree, run_tree_plan, shrink_tree};
use std::collections::{BTreeMap, BTreeSet};

/// seeds per test run, the ignored `tree_scan` runs more
const SEEDS: u64 = 64;
/// seeds per fixed shape
const RUNS: u64 = 6;
/// a planted bug must show within this many seeds
const HUNT: u64 = 24;

type Scan = (Vec<String>, BTreeMap<&'static str, u64>);

fn threads() -> u64 {
    std::env::var("KTK_THREADS")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |x| x.get()))
        .max(1) as u64
}

fn scan(a: u64, b: u64, plan: impl Fn(u64) -> TreePlan + Sync) -> Scan {
    let n = threads();
    let plan = &plan;
    let mut all: Vec<TreeReport> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..n)
            .map(|k| {
                s.spawn(move || {
                    (a..b)
                        .filter(|seed| seed % n == k)
                        .map(|seed| run_tree_plan(seed, plan(seed)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter()
            .flat_map(|h| h.join().expect("a scan thread"))
            .collect()
    });
    all.sort_by_key(|r| r.seed);
    let mut stats = BTreeMap::new();
    let mut bad = Vec::new();
    for r in all {
        if let Some(f) = r.failure() {
            bad.push(format!(
                "seed {}: {} ({}), broken {:?}",
                r.seed,
                f.inv,
                f.detail,
                r.broken()
            ));
        }
        for (k, v) in r.stats {
            *stats.entry(k).or_insert(0) += v;
        }
    }
    (bad, stats)
}

fn clean(s: &Scan) {
    assert!(s.0.is_empty(), "{} failing seeds:\n{}", s.0.len(), s.0.join("\n"));
}

fn seen(s: &Scan, what: &[&str]) {
    for w in what {
        assert!(
            s.1.get(w).copied().unwrap_or(0) > 0,
            "{w} never happened: {:?}",
            s.1
        );
    }
}

/// a busy community: churn, bans, joins, an admin, lossy and corrupting relays, two forks
fn busy(mode: Mode, history: History) -> TreePlan {
    TreePlan {
        mode,
        history,
        depth: 2,
        members: 4,
        outsiders: 5,
        admins: 1,
        relays: vec![
            Relay::Honest,
            Relay::Lossy {
                drop: 200,
                dup: 150,
                delay: HOUR,
            },
            Relay::Corrupt { per_mille: 100 },
        ],
        churn: 40,
        bans: 300,
        joins: 80,
        rebuild: 20,
        faults: vec![
            (
                10 * HOUR,
                Fault::Fork {
                    back: 1,
                    secs: 3 * HOUR,
                },
            ),
            (
                20 * HOUR,
                Fault::DeviceOffline {
                    dev: 2,
                    secs: 5 * HOUR,
                },
            ),
            (
                30 * HOUR,
                Fault::Fork {
                    back: 0,
                    secs: 2 * HOUR,
                },
            ),
            (36 * HOUR, Fault::KeeperOffline { secs: 3 * HOUR }),
        ],
        replay: false,
        bug: None,
    }
}

#[test]
fn tree_replay_is_identical() {
    for seed in [1u64, 7, 99, 4242] {
        let a = run_tree(seed);
        let b = run_tree(seed);
        assert_eq!(a.log, b.log, "seed {seed}");
        assert_eq!(a.epochs, b.epochs, "seed {seed}");
        assert!(a.epochs.len() > 3, "seed {seed} did too little");
    }
    assert_ne!(run_tree(1).epochs, run_tree(2).epochs);
}

#[test]
fn tree_clean_on_many_seeds() {
    let s = scan(0, SEEDS, TreePlan::draw);
    clean(&s);
    seen(
        &s,
        &[
            "fork",
            "repair",
            "grow",
            "rebuild",
            "private join rekey",
            "public join",
            "removed devices checked",
            "history off joiners checked",
            "joiner walked to the first keying",
        ],
    );
}

#[test]
fn private_history_off() {
    let s = scan(0, RUNS, |_| busy(Mode::Private, History::Off));
    clean(&s);
    seen(
        &s,
        &[
            "private join rekey",
            "history off joiners checked",
            "joiner after more than 50 posts",
            "member moved to the repaired line",
            "pooled removal checks",
        ],
    );
}

#[test]
fn public_history_off() {
    let s = scan(0, RUNS, |_| busy(Mode::Public, History::Off));
    clean(&s);
    seen(
        &s,
        &[
            "public join",
            "public join rekey",
            "history off joiners checked",
            "public joiner opened posts of its period",
            "member followed a grow",
        ],
    );
}

#[test]
fn private_history_on_walks_back() {
    let s = scan(0, RUNS, |_| busy(Mode::Private, History::On));
    clean(&s);
    seen(
        &s,
        &[
            "private join rekey",
            "joiner walked to the first keying",
            "history links walked",
            "voided links opened",
        ],
    );
}

#[test]
fn public_history_on_walks_back() {
    let s = scan(0, RUNS, |_| busy(Mode::Public, History::On));
    clean(&s);
    seen(
        &s,
        &[
            "public join",
            "joiner walked to the first keying",
            "voided links opened",
        ],
    );
}

/// depth 7 and 8: members fetch the top part and their own bucket only
#[test]
fn deep_trees_fetch_their_bucket() {
    let s = scan(0, RUNS, |seed| TreePlan {
        depth: 7 + (seed % 2) as u8,
        members: 9,
        outsiders: 6,
        admins: 0,
        ..busy(
            if seed % 4 < 2 { Mode::Private } else { Mode::Public },
            History::Off,
        )
    });
    clean(&s);
    seen(&s, &["member fetched its bucket only", "repair"]);
}

/// both keepers write on one prev, members split, the repair brings everyone to one root and the second
/// keeper's state opens nothing after it
#[test]
fn forks_repair_and_fence() {
    let s = scan(0, 2 * RUNS, |seed| {
        let m = if seed % 2 == 0 {
            Mode::Private
        } else {
            Mode::Public
        };
        let h = if seed % 4 < 2 { History::On } else { History::Off };
        TreePlan {
            faults: vec![
                (
                    6 * HOUR,
                    Fault::Fork {
                        back: 2,
                        secs: 5 * HOUR,
                    },
                ),
                (
                    20 * HOUR,
                    Fault::Fork {
                        back: 0,
                        secs: 4 * HOUR,
                    },
                ),
                (34 * HOUR, Fault::Fork { back: 1, secs: HOUR }),
            ],
            ..busy(m, h)
        }
    });
    clean(&s);
    seen(
        &s,
        &[
            "fork",
            "repair",
            "member moved to the repaired line",
            "read fence checks",
            "join sent again",
        ],
    );
}

/// every relay mode at once: pieces dropped, duplicated, delayed past later rekeys, corrupted, a relay
/// behind, one that keeps the first rekey per prev, one that withholds from a device
#[test]
fn hostile_relays() {
    let s = scan(0, RUNS, |seed| TreePlan {
        relays: vec![
            Relay::Lossy {
                drop: 350,
                dup: 300,
                delay: 2 * HOUR,
            },
            Relay::Corrupt { per_mille: 250 },
            if seed % 2 == 0 {
                Relay::KeepFirst
            } else {
                Relay::Behind { lag: 4 * HOUR }
            },
            Relay::Withhold { victim: 1 },
        ],
        ..busy(
            if seed % 2 == 0 {
                Mode::Private
            } else {
                Mode::Public
            },
            History::Off,
        )
    });
    clean(&s);
    seen(
        &s,
        &[
            "piece dropped",
            "piece duplicated",
            "bad part refused",
            "rekey before its prev",
        ],
    );
}

/// a keeper-capable admin holds the whole tree: its removal is a rebuild, and its copy opens nothing after
#[test]
fn admin_removal_rebuilds() {
    let s = scan(0, RUNS, |seed| TreePlan {
        admins: 2,
        churn: 80,
        ..busy(
            if seed % 2 == 0 {
                Mode::Private
            } else {
                Mode::Public
            },
            History::On,
        )
    });
    clean(&s);
    seen(&s, &["admin removed, rebuild", "removed devices checked"]);
}

fn caught(bug: Bug, history: History, inv: &str) {
    let mut found = None;
    for seed in 0..HUNT {
        let mode = if seed % 2 == 0 {
            Mode::Private
        } else {
            Mode::Public
        };
        let p = TreePlan {
            bug: Some(bug),
            ..busy(mode, history)
        };
        let r = run_tree_plan(seed, p);
        if r.broken().contains(inv) {
            found = Some(seed);
            break;
        }
    }
    let seed = found.unwrap_or_else(|| panic!("{bug:?} not caught as {inv} in {HUNT} seeds"));
    let mode = if seed % 2 == 0 {
        Mode::Private
    } else {
        Mode::Public
    };
    let p = TreePlan {
        bug: Some(bug),
        ..busy(mode, history)
    };
    let r = shrink_tree(seed, p).expect("still fails");
    assert!(r.failure().is_some(), "{}", r.explain());
}

#[test]
fn planted_leaked_path_is_caught() {
    caught(Bug::LeakPath, History::Off, "5 removal works");
    caught(Bug::LeakPath, History::On, "5 removal works");
}

#[test]
fn planted_wide_window_is_caught() {
    caught(Bug::WideWindow, History::Off, "6 history off joiners");
}

#[test]
fn planted_dropped_wrap_is_caught() {
    caught(Bug::DropWrap, History::Off, "4 keys agree");
    caught(Bug::DropWrap, History::On, "4 keys agree");
}

#[test]
fn planted_missing_repair_is_caught() {
    caught(Bug::NoRepair, History::Off, "13 members converge");
}

fn replayed(seed: u64) -> TreePlan {
    TreePlan {
        replay: true,
        churn: 80,
        faults: vec![
            (
                8 * HOUR,
                Fault::Fork {
                    back: 0,
                    secs: 4 * HOUR,
                },
            ),
            (
                24 * HOUR,
                Fault::Fork {
                    back: 0,
                    secs: 4 * HOUR,
                },
            ),
        ],
        ..busy(
            if seed.is_multiple_of(2) {
                Mode::Private
            } else {
                Mode::Public
            },
            History::Off,
        )
    }
}

fn replay_seeds() -> u64 {
    std::env::var("KTK_REPLAY_SEEDS")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(64)
}

/// the second keeper's random source replays the keeper's, so both branches draw the same
/// fresh keys. a member removed on one branch and kept on the other reaches nothing of the first branch
/// after its removal, and the second keeper's state nothing after the repair (5, 21, and the rest but 22)
#[test]
fn replayed_draws_across_a_fork() {
    let mut bad = Vec::new();
    for seed in 0..replay_seeds() {
        let r = run_tree_plan(seed, replayed(seed));
        let other: Vec<&str> = r.broken().into_iter().filter(|i| !i.starts_with("22")).collect();
        if !other.is_empty() {
            bad.push(format!("seed {seed}: {other:?}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// the operation binds the period and the held keys under the wraps
/// too, so one replayed draw on one prev with the same shape no longer gives two epochs one root, salt and
/// history secret (seed 8 of `replayed`: rebuilds at periods 12 and 13 removing the same leaf)
#[test]
fn replayed_draws_keep_epoch_keys_unique() {
    let s = scan(0, replay_seeds(), replayed);
    clean(&s);
}

/// the long scan: `KTK_SEEDS` seeds (default 5,000) from `KTK_FROM`
#[test]
#[ignore = "long: run with --ignored"]
fn tree_scan() {
    let env = |k: &str, d: u64| std::env::var(k).ok().and_then(|x| x.parse().ok()).unwrap_or(d);
    let from = env("KTK_FROM", 0);
    let s = scan(from, from + env("KTK_SEEDS", 5_000), TreePlan::draw);
    let broken: BTreeSet<&str> = s.0.iter().map(|x| x.as_str()).collect();
    eprintln!("stats {:?}", s.1);
    assert!(
        s.0.is_empty(),
        "{} failing seeds:\n{}",
        s.0.len(),
        broken.into_iter().collect::<Vec<_>>().join("\n")
    );
}

/// prints one seed's run: `KTK_SEED=n cargo test --release --test tree explain_seed -- --ignored --nocapture`
#[test]
#[ignore = "a tool, not a test"]
fn explain_seed() {
    let seed = std::env::var("KTK_SEED")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    // KTK_BUSY=private-off and the like runs the busy plan instead of the drawn one
    let r = match std::env::var("KTK_BUSY").ok().as_deref() {
        Some("replayed") => run_tree_plan(seed, replayed(seed)),
        Some(b) => {
            let m = if b.starts_with("private") {
                Mode::Private
            } else {
                Mode::Public
            };
            let h = if b.ends_with("on") {
                History::On
            } else {
                History::Off
            };
            let mut p = busy(m, h);
            if let Some(d) = std::env::var("KTK_DEPTH").ok().and_then(|x| x.parse().ok()) {
                (p.depth, p.members, p.outsiders, p.admins) = (d, 9, 6, 0);
            }
            run_tree_plan(seed, p)
        }
        None => run_tree(seed),
    };
    let n = std::env::var("KTK_LINES")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(usize::MAX);
    eprintln!("seed {seed} plan {:?}", r.plan);
    for f in &r.failures {
        eprintln!("invariant {} at {}: {}", f.inv, f.time / 60, f.detail);
    }
    for l in r.log.iter().take(n) {
        eprintln!("{l}");
    }
}
