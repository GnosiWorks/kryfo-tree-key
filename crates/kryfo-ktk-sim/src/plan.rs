//! the fault plan of one run, drawn from the seed swarm style: each run picks its own mix, so some runs
//! are all crashes and others all relay trouble (swarm testing).

use crate::rng::{self, Rng};

pub const MIN: u64 = 60;
pub const HOUR: u64 = 3600;
/// faults happen in this window; after it comes the recovery period with faults off
pub const FAULTS_END: u64 = 48 * HOUR;
pub const END: u64 = 72 * HOUR;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayMode {
    Honest,
    /// per mille dropped and duplicated, extra delay up to `delay` seconds (so it reorders)
    Lossy {
        drop: u64,
        dup: u64,
        delay: u64,
    },
    /// serves only what it has held for `lag` seconds
    Behind {
        lag: u64,
    },
    /// stores only the first entry seen at a position (what RL-7 forbids); never the home relay
    KeepFirst,
    /// serves no entries to one device (split view)
    Withhold {
        victim: usize,
    },
    /// serves no entries to keeper-capable admins, while the admin channel works (invariant 18)
    WithholdFromAdmins,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// the keeper in force goes offline for a while
    KeeperOffline { secs: u64 },
    /// the keeper in force is gone for good
    KeeperLost,
    /// the admin channel is cut off from the keeper in force, relays still work
    Partition { secs: u64 },
    /// the keeper in force restores a backup this old and writes before it syncs
    Restore { age: u64 },
    /// the keeper device is copied to the adversary, which writes on; a lost report follows
    Steal,
    /// at the next takeover, voters are made to sign a second start at the same term
    DoubleVote,
    /// at the next takeover, the owner signs a start at the same term
    OwnerSameTerm,
    /// the owner signs a new term start; `replace` names a new voter set, and the replaced voters then
    /// sign a high term on an old base
    OwnerStart { replace: bool },
    /// the owner on two devices: two owner starts at one term
    OwnerTwice,
    /// a quorum start with too few votes, published anyway
    NoQuorumStart,
    /// any device offline for a while
    DeviceOffline { dev: usize, secs: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// keeper-capable admins in the first term, the keeper included (2 to 5)
    pub admins: usize,
    /// keeper-capable admins outside the first voter set
    pub spare: usize,
    pub members: usize,
    pub relays: Vec<RelayMode>,
    /// clock skew per device, seconds
    pub skews: Vec<i64>,
    /// (seconds from the start, fault), in time order
    pub faults: Vec<(u64, Fault)>,
}

impl Plan {
    pub fn devices(&self) -> usize {
        1 + self.admins + self.spare + self.members
    }

    pub fn draw(seed: u64) -> Plan {
        let mut r = Rng::new(seed, rng::PLAN);
        let admins = r.range(2, 5) as usize;
        let spare = r.range(0, 1) as usize;
        let members = r.range(1, 3) as usize;
        let n = 1 + admins + spare + members;
        let mut relays = Vec::new();
        for i in 0..r.range(1, 3) {
            let m = match r.below(if i == 0 { 5 } else { 6 }) {
                0 => RelayMode::Honest,
                1 => RelayMode::Lossy {
                    drop: r.range(0, 300),
                    dup: r.range(0, 200),
                    delay: r.range(0, 3 * HOUR),
                },
                2 => RelayMode::Behind {
                    lag: r.range(HOUR, 8 * HOUR),
                },
                3 => RelayMode::Withhold {
                    victim: r.below(n as u64) as usize,
                },
                4 => RelayMode::WithholdFromAdmins,
                _ => RelayMode::KeepFirst,
            };
            relays.push(m);
        }
        let wild = r.chance(250);
        let skews = (0..n)
            .map(|_| {
                if wild && r.chance(200) {
                    if r.chance(500) {
                        4 * HOUR as i64
                    } else {
                        -(4 * HOUR as i64)
                    }
                } else {
                    r.range(0, 60 * MIN) as i64 - 30 * MIN as i64
                }
            })
            .collect();
        // swarm: each run weights every fault kind on its own
        let w: Vec<u64> = (0..11)
            .map(|_| if r.chance(400) { 0 } else { r.range(1, 10) })
            .collect();
        let total: u64 = w.iter().sum::<u64>().max(1);
        let mut faults = Vec::new();
        for _ in 0..r.range(0, 7) {
            let at = r.range(2 * HOUR, FAULTS_END);
            let mut x = r.below(total);
            let mut k = 0;
            while k < 10 && x >= w[k] {
                x -= w[k];
                k += 1;
            }
            let f = match k {
                0 => Fault::KeeperOffline {
                    secs: r.range(HOUR, 20 * HOUR),
                },
                1 => Fault::KeeperLost,
                2 => Fault::Partition {
                    secs: r.range(HOUR, 20 * HOUR),
                },
                3 => Fault::Restore {
                    age: r.range(HOUR, 12 * HOUR),
                },
                4 => Fault::Steal,
                5 => Fault::DoubleVote,
                6 => Fault::OwnerSameTerm,
                7 => Fault::OwnerStart {
                    replace: r.chance(600),
                },
                8 => Fault::OwnerTwice,
                9 => Fault::NoQuorumStart,
                _ => Fault::DeviceOffline {
                    dev: r.below(n as u64) as usize,
                    secs: r.range(HOUR, 30 * HOUR),
                },
            };
            faults.push((at, f));
        }
        faults.sort_by_key(|x| x.0);
        Plan {
            admins,
            spare,
            members,
            relays,
            skews,
            faults,
        }
    }
}
