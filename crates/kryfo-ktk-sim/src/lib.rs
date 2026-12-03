//! Deterministic simulator for Kryfo Tree Key (KTK). Single thread, seeded.
//!
//! Stage 1 (chain only): owner, keeper, voters, relays, the admin channel, no tree. One seed drives the
//! clock, the network, the faults and every random byte, so a seed replays exactly. The chain under
//! test plugs in through [`chain::Chain`]: [`real::Real`] runs the core, [`standin::StandIn`] a stand-in
//! rule to compare against.
//!
//! Stage 2 ([`tree`]): the key tree on the core, with its own world and the oracle in [`tree_oracle`].

pub mod chain;
pub mod check;
pub mod plan;
pub mod real;
pub mod rng;
pub mod standin;
pub mod tree;
pub mod tree_oracle;
pub mod world;

pub use chain::{Chain, View};
pub use world::{Report, run, run_plan, shrink};
