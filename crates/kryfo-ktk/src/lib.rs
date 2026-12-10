//! Kryfo Tree Key (KTK) core: bytes in, bytes out. No network, no clock, no storage and no randomness of
//! its own: time and random bytes are inputs, state goes in and out as bytes.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod adminlog;
pub mod bans;
pub mod caps;
pub mod capsule;
pub mod card;
pub mod certificate;
pub mod checkpoint;
pub mod codec;
pub mod descriptor;
pub mod digest;
pub mod dispute;
pub mod door;
pub mod entry;
pub mod epoch;
pub mod error;
pub mod evidence;
pub mod fork;
pub mod heartbeat;
pub mod keeper;
pub mod label;
pub mod latelist;
pub mod missed;
pub mod modroute;
pub mod newest;
pub mod notice;
pub mod outside;
pub mod owner;
pub mod part;
pub mod post;
pub mod rekey;
pub mod request;
pub mod sets;
pub mod sig;
pub mod term;
pub mod tree;
pub mod types;
pub mod window;
pub mod wrap;
pub mod xwing;

pub use error::{Error, Result};
