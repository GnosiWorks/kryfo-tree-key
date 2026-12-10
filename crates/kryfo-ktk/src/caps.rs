//! hard caps at the boundary (2.4); a parser checks a length against its cap before it reads.

pub const ENTRY_BODY: usize = 32_768;
pub const ENTRY_TRAILER: usize = 1_024;
pub const REQUEST: usize = 8_192;
pub const REQUESTS_PER_ENTRY: usize = 64;
pub const KEYS_PER_ACTION: usize = 200;
pub const VOTERS: usize = 4;
pub const OWNER_ROTATIONS: u16 = 64;
pub const SETTING_VALUE: usize = 512;
pub const FORK_EVIDENCE_ITEM: usize = 4_096;
pub const DESCRIPTOR: usize = 65_536;
/// an outside object before its owner key's signature (11.4)
pub const OUTSIDE_OBJECT: usize = 65_536;
pub const DESCRIPTOR_STARTS: usize = 5;
pub const ENTITLEMENT: usize = 512;
pub const STATE_BLOB: usize = 64 * 1024 * 1024;
/// an owner start may raise the term by at most this much (FK-0)
pub const MAX_TERM_JUMP: u32 = 1_000;
/// entries further ahead of the caller's clock than this are held, not applied (5.6)
pub const CLOCK_AHEAD: u64 = 3 * 3600;
