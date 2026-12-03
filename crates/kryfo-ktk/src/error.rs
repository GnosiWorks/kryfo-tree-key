//! errors carry a code only (LB-1).

/// Why an object was refused. The code is stable; there is never any data attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum Error {
    /// shorter than its lengths say
    Truncated = 1,
    /// bytes left over after the last field
    Trailing = 2,
    /// a length or count above its cap (2.4)
    Cap = 3,
    /// unknown version byte
    Version = 4,
    /// a reserved byte or unused flag bit is not zero
    Reserved = 5,
    /// a field holds a value its rule does not allow
    Value = 6,
    /// text that is not zero-padded or holds a zero before the padding
    Text = 7,
    /// a list that is not sorted ascending or has a repeat
    Order = 8,
    /// an unknown trailer tag, a tag twice or out of order
    Tag = 9,
    /// an entry type a version 1 device must refuse
    RefusedType = 10,
    /// an entry type below 0x80 this version does not know: stop, update needed
    UnknownType = 11,
    /// community id does not match
    Cid = 12,
    /// body length or body hash does not match the body
    Body = 13,
    /// the signature does not verify under SIG-1
    Signature = 14,
    /// a key at issue is not canonical or of small order (2.1)
    KeyAtIssue = 15,
    /// the signer kid names the wrong key
    Signer = 16,
    /// position not allowed for this type, or not after its prev
    Position = 17,
    /// prev does not name the entry it must
    Prev = 18,
    /// epoch id is not the epoch in force after prev
    Epoch = 19,
    /// period field does not follow the clock rules (5.6, 4.1)
    Period = 20,
    /// owner chain commitment does not match
    Commitment = 21,
    /// predecessor id does not match the held rotation
    Predecessor = 22,
    /// a term start that is not valid by FK-0
    TermStart = 23,
    /// votes missing, invalid or below a strict majority
    Votes = 24,
    /// trigger proof missing, invalid or not allowed for this reason
    Trigger = 25,
    /// trailer item not allowed on this entry
    Trailer = 26,
    /// padding is not zero or the object is not one size class
    Padding = 27,
    /// aead open failed
    Aead = 28,
    /// object needs something the caller has not given or the store does not hold
    NotHeld = 29,
    /// a feature this version does not use (co-signatures)
    Unsupported = 30,
    /// fork evidence that does not show a fork
    Evidence = 31,
    /// state blob for another community, another type or another version
    Blob = 32,
    /// descriptor not newer than the one held
    NotNewer = 33,
    /// the root a member derived does not match the key check value
    Kcv = 34,
    /// the X-Wing decapsulation refused the enc (a non-contributory X25519 share)
    Kem = 35,
}

impl Error {
    pub fn code(self) -> u16 {
        self as u16
    }
}

pub type Result<T> = core::result::Result<T, Error>;
