//! fixed field encoding (1.1): big-endian integers, no optional fields, nothing left over.

use crate::error::{Error, Result};
use alloc::vec::Vec;

pub struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, at: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.b.len() - self.at
    }

    pub fn offset(&self) -> usize {
        self.at
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::Truncated);
        }
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.bytes(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Value),
        }
    }

    /// a length field checked against its cap before anything is read
    pub fn len_u16(&mut self, cap: usize) -> Result<usize> {
        let n = self.u16()? as usize;
        if n > cap {
            return Err(Error::Cap);
        }
        Ok(n)
    }

    pub fn len_u32(&mut self, cap: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n > cap {
            return Err(Error::Cap);
        }
        Ok(n)
    }

    pub fn zeros(&mut self, n: usize) -> Result<()> {
        if self.bytes(n)?.iter().any(|&x| x != 0) {
            return Err(Error::Reserved);
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<()> {
        if self.remaining() != 0 {
            return Err(Error::Trailing);
        }
        Ok(())
    }
}

pub trait Put {
    fn put_u8(&mut self, x: u8);
    fn put_u16(&mut self, x: u16);
    fn put_u32(&mut self, x: u32);
    fn put_u64(&mut self, x: u64);
    fn put(&mut self, b: &[u8]);
}

impl Put for Vec<u8> {
    fn put_u8(&mut self, x: u8) {
        self.push(x);
    }
    fn put_u16(&mut self, x: u16) {
        self.extend_from_slice(&x.to_be_bytes());
    }
    fn put_u32(&mut self, x: u32) {
        self.extend_from_slice(&x.to_be_bytes());
    }
    fn put_u64(&mut self, x: u64) {
        self.extend_from_slice(&x.to_be_bytes());
    }
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b);
    }
}

/// the Unicode version NFC is checked against (1.1): a checker on other data would take or refuse other texts
pub const NFC_UNICODE: (u8, u8, u8) = (16, 0, 0);
const _: () = {
    let v = unicode_normalization::UNICODE_VERSION;
    assert!(v.0 == NFC_UNICODE.0 && v.1 == NFC_UNICODE.1 && v.2 == NFC_UNICODE.2);
};

/// utf-8 text in Unicode NFC, zero-padded to its fixed size, no zero before the padding (1.1)
pub fn check_text(b: &[u8]) -> Result<()> {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    if b[end..].iter().any(|&x| x != 0) {
        return Err(Error::Text);
    }
    let s = core::str::from_utf8(&b[..end]).map_err(|_| Error::Text)?;
    if !unicode_normalization::is_nfc(s) {
        return Err(Error::Text);
    }
    Ok(())
}

/// keys in one action are sorted ascending with no repeats (1.1)
pub fn check_sorted<const N: usize>(items: &[[u8; N]]) -> Result<()> {
    if items.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::Order);
    }
    Ok(())
}

/// size classes (8.7): 256 B steps up to 4 KB, then 8, 16, 32 and 64 KB
pub fn size_class(n: usize) -> Option<usize> {
    if n <= 4096 {
        return Some(n.div_ceil(256).max(1) * 256);
    }
    [8192, 16384, 32768, 65536].into_iter().find(|&c| n <= c)
}
