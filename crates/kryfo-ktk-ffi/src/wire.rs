//! the framing of every call: fields one after another, each a u32 little endian length and its bytes.
//! numbers are fields of 4 or 8 bytes, little endian. a list is one field holding framed items.

use zeroize::Zeroizing;

use crate::{Code, FRAMING};

pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Reader { rest: b }
    }

    /// one field, its length checked against what is left before anything is read
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Code> {
        let (n, tail) = self.rest.split_first_chunk::<4>().ok_or(FRAMING)?;
        let n = u32::from_le_bytes(*n) as usize;
        if n > tail.len() {
            return Err(FRAMING);
        }
        let (v, tail) = tail.split_at(n);
        self.rest = tail;
        Ok(v)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Code> {
        self.bytes()?.try_into().map_err(|_| FRAMING)
    }

    /// an empty field or one of exactly N bytes
    pub(crate) fn opt_array<const N: usize>(&mut self) -> Result<Option<[u8; N]>, Code> {
        match self.bytes()? {
            [] => Ok(None),
            v => v.try_into().map(Some).map_err(|_| FRAMING),
        }
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Code> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Code> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// an empty field or a u64
    pub(crate) fn opt_u64(&mut self) -> Result<Option<u64>, Code> {
        match self.bytes()? {
            [] => Ok(None),
            v => Ok(Some(u64::from_le_bytes(v.try_into().map_err(|_| FRAMING)?))),
        }
    }

    /// an empty field or a u32
    pub(crate) fn opt_u32(&mut self) -> Result<Option<u32>, Code> {
        match self.bytes()? {
            [] => Ok(None),
            v => Ok(Some(u32::from_le_bytes(v.try_into().map_err(|_| FRAMING)?))),
        }
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Code> {
        u8::try_from(self.u32()?).map_err(|_| FRAMING)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Code> {
        u16::try_from(self.u32()?).map_err(|_| FRAMING)
    }

    /// a list field: its framed items, at most `cap` of them
    pub(crate) fn list(&mut self, cap: usize) -> Result<Vec<&'a [u8]>, Code> {
        let mut r = Reader::new(self.bytes()?);
        let mut out = Vec::new();
        while !r.rest.is_empty() {
            if out.len() == cap {
                return Err(crate::CAP);
            }
            out.push(r.bytes()?);
        }
        Ok(out)
    }

    /// a field of u32 LE numbers, 4 bytes each
    pub(crate) fn u32s(&mut self, cap: usize) -> Result<Vec<u32>, Code> {
        let b = self.bytes()?;
        if !b.len().is_multiple_of(4) {
            return Err(FRAMING);
        }
        if b.len() / 4 > cap {
            return Err(crate::CAP);
        }
        Ok(b.chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect())
    }

    /// a field of fixed size items
    pub(crate) fn arrays<const N: usize>(&mut self, cap: usize) -> Result<Vec<[u8; N]>, Code> {
        let b = self.bytes()?;
        if !b.len().is_multiple_of(N) {
            return Err(FRAMING);
        }
        if b.len() / N > cap {
            return Err(crate::CAP);
        }
        Ok(b.chunks_exact(N)
            .map(|c| c.try_into().expect("chunk of N"))
            .collect())
    }

    /// nothing left to read
    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// every field read, nothing left
    pub(crate) fn end(self) -> Result<(), Code> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(FRAMING)
        }
    }
}

/// collects fields and lays them out once at the exact size, so no growing buffer leaves an unwiped copy
#[derive(Default)]
pub(crate) struct Writer {
    parts: Vec<Zeroizing<Vec<u8>>>,
}

impl Writer {
    pub(crate) fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.parts.push(Zeroizing::new(v.to_vec()));
        self
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.bytes(&v.to_le_bytes())
    }

    pub(crate) fn opt(&mut self, v: Option<&[u8]>) -> &mut Self {
        self.bytes(v.unwrap_or_default())
    }

    /// a list field from framed items
    pub(crate) fn list<'b>(&mut self, items: impl IntoIterator<Item = &'b [u8]>) -> &mut Self {
        let mut w = Writer::default();
        for it in items {
            w.bytes(it);
        }
        let inner = w.done();
        self.bytes(&inner)
    }

    pub(crate) fn len(&self) -> usize {
        self.parts.iter().map(|p| 4 + p.len()).sum()
    }

    pub(crate) fn done(&mut self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.len()));
        for p in self.parts.drain(..) {
            out.extend_from_slice(&(p.len() as u32).to_le_bytes());
            out.extend_from_slice(&p);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let b = Writer::default()
            .bytes(b"abc")
            .opt(None)
            .u32(7)
            .u64(1 << 40)
            .list([&b"x"[..], &b""[..], &b"yz"[..]])
            .done();
        let mut r = Reader::new(&b);
        assert_eq!(r.bytes().unwrap(), b"abc");
        assert_eq!(r.opt_array::<3>().unwrap(), None);
        assert_eq!(r.u32().unwrap(), 7);
        assert_eq!(r.u64().unwrap(), 1 << 40);
        assert_eq!(r.list(3).unwrap(), vec![&b"x"[..], &b""[..], &b"yz"[..]]);
        r.end().unwrap();
    }

    #[test]
    fn short_long_and_wide_fail() {
        assert_eq!(Reader::new(&[3, 0, 0, 0, 1, 2]).bytes().err(), Some(FRAMING));
        assert_eq!(Reader::new(&[1, 0]).bytes().err(), Some(FRAMING));
        assert_eq!(Reader::new(&[0xff; 4]).bytes().err(), Some(FRAMING));
        let mut r = Reader::new(&[0, 0, 0, 0, 9]);
        r.bytes().unwrap();
        assert_eq!(r.end().err(), Some(FRAMING));
        assert_eq!(Reader::new(&[2, 0, 0, 0, 1, 2]).u32().err(), Some(FRAMING));
        let big = Writer::default().u32(256).done();
        assert_eq!(Reader::new(&big).u8().err(), Some(FRAMING));
        let three = Writer::default().list([&b""[..]; 3]).done();
        assert_eq!(Reader::new(&three).list(2).err(), Some(crate::CAP));
        let odd = Writer::default().bytes(&[1, 2, 3]).done();
        assert_eq!(Reader::new(&odd).u32s(9).err(), Some(FRAMING));
    }
}
