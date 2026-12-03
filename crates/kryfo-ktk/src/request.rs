//! admin requests (7.1) and the requests entry plaintext (7.2).

use crate::caps;
use crate::codec::{Put, Reader, check_sorted};
use crate::error::{Error, Result};
use crate::label::kid;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Head, Kid, Role};
use alloc::vec::Vec;

pub const FIXED_LEN: usize = 178;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Grant {
        target: PublicKey,
        role: Role,
        card: [u8; 32],
    },
    Revoke {
        target: PublicKey,
    },
    Setting {
        field: u16,
        value: Vec<u8>,
    },
    Ban {
        delete_all: bool,
        heads: Vec<[u8; 32]>,
    },
    /// an end time at or before the request's time ends a running timeout early
    Timeout {
        target: PublicKey,
        end: u64,
    },
    Remove {
        keys: Vec<PublicKey>,
    },
    ApproveJoin {
        request_hash: [u8; 32],
    },
    DeletePost {
        stream: [u8; 16],
        post: [u8; 16],
    },
    Leave,
    LiftBan {
        heads: Vec<[u8; 32]>,
    },
}

impl Action {
    pub fn code(&self) -> u8 {
        match self {
            Action::Grant { .. } => 1,
            Action::Revoke { .. } => 2,
            Action::Setting { .. } => 3,
            Action::Ban { .. } => 4,
            Action::Timeout { .. } => 5,
            Action::Remove { .. } => 6,
            Action::ApproveJoin { .. } => 7,
            Action::DeletePost { .. } => 8,
            Action::Leave => 9,
            Action::LiftBan { .. } => 10,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Action::Grant { target, role, card } => {
                v.put(target);
                v.put_u8(*role as u8);
                v.put(card);
            }
            Action::Revoke { target } => v.put(target),
            Action::Setting { field, value } => {
                v.put_u16(*field);
                v.put_u16(value.len() as u16);
                v.put(value);
            }
            Action::Ban { delete_all, heads } => {
                v.put_u8(*delete_all as u8);
                v.put_u8(heads.len() as u8);
                heads.iter().for_each(|h| v.put(h));
            }
            Action::Timeout { target, end } => {
                v.put(target);
                v.put_u64(*end);
            }
            Action::Remove { keys } => {
                v.put_u8(keys.len() as u8);
                keys.iter().for_each(|k| v.put(k));
            }
            Action::ApproveJoin { request_hash } => v.put(request_hash),
            Action::DeletePost { stream, post } => {
                v.put(stream);
                v.put(post);
            }
            Action::Leave => {}
            Action::LiftBan { heads } => {
                v.put_u8(heads.len() as u8);
                heads.iter().for_each(|h| v.put(h));
            }
        }
        v
    }

    fn list<const N: usize>(r: &mut Reader) -> Result<Vec<[u8; N]>> {
        let n = r.u8()? as usize;
        if n == 0 || n > caps::KEYS_PER_ACTION {
            return Err(Error::Cap);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(r.array()?);
        }
        check_sorted(&out)?;
        Ok(out)
    }

    pub fn parse(code: u8, b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let a = match code {
            1 => {
                let target = r.array()?;
                sig::check_key(&target)?;
                let role = Role::from_u8(r.u8()?).ok_or(Error::Value)?;
                let card: [u8; 32] = r.array()?;
                if role < Role::Admin && card != [0u8; 32] {
                    return Err(Error::Value);
                }
                Action::Grant { target, role, card }
            }
            2 => Action::Revoke { target: r.array()? },
            3 => {
                let field = r.u16()?;
                if field == 0 {
                    return Err(Error::Value);
                }
                let n = r.len_u16(caps::SETTING_VALUE)?;
                Action::Setting {
                    field,
                    value: r.bytes(n)?.to_vec(),
                }
            }
            4 => {
                let delete_all = r.bool()?;
                Action::Ban {
                    delete_all,
                    heads: Self::list(&mut r)?,
                }
            }
            5 => Action::Timeout {
                target: r.array()?,
                end: r.u64()?,
            },
            6 => Action::Remove {
                keys: Self::list(&mut r)?,
            },
            7 => Action::ApproveJoin {
                request_hash: r.array()?,
            },
            8 => Action::DeletePost {
                stream: r.array()?,
                post: r.array()?,
            },
            9 => Action::Leave,
            10 => Action::LiftBan {
                heads: Self::list(&mut r)?,
            },
            _ => return Err(Error::Value),
        };
        r.finish()?;
        Ok(a)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub cid: Cid,
    /// the head the signer held; roles are checked at this position (RO-1)
    pub made_at: Head,
    pub signer: Kid,
    pub time: u64,
    pub id: [u8; 16],
    pub action: Action,
    pub sig: Sig,
}

impl Request {
    fn signed_bytes(
        cid: &Cid,
        made_at: &Head,
        signer: &Kid,
        time: u64,
        id: &[u8; 16],
        action: &Action,
    ) -> Vec<u8> {
        let body = action.encode();
        let mut v = Vec::with_capacity(114 + body.len());
        v.put_u8(1);
        v.put_u8(action.code());
        v.put(cid);
        made_at.put(&mut v);
        v.put(signer);
        v.put_u64(time);
        v.put(id);
        v.put_u16(body.len() as u16);
        v.put(&body);
        v
    }

    /// the request id is the caller's 16 random bytes
    pub fn sign(
        signer: &Keypair,
        cid: Cid,
        made_at: Head,
        time: u64,
        id: [u8; 16],
        action: Action,
    ) -> Request {
        let k = signer.kid();
        let sig = signer.sign(
            "request",
            &Self::signed_bytes(&cid, &made_at, &k, time, &id, &action),
        );
        Request {
            cid,
            made_at,
            signer: k,
            time,
            id,
            action,
            sig,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Self::signed_bytes(
            &self.cid,
            &self.made_at,
            &self.signer,
            self.time,
            &self.id,
            &self.action,
        );
        v.put(&self.sig);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Request> {
        if b.len() > caps::REQUEST {
            return Err(Error::Cap);
        }
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let code = r.u8()?;
        let cid = r.array()?;
        let made_at = Head::read(&mut r)?;
        let signer = r.array()?;
        let time = r.u64()?;
        let id = r.array()?;
        let n = r.len_u16(caps::REQUEST)?;
        let action = Action::parse(code, r.bytes(n)?)?;
        let sig = r.array()?;
        r.finish()?;
        Ok(Request {
            cid,
            made_at,
            signer,
            time,
            id,
            action,
            sig,
        })
    }

    pub fn verify(&self, signer: &PublicKey) -> Result<()> {
        if kid(signer) != self.signer {
            return Err(Error::Signer);
        }
        let m = Self::signed_bytes(
            &self.cid,
            &self.made_at,
            &self.signer,
            self.time,
            &self.id,
            &self.action,
        );
        sig::verify(signer, "request", &m, &self.sig)
    }
}

/// count u16 (1 to 64), then each request with its u16 length; the order is the order of application
pub fn encode_requests(reqs: &[Request]) -> Vec<u8> {
    let mut v = Vec::new();
    v.put_u16(reqs.len() as u16);
    for q in reqs {
        let b = q.encode();
        v.put_u16(b.len() as u16);
        v.put(&b);
    }
    v
}

pub fn parse_requests(b: &[u8]) -> Result<Vec<Request>> {
    let mut r = Reader::new(b);
    let n = r.u16()? as usize;
    if n == 0 || n > caps::REQUESTS_PER_ENTRY {
        return Err(Error::Cap);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let len = r.len_u16(caps::REQUEST)?;
        out.push(Request::parse(r.bytes(len)?)?);
    }
    r.finish()?;
    Ok(out)
}
