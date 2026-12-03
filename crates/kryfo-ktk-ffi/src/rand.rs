//! every random field comes from the os here: callers pass none, so no binding can store or replay a draw.
//! the getrandom crate is banned in deny.toml, so this calls the os itself. every source blocks until the
//! kernel generator is seeded and never hands out weaker bytes; any failure is a refusal (99)

use zeroize::Zeroizing;

use crate::{Code, INTERNAL};

/// getrandom(2) by its syscall number: bionic's wrapper is api 28, the app runs from 24. blocks only until
/// the generator is first seeded. a kernel without it (3.10 on android 7) falls back to /dev/urandom
#[cfg(any(target_os = "linux", target_os = "android"))]
fn fill(b: &mut [u8]) -> Result<(), Code> {
    let mut done = 0;
    while done < b.len() {
        let rest = &mut b[done..];
        // SAFETY: rest is a writable buffer of rest.len() bytes; flags 0 asks the urandom source, blocking
        // until seeded
        let n = unsafe { libc::syscall(libc::SYS_getrandom, rest.as_mut_ptr(), rest.len(), 0) };
        if n > 0 {
            done += n as usize;
            continue;
        }
        if n == 0 {
            return Err(INTERNAL);
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::ENOSYS) if done == 0 => return urandom(b),
            _ => return Err(INTERNAL),
        }
    }
    Ok(())
}

/// getentropy in its 256 byte steps
#[cfg(target_vendor = "apple")]
fn fill(b: &mut [u8]) -> Result<(), Code> {
    for c in b.chunks_mut(256) {
        // SAFETY: c is a writable buffer of at most 256 bytes
        if unsafe { libc::getentropy(c.as_mut_ptr().cast(), c.len()) } != 0 {
            return Err(INTERNAL);
        }
    }
    Ok(())
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
fn fill(b: &mut [u8]) -> Result<(), Code> {
    urandom(b)
}

/// /dev/urandom once /dev/random reads as ready (the generator is seeded), and only if it is a character
/// device: a regular file there, as in a broken chroot, would give the same bytes every time
#[cfg(all(unix, not(target_vendor = "apple")))]
fn urandom(b: &mut [u8]) -> Result<(), Code> {
    use std::io::Read;
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::io::AsRawFd;
    let char_dev = |f: &std::fs::File| f.metadata().is_ok_and(|m| m.file_type().is_char_device());
    let r = std::fs::File::open("/dev/random").map_err(|_| INTERNAL)?;
    if !char_dev(&r) {
        return Err(INTERNAL);
    }
    let mut p = libc::pollfd {
        fd: r.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: p is one valid pollfd for an open descriptor
        let n = unsafe { libc::poll(&mut p, 1, -1) };
        if n == 1 && p.revents & libc::POLLIN != 0 {
            break;
        }
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(INTERNAL);
    }
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| INTERNAL)?;
    if !char_dev(&f) {
        return Err(INTERNAL);
    }
    f.read_exact(b).map_err(|_| INTERNAL)
}

/// ProcessPrng, what rust's own std uses from windows 10 on; it cannot fail once the dll is loaded
#[cfg(windows)]
fn fill(b: &mut [u8]) -> Result<(), Code> {
    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    unsafe extern "system" {
        #[link_name = "ProcessPrng"]
        fn process_prng(data: *mut u8, len: usize) -> i32;
    }
    // SAFETY: b is a writable buffer of b.len() bytes
    if unsafe { process_prng(b.as_mut_ptr(), b.len()) } == 0 {
        return Err(INTERNAL);
    }
    Ok(())
}

/// N fresh bytes, wiped when dropped
pub(crate) fn bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, Code> {
    let mut b = Zeroizing::new([0u8; N]);
    fill(&mut *b)?;
    Ok(b)
}

/// n fresh 32 byte keys
pub(crate) fn keys(n: usize) -> Result<Zeroizing<Vec<[u8; 32]>>, Code> {
    let mut v = Zeroizing::new(vec![[0u8; 32]; n]);
    fill(v.as_flattened_mut())?;
    Ok(v)
}

pub(crate) fn u64() -> Result<u64, Code> {
    Ok(u64::from_le_bytes(*bytes::<8>()?))
}

#[cfg(test)]
mod tests {
    #[test]
    fn draws_differ() {
        let a = super::bytes::<32>().unwrap();
        let b = super::bytes::<32>().unwrap();
        assert_ne!(*a, *b);
        let k = super::keys(3).unwrap();
        assert_ne!(k[0], k[1]);
        assert_ne!(k[1], k[2]);
    }

    /// the fallback a kernel without getrandom takes reads a seeded character device
    #[cfg(all(unix, not(target_vendor = "apple")))]
    #[test]
    fn the_urandom_fallback_reads() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        super::urandom(&mut a).unwrap();
        super::urandom(&mut b).unwrap();
        assert_ne!(a, b);
    }

    /// a large draw comes back whole through short reads
    #[test]
    fn large_draws_fill() {
        let k = super::keys(1 << 16).unwrap();
        assert!(k.iter().all(|x| x != &[0u8; 32]));
    }
}
