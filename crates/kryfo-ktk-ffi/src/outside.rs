//! outside objects (11.4): the owner's app signs Discover listings and withdraws here, so the owner seed never
//! leaves the library and nothing is signed under a label of the app's own choosing

use ktk::outside;
use ktk::sig::Keypair;
use zeroize::Zeroizing;

use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE};

/// in: owner seed s_r, label u32 (1 discover listing, 2 discover withdraw), msg. out: signature (64)
pub(crate) fn outside_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let s = Zeroizing::new(r.array::<32>()?);
    let code = u8::try_from(r.u32()?).map_err(|_| VALUE)?;
    let msg = r.bytes()?;
    r.end()?;
    let kp = Keypair::from_seed(&s);
    let sg = outside::sign(&kp, code, msg)?;
    // what is handed out is what a verifier takes
    outside::verify(&kp.public(), code, msg, &sg)?;
    let mut w = Writer::default();
    w.bytes(&sg);
    Ok(w.done())
}
