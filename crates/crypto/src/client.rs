//! The provider for clients that aws-lc doesn't build for, such as a page in
//! a browser (WebAssembly): the `RustCrypto` crates `sha2`, `hkdf` and `hmac`. It covers
//! only what sealing to a public key and opening need. There are no
//! signatures, no TPM and no host identities here, so nothing that runs on a
//! vault host or an agent can be built with it.
//!
//! Tests compare it with aws-lc-rs whenever both are built.

use crate::hash::{HASH_LEN, Hash};
use crate::{Error, Result};
use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512, Sha512_256};

pub(crate) fn sha512_256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha512_256::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&h.finalize());
    out
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC takes a key of any length, so this can't fail.
    let Ok(mut m) = hmac::Hmac::<Sha256>::new_from_slice(key) else {
        std::process::abort();
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

#[cfg(feature = "passphrase")]
pub(crate) fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    // HMAC takes a key of any length, so this can't fail.
    let Ok(mut m) = hmac::Hmac::<Sha512>::new_from_slice(key) else {
        std::process::abort();
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The caller has checked the length of `out`.
pub(crate) fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    hkdf::Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand_multi_info(info, out)
        .map_err(|_| Error::InvalidInput)
}

#[cfg(all(test, feature = "provider-aws-lc"))]
mod tests {
    #[test]
    fn agrees_with_aws_lc() {
        let bytes: Vec<u8> = (0..700usize)
            .map(|i| u8::try_from(i * 7 % 251).unwrap())
            .collect();
        // Around every block size, for each input in turn.
        for n in [
            0, 1, 31, 32, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 300,
        ] {
            let (a, b) = (&bytes[..n], &bytes[300..300 + n]);
            assert_eq!(super::sha512_256(&[a, b]), crate::hash::sha512_256(&[a, b]));
            assert_eq!(super::sha256(a), crate::hash::sha256(a));
            assert_eq!(
                super::hmac_sha256(a, &[b, a]),
                crate::hash::hmac_sha256(a, &[b, a])
            );
            #[cfg(feature = "passphrase")]
            assert_eq!(
                super::hmac_sha512(a, &[b, a]),
                crate::hash::hmac_sha512(a, &[b, a])
            );
            for len in [1, 32, 64, 65, 500, crate::kdf::MAX_OUTPUT] {
                for (salt, ikm) in [(a, b), (&b""[..], a), (a, &b"k"[..])] {
                    let (mut x, mut y) = (vec![0; len], vec![0; len]);
                    super::hkdf_sha512(salt, ikm, &[a, b"label"], &mut x).unwrap();
                    crate::kdf::hkdf_sha512_into(salt, ikm, &[a, b"label"], &mut y).unwrap();
                    assert_eq!(x, y, "{n} {len}");
                }
            }
        }
    }
}
