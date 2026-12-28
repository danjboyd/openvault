//! Argon2id (RFC 9106, version 0x13), from the `argon2` crate (`RustCrypto`).
//!
//! Only with the `passphrase` feature, which is off by default: nothing in
//! the vault stretches a passphrase. The caller chooses every parameter:
//! there are no defaults. Parameters often come from a file that anyone could
//! have written, so those that are too weak, or would use up the machine, are
//! refused here and not left to each caller.

use crate::{Error, Result};
use argon2::{Algorithm, Argon2, AssociatedData, Block, Params, ParamsBuilder, Version};
use core::ops::RangeInclusive;
use memlock::LockedBuf;
use zeroize::Zeroize;

/// Memory allowed, in KiB: 19 MiB to 4 GiB.
pub const MEMORY_KIB: RangeInclusive<u32> = 19 * 1024..=4 * 1024 * 1024;
/// Passes allowed.
pub const PASSES: RangeInclusive<u32> = 1..=16;
/// Lanes allowed.
pub const LANES: RangeInclusive<u32> = 1..=16;
/// Salt lengths allowed, in bytes.
pub const SALT_LEN: RangeInclusive<usize> = 16..=64;
/// Output lengths allowed, in bytes.
pub const OUTPUT_LEN: RangeInclusive<usize> = 16..=64;

/// What one guess costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// Memory in KiB, within [`MEMORY_KIB`].
    pub memory_kib: u32,
    /// Passes over the memory, within [`PASSES`].
    pub passes: u32,
    /// Lanes, within [`LANES`]. They are filled one after another, which changes
    /// the time but not the result.
    pub lanes: u32,
}

/// Argon2id of `passphrase` into a fresh locked buffer of `len` bytes.
///
/// The working memory is ordinary memory, too large to lock, and is wiped
/// before this returns.
///
/// # Errors
/// [`Error::InvalidInput`] if the cost, the salt's length or `len` is outside
/// the ranges above. [`Error::Memory`] if there isn't enough memory.
pub fn argon2id(passphrase: &[u8], salt: &[u8], cost: Cost, len: usize) -> Result<LockedBuf> {
    let allowed = MEMORY_KIB.contains(&cost.memory_kib)
        && PASSES.contains(&cost.passes)
        && LANES.contains(&cost.lanes)
        && SALT_LEN.contains(&salt.len())
        && OUTPUT_LEN.contains(&len);
    if !allowed {
        return Err(Error::InvalidInput);
    }
    fill(passphrase, salt, &[], &[], cost, len)
}

/// Whatever Argon2 itself allows, with the secret and associated data too:
/// the published vectors need all of that.
fn fill(
    passphrase: &[u8],
    salt: &[u8],
    secret: &[u8],
    data: &[u8],
    cost: Cost,
    len: usize,
) -> Result<LockedBuf> {
    let params: Params = ParamsBuilder::new()
        .m_cost(cost.memory_kib)
        .t_cost(cost.passes)
        .p_cost(cost.lanes)
        .output_len(len)
        .data(AssociatedData::new(data).map_err(|_| Error::InvalidInput)?)
        .build()
        .map_err(|_| Error::InvalidInput)?;
    let count = params.block_count();
    let argon = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| Error::InvalidInput)?;
    let mut out = LockedBuf::new(len)?;
    // Reserved first, so that too much is an error and not an abort.
    let mut blocks: Vec<Block> = Vec::new();
    blocks.try_reserve_exact(count).map_err(|_| Error::Memory)?;
    blocks.resize(count, Block::default());
    let done =
        argon.hash_password_into_with_memory(passphrase, salt, out.as_mut_slice(), &mut blocks);
    blocks.iter_mut().for_each(Zeroize::zeroize);
    done.map_err(|_| Error::InvalidInput)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const COST: Cost = Cost {
        memory_kib: 32,
        passes: 3,
        lanes: 4,
    };

    /// RFC 9106 section 5.3.
    #[test]
    fn rfc_9106() {
        let tag = fill(&[1; 32], &[2; 16], &[3; 8], &[4; 12], COST, 32).unwrap();
        assert_eq!(
            tag.as_slice(),
            [
                0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
                0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
                0x6b, 0x01, 0xe6, 0x59
            ]
        );
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Made by the reference C code: `tests/vectors/gen_argon2id.py`.
    #[test]
    fn matches_the_reference_code() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/argon2id_vectors.json")).unwrap();
        let mut allowed = 0;
        for c in cases.as_array().unwrap() {
            let bytes = |k: &str| unhex(c[k].as_str().unwrap());
            let number = |k: &str| u32::try_from(c[k].as_u64().unwrap()).unwrap();
            let cost = Cost {
                memory_kib: number("memory_kib"),
                passes: number("passes"),
                lanes: number("lanes"),
            };
            let (passphrase, salt, tag) = (bytes("passphrase"), bytes("salt"), bytes("tag"));
            let got = fill(&passphrase, &salt, &[], &[], cost, tag.len()).unwrap();
            assert_eq!(got.as_slice(), tag, "{cost:?}");
            if let Ok(got) = argon2id(&passphrase, &salt, cost, tag.len()) {
                assert_eq!(got.as_slice(), tag, "{cost:?}");
                allowed += 1;
            }
        }
        assert_eq!((cases.as_array().unwrap().len(), allowed), (8, 3));
    }

    /// None of these reach Argon2, or the largest would take 4 TiB.
    #[test]
    fn limits() {
        let least = Cost {
            memory_kib: 19 * 1024,
            passes: 1,
            lanes: 1,
        };
        let with = |f: fn(&mut Cost)| {
            let mut c = least;
            f(&mut c);
            argon2id(b"p", &[2; 16], c, 32).map(drop)
        };
        let sized = |salt: usize, len| argon2id(b"p", &vec![2; salt], least, len).map(drop);
        assert_eq!(with(|_| {}), Ok(()));
        assert_eq!(with(|c| c.passes = 16), Ok(()));
        assert_eq!(with(|c| c.lanes = 16), Ok(()));
        for (salt, len) in [(16, 16), (64, 64)] {
            assert_eq!(sized(salt, len), Ok(()));
        }
        let no = Err(Error::InvalidInput);
        assert_eq!(with(|c| c.memory_kib = 19 * 1024 - 1), no);
        assert_eq!(with(|c| c.memory_kib = 4 * 1024 * 1024 + 1), no);
        assert_eq!(with(|c| c.memory_kib = u32::MAX), no);
        assert_eq!(with(|c| c.passes = 0), no);
        assert_eq!(with(|c| c.passes = 17), no);
        assert_eq!(with(|c| c.lanes = 0), no);
        assert_eq!(with(|c| c.lanes = 17), no);
        for (salt, len) in [
            (0, 32),
            (1, 32),
            (15, 32),
            (65, 32),
            (16, 0),
            (16, 15),
            (16, 65),
        ] {
            assert_eq!(sized(salt, len), no, "{salt} {len}");
        }
    }
}
