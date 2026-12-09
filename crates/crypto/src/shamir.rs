//! Shamir secret sharing of the 256-bit root key over GF(256) (spec
//! § Algorithms "Shamir split", § Key hierarchy). Library: `vsss-rs`
//! (DECISIONS.md, F2).
//!
//! Share layout (46 bytes):
//!
//! `version(1) = 1 || threshold(1) || set_id(8) || vsss_share(33) || checksum(4)`
//!
//! - `vsss_share` is `x(1) || y(32)` as produced by vsss-rs.
//! - `set_id` is the first 8 bytes of `KCV(RK, "openvault/shamir-set/v1")`.
//!   It lets `combine` refuse shares from different splits up front, and
//!   confirm that the reconstructed key is the one that was split.
//! - `checksum` is the first 4 bytes of SHA-512/256 over everything before it
//!   (spec: "each share carries a checksum"), to catch transcription errors
//!   when a holder types their share in.
//!
//! Known limitation (DECISIONS.md, F2): vsss-rs multiplies in GF(256) with
//! log/exp tables, which is not constant time. Split and combine run only at
//! the key ceremony and at unseal, on the vault host.

use crate::keys::{KEY_LEN, Key32};
use crate::{Error, Result, ct_eq, hash, kcv, rng};
use memlock::LockedBuf;
use vsss_rs::Gf256;
use zeroize::Zeroizing;

/// Share format version.
pub const SHARE_VERSION: u8 = 1;
/// Length of one encoded share.
pub const SHARE_LEN: usize = 1 + 1 + SET_ID_LEN + VSSS_SHARE_LEN + CHECKSUM_LEN;
/// Default threshold (spec: 3-of-5).
pub const DEFAULT_THRESHOLD: u8 = 3;
/// Default number of shares (spec: 3-of-5).
pub const DEFAULT_SHARES: u8 = 5;

const SET_ID_LEN: usize = 8;
const VSSS_SHARE_LEN: usize = 1 + KEY_LEN;
const CHECKSUM_LEN: usize = 4;
const SET_LABEL: &[u8] = b"openvault/shamir-set/v1";
const CHECKSUM_DOMAIN: &[u8] = b"openvault/share-checksum/v1";

fn set_id(rk: &[u8]) -> Result<[u8; SET_ID_LEN]> {
    let full = kcv::compute(rk, SET_LABEL)?;
    let mut id = [0u8; SET_ID_LEN];
    for (o, i) in id.iter_mut().zip(full.iter()) {
        *o = *i;
    }
    Ok(id)
}

fn checksum(body: &[u8]) -> [u8; CHECKSUM_LEN] {
    let h = hash::sha512_256(&[CHECKSUM_DOMAIN, body]);
    let mut c = [0u8; CHECKSUM_LEN];
    for (o, i) in c.iter_mut().zip(h.iter()) {
        *o = *i;
    }
    c
}

/// Split `rk` into `n` shares, any `k` of which reconstruct it.
///
/// # Errors
/// [`Error::InvalidInput`] unless `2 <= k <= n`; [`Error::Library`] if
/// vsss-rs fails; [`Error::Memory`].
pub fn split(rk: &Key32, k: u8, n: u8) -> Result<Vec<LockedBuf>> {
    if k < 2 || k > n {
        return Err(Error::InvalidInput);
    }
    let sid = set_id(rk.expose())?;
    let raw = Gf256::split_array(usize::from(k), usize::from(n), rk.expose(), rng::OsRng)
        .map_err(|_| Error::Library)?;
    let raw: Vec<Zeroizing<Vec<u8>>> = raw.into_iter().map(Zeroizing::new).collect();
    if raw.len() != usize::from(n) {
        return Err(Error::Library);
    }

    let mut out = Vec::with_capacity(raw.len());
    for share in &raw {
        if share.len() != VSSS_SHARE_LEN {
            return Err(Error::Library);
        }
        let mut buf = LockedBuf::new(SHARE_LEN)?;
        {
            let s = buf.as_mut_slice();
            let (head, tail) = s.split_at_mut(SHARE_LEN - CHECKSUM_LEN);
            let (meta, body) = head.split_at_mut(2 + SET_ID_LEN);
            let (vt, sid_slot) = meta.split_at_mut(2);
            vt.copy_from_slice(&[SHARE_VERSION, k]);
            sid_slot.copy_from_slice(&sid);
            body.copy_from_slice(share);
            tail.copy_from_slice(&checksum(head));
        }
        out.push(buf);
    }
    Ok(out)
}

struct Parsed<'a> {
    threshold: u8,
    set_id: &'a [u8],
    vsss: &'a [u8],
}

fn parse(share: &[u8]) -> Result<Parsed<'_>> {
    if share.len() != SHARE_LEN {
        return Err(Error::BadShare);
    }
    let (head, sum) = share.split_at(SHARE_LEN - CHECKSUM_LEN);
    if !ct_eq(&checksum(head), sum) {
        return Err(Error::BadShare);
    }
    let (meta, vsss) = head.split_at(2 + SET_ID_LEN);
    let (vt, set_id) = meta.split_at(2);
    match vt {
        [SHARE_VERSION, threshold] if *threshold >= 2 => Ok(Parsed {
            threshold: *threshold,
            set_id,
            vsss,
        }),
        _ => Err(Error::BadShare),
    }
}

/// Check one share's format and checksum, e.g. as a holder types it in.
///
/// # Errors
/// [`Error::BadShare`].
pub fn check_share(share: &[u8]) -> Result<()> {
    parse(share).map(|_| ())
}

/// Reconstruct RK from at least `threshold` shares of one split.
///
/// # Errors
/// [`Error::BadShare`] if any share fails its checksum, the shares come from
/// different splits, an x-coordinate repeats, there are too few shares, or
/// the result does not match the split's set ID; [`Error::Memory`].
pub fn combine(shares: &[&[u8]]) -> Result<Key32> {
    let parsed: Vec<Parsed<'_>> = shares.iter().map(|s| parse(s)).collect::<Result<_>>()?;
    let first = parsed.first().ok_or(Error::BadShare)?;
    let mut xs = Vec::with_capacity(parsed.len());
    for p in &parsed {
        if p.threshold != first.threshold || !ct_eq(p.set_id, first.set_id) {
            return Err(Error::BadShare);
        }
        let x = p.vsss.first().copied().ok_or(Error::BadShare)?;
        if x == 0 || xs.contains(&x) {
            return Err(Error::BadShare);
        }
        xs.push(x);
    }
    if parsed.len() < usize::from(first.threshold) {
        return Err(Error::BadShare);
    }

    let raw: Vec<Vec<u8>> = parsed.iter().map(|p| p.vsss.to_vec()).collect();
    let raw = Zeroizing::new(raw);
    let rk = Zeroizing::new(Gf256::combine_array(&*raw).map_err(|_| Error::BadShare)?);
    if rk.len() != KEY_LEN || !ct_eq(&set_id(&rk)?, first.set_id) {
        return Err(Error::BadShare);
    }
    Key32::from_slice(&rk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn views(s: &[LockedBuf]) -> Vec<&[u8]> {
        s.iter().map(LockedBuf::as_slice).collect()
    }

    #[test]
    fn three_of_five_every_subset() {
        let rk = Key32::generate().unwrap();
        let shares = split(&rk, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        let v = views(&shares);
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let got = combine(&[v[a], v[b], v[c]]).unwrap();
                    assert_eq!(got.expose(), rk.expose());
                    // Too few shares is refused, never a wrong key.
                    assert_eq!(combine(&[v[a], v[b]]).unwrap_err(), Error::BadShare);
                }
            }
        }
        assert_eq!(combine(&v).unwrap().expose(), rk.expose());
    }

    #[test]
    fn checksum_catches_every_single_byte_typo() {
        let rk = Key32::generate().unwrap();
        let shares = split(&rk, 2, 3).unwrap();
        for i in 0..SHARE_LEN {
            let mut s = shares[0].as_slice().to_vec();
            s[i] ^= 0x01;
            assert_eq!(check_share(&s).unwrap_err(), Error::BadShare, "byte {i}");
        }
    }

    #[test]
    fn mixed_sets_refused() {
        let a = split(&Key32::generate().unwrap(), 2, 3).unwrap();
        let b = split(&Key32::generate().unwrap(), 2, 3).unwrap();
        assert_eq!(
            combine(&[a[0].as_slice(), b[1].as_slice()]).unwrap_err(),
            Error::BadShare
        );
    }

    #[test]
    fn duplicate_share_refused() {
        let s = split(&Key32::generate().unwrap(), 2, 3).unwrap();
        assert_eq!(
            combine(&[s[0].as_slice(), s[0].as_slice()]).unwrap_err(),
            Error::BadShare
        );
    }

    /// Shares built by `tests/vectors/gen_independent.py` with bit-by-bit
    /// GF(256) arithmetic (no tables), fixed coefficients, and the documented
    /// share layout. Every 3-subset must reconstruct RK.
    #[test]
    fn independent_known_answer() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/independent_vectors.json"))
                .unwrap();
        let v = &all["shamir"];
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let rk = hex(v["rk"].as_str().unwrap());
        let shares: Vec<Vec<u8>> = v["shares"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| hex(s.as_str().unwrap()))
            .collect();
        for s in &shares {
            check_share(s).unwrap();
        }
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let got = combine(&[&shares[a], &shares[b], &shares[c]]).unwrap();
                    assert_eq!(got.expose(), rk.as_slice());
                }
            }
        }
    }

    #[test]
    fn bad_parameters() {
        let rk = Key32::generate().unwrap();
        assert_eq!(split(&rk, 1, 5).unwrap_err(), Error::InvalidInput);
        assert_eq!(split(&rk, 6, 5).unwrap_err(), Error::InvalidInput);
        assert_eq!(split(&rk, 255, 255).unwrap().len(), 255);
    }

    #[test]
    fn empty_and_wrong_length() {
        assert_eq!(combine(&[]).unwrap_err(), Error::BadShare);
        assert_eq!(check_share(&[0u8; 10]).unwrap_err(), Error::BadShare);
    }
}
