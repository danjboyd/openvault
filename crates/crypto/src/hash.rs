//! SHA-512/256 and the Merkle tree over stored records (spec: "SHA-512/256 for
//! the Merkle tree").
//!
//! The tree follows RFC 6962 § 2.1 exactly, with SHA-512/256 in place of
//! SHA-256: leaves are hashed as `H(0x00 || leaf)`, interior nodes as
//! `H(0x01 || left || right)`, and a list of n > 1 leaves splits at the largest
//! power of two smaller than n. The domain-separation bytes prevent a leaf
//! from being passed off as an interior node.

#[cfg(feature = "provider-aws-lc")]
use aws_lc_rs::digest;

/// SHA-512/256 output length.
pub const HASH_LEN: usize = 32;

/// A SHA-512/256 digest.
pub type Hash = [u8; HASH_LEN];

#[cfg(feature = "provider-aws-lc")]
fn finish(ctx: digest::Context) -> Hash {
    let d = ctx.finish();
    let mut out = [0u8; HASH_LEN];
    // SHA-512/256 always yields 32 bytes; copy defensively without indexing.
    for (o, i) in out.iter_mut().zip(d.as_ref()) {
        *o = *i;
    }
    out
}

/// SHA-512/256 of the concatenation of `parts`.
#[cfg(not(feature = "provider-aws-lc"))]
#[must_use]
pub fn sha512_256(parts: &[&[u8]]) -> Hash {
    crate::client::sha512_256(parts)
}

/// SHA-512/256 of the concatenation of `parts`.
#[cfg(feature = "provider-aws-lc")]
#[must_use]
pub fn sha512_256(parts: &[&[u8]]) -> Hash {
    let mut ctx = digest::Context::new(&digest::SHA512_256);
    for p in parts {
        ctx.update(p);
    }
    finish(ctx)
}

/// SHA-256, as in the other provider.
#[cfg(not(feature = "provider-aws-lc"))]
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    crate::client::sha256(data)
}

/// SHA-256, only where a fixed external algorithm requires it: hardware
/// keys sign SHA-256 digests (ECDSA P-256 with SHA-256 in TLS and in the
/// TPM). Everything the vault defines itself uses SHA-512/256.
#[cfg(feature = "provider-aws-lc")]
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    for (o, i) in out.iter_mut().zip(d.as_ref()) {
        *o = *i;
    }
    out
}

/// HMAC-SHA-256 (RFC 2104) of the concatenation of `parts` under `key`.
#[cfg(not(feature = "provider-aws-lc"))]
#[must_use]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    crate::client::hmac_sha256(key, parts)
}

/// HMAC-SHA-256 (RFC 2104) of the concatenation of `parts` under `key`.
#[cfg(feature = "provider-aws-lc")]
#[must_use]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use aws_lc_rs::hmac;
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&k);
    for p in parts {
        ctx.update(p);
    }
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    for (o, i) in out.iter_mut().zip(tag.as_ref()) {
        *o = *i;
    }
    out
}

/// HMAC-SHA-512, as in the other provider.
#[cfg(all(feature = "passphrase", not(feature = "provider-aws-lc")))]
#[must_use]
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    crate::client::hmac_sha512(key, parts)
}

/// HMAC-SHA-512 (RFC 2104) of the parts, one after another. Only with the
/// `passphrase` feature: nothing in the vault uses it.
#[cfg(all(feature = "passphrase", feature = "provider-aws-lc"))]
#[must_use]
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    use aws_lc_rs::hmac;
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA512, key));
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// RFC 6962 leaf hash: `H(0x00 || data)`.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> Hash {
    sha512_256(&[&[0x00], data])
}

/// RFC 6962 interior node hash: `H(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    sha512_256(&[&[0x01], left, right])
}

/// Merkle tree hash of already-hashed leaves (RFC 6962 MTH). The empty tree
/// hashes to `H("")`.
#[must_use]
pub fn merkle_root(leaf_hashes: &[Hash]) -> Hash {
    match leaf_hashes {
        [] => sha512_256(&[]),
        [one] => *one,
        _ => {
            let k = split_point(leaf_hashes.len());
            let (l, r) = leaf_hashes.split_at(k);
            node_hash(&merkle_root(l), &merkle_root(r))
        }
    }
}

/// Largest power of two strictly less than `n` (n >= 2).
fn split_point(n: usize) -> usize {
    let mut k = 1usize;
    while k.checked_mul(2).is_some_and(|d| d < n) {
        k = k.saturating_mul(2);
    }
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_points() {
        assert_eq!(split_point(2), 1);
        assert_eq!(split_point(3), 2);
        assert_eq!(split_point(4), 2);
        assert_eq!(split_point(5), 4);
        assert_eq!(split_point(8), 4);
        assert_eq!(split_point(9), 8);
    }

    #[test]
    fn small_trees_match_definition() {
        let l: Vec<Hash> = (0u8..5).map(|i| leaf_hash(&[i])).collect();
        assert_eq!(merkle_root(&l[..1]), l[0]);
        assert_eq!(merkle_root(&l[..2]), node_hash(&l[0], &l[1]));
        assert_eq!(
            merkle_root(&l[..3]),
            node_hash(&node_hash(&l[0], &l[1]), &l[2])
        );
        let left4 = node_hash(&node_hash(&l[0], &l[1]), &node_hash(&l[2], &l[3]));
        assert_eq!(merkle_root(&l[..4]), left4);
        assert_eq!(merkle_root(&l[..5]), node_hash(&left4, &l[4]));
    }

    #[test]
    fn leaf_and_node_are_domain_separated() {
        let a = leaf_hash(b"x");
        let b = leaf_hash(b"y");
        let mut concat = Vec::new();
        concat.extend_from_slice(&a);
        concat.extend_from_slice(&b);
        assert_ne!(leaf_hash(&concat), node_hash(&a, &b));
    }

    #[test]
    fn hmac_sha256_rfc4231_case_2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
        let tag = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        let want = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(tag, want);
    }
}
