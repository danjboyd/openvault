//! MACs on in-memory state that outlives a request (spec § Integrity:
//! "Every in-memory structure that lives longer than a request (policy,
//! enrollments, Merkle root) carries a MAC checked on use"; DECISIONS N57).
//!
//! A [`Guarded`] value carries HMAC-SHA-256 over its canonical bytes,
//! under a random key made once per process. Every read checks it. A
//! mismatch means this process's memory can't be trusted (a bit flip, or
//! a bug that wrote where it shouldn't), so the process stops at once
//! ([`corrupted`]): any child's exit restarts the whole set, sealed, and
//! the state is rebuilt from disk, where records, the Merkle tree and the
//! signed root are checked again. Nothing is served from the bad copy.
//!
//! What is guarded: the keeper's ledger (its tree and each name's view,
//! [`crate::ledger`]) and the policy process's policy text
//! ([`crate::authz`]). Enrollments are read from the store per request.
//! The store's own memory is checked by the keeper on use: every record
//! read is checked against the ledger's leaf hash, and a root commits only
//! if the store's tree matches the keeper's.

use std::sync::OnceLock;
use zeroize::Zeroizing;

/// Canonical bytes of a guarded value: equal values, equal bytes.
pub trait Canon {
    /// Append them to `out`.
    fn canon(&self, out: &mut Vec<u8>);
}

impl Canon for Vec<u8> {
    fn canon(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_be_bytes());
        out.extend_from_slice(self);
    }
}

fn key() -> &'static [u8; 32] {
    static KEY: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();
    KEY.get_or_init(|| Zeroizing::new(crypto::rng::array()))
}

fn tag_of<T: Canon>(what: &str, v: &T) -> [u8; 32] {
    let mut b = Vec::new();
    v.canon(&mut b);
    crypto::hash::hmac_sha256(key(), &[what.as_bytes(), &[0], &b])
}

/// Memory can't be trusted: say what, and stop the process now.
pub fn corrupted(what: &str) -> ! {
    eprintln!("vaultd: in-memory MAC mismatch in {what}: memory corrupted; stopping");
    std::process::abort()
}

/// A value and its MAC. `what` names it in the MAC and in the message.
#[derive(Clone)]
pub struct Guarded<T: Canon> {
    what: &'static str,
    value: T,
    tag: [u8; 32],
}

impl<T: Canon + core::fmt::Debug> core::fmt::Debug for Guarded<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Guarded")
            .field("what", &self.what)
            .field("value", &self.value)
            .finish_non_exhaustive()
    }
}

impl<T: Canon> Guarded<T> {
    /// Guard `value`.
    pub fn new(what: &'static str, value: T) -> Self {
        let tag = tag_of(what, &value);
        Self { what, value, tag }
    }

    /// Whether the MAC still matches.
    #[must_use]
    pub fn intact(&self) -> bool {
        crypto::ct_eq(&tag_of(self.what, &self.value), &self.tag)
    }

    /// The value, checked; a mismatch stops the process.
    pub fn get(&self) -> &T {
        if !self.intact() {
            corrupted(self.what);
        }
        &self.value
    }

    /// Change the value (checked first), and guard the result.
    pub fn update<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        if !self.intact() {
            corrupted(self.what);
        }
        let r = f(&mut self.value);
        self.tag = tag_of(self.what, &self.value);
        r
    }

    /// The value, unchecked, for tests that flip a bit.
    #[cfg(test)]
    pub fn raw_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flipped_bit_is_caught_and_an_update_is_retagged() {
        let mut g = Guarded::new("test", vec![1u8, 2, 3]);
        assert!(g.intact());
        assert_eq!(g.get(), &vec![1, 2, 3]);
        g.update(|v| v.push(4));
        assert!(g.intact());
        assert_eq!(g.get(), &vec![1, 2, 3, 4]);
        g.raw_mut()[0] ^= 1;
        assert!(!g.intact());
        // The same value under another name is another tag.
        let a = Guarded::new("a", vec![9u8]);
        let b = Guarded::new("b", vec![9u8]);
        assert_ne!(a.tag, b.tag);
    }
}
