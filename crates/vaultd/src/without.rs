//! Unseal with no rollback witness reachable, after two admins approve
//! (DECISIONS N40, N56; docs/m6-plan.md piece 2).
//!
//! While sealed, each admin sends `ADMIN_UNSEAL_WITHOUT` naming the root
//! counter the sealed vault reports. The sealed keeper can only gate it:
//! the CA certificate comes from the store and isn't yet checked against
//! the CA key, and the admin allowlist is sealed. So once the shares open
//! the master key, every approval is verified again in full
//! ([`crate::service::Vault::confirm_without`]), and the vault halts
//! before serving anything if fewer than two listed admins (two distinct
//! keys) approved. After that the witnesses are asked again at most once
//! a minute; the first to answer must agree with this vault's history
//! ([`crate::witness::Witnesses::recheck`]), or the vault halts.

use crate::root::SignedRoot;
use crate::witness::Witnesses;
use crypto::hash::Hash;
use proto::vault::AdminAuth;
use std::collections::BTreeMap;

/// Different admins (keys) needed.
pub const NEEDED: usize = 2;
/// Approvals held while sealed (a bound; the newest replace the oldest).
pub const MAX_APPROVALS: usize = 8;
/// How often the witnesses are asked again after such an unseal.
pub const RECHECK_EVERY: u64 = 60;
/// Roots remembered for the recheck (40 bytes each).
pub const MAX_SINCE: usize = 1 << 20;

/// One admin's approval, as received: enough to verify it again once
/// unsealed.
#[derive(Debug, Clone)]
pub struct Approval {
    /// The admin's key ID ([`crate::adminsig::cert_key`]).
    pub key: [u8; 32],
    /// The name in the certificate.
    pub name: String,
    /// The root counter approved.
    pub counter: u64,
    /// The signature and the message it covers.
    pub auth: AdminAuth,
    /// [`crate::adminseal::request_message`] of the request.
    pub msg: Vec<u8>,
}

/// Add `a` to `held`: one approval per key, only for `a`'s counter, at
/// most [`MAX_APPROVALS`]. Returns how many different admins now approve
/// that counter.
pub fn add(held: &mut Vec<Approval>, a: Approval) -> usize {
    held.retain(|h| h.counter == a.counter && h.key != a.key);
    if held.len() >= MAX_APPROVALS {
        held.remove(0);
    }
    held.push(a);
    distinct(held, held.last().map_or(0, |h| h.counter))
}

/// How many different keys approve `counter`.
#[must_use]
pub fn distinct(held: &[Approval], counter: u64) -> usize {
    let mut keys: Vec<&[u8; 32]> = held
        .iter()
        .filter(|h| h.counter == counter)
        .map(|h| &h.key)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys.len()
}

/// What an unseal without witnesses leaves to check.
#[derive(Debug)]
pub struct Pending {
    /// The approvals that allowed it.
    pub approvals: Vec<Approval>,
    /// Confirmed against the CA key and the allowlist.
    pub confirmed: bool,
    /// The witnesses, to ask again.
    pub witnesses: Witnesses,
    /// The root the vault unsealed with.
    pub unsealed: SignedRoot,
    /// Roots signed since: counter to Merkle root.
    pub since: BTreeMap<u64, Hash>,
    /// When to ask the witnesses next.
    pub next_at: u64,
}

impl Pending {
    /// Remember a root this vault signed.
    pub fn note(&mut self, root: &SignedRoot) {
        if self.since.len() < MAX_SINCE {
            self.since.insert(root.body.counter, root.body.merkle_root);
        }
    }
}

#[cfg(test)]
mod flow;

#[cfg(test)]
mod tests {
    use super::*;

    fn a(key: u8, counter: u64) -> Approval {
        Approval {
            key: [key; 32],
            name: format!("admin{key}"),
            counter,
            auth: AdminAuth {
                cert_der: Vec::new(),
                signature: Vec::new(),
            },
            msg: Vec::new(),
        }
    }

    #[test]
    fn two_different_keys_for_one_counter() {
        let mut held = Vec::new();
        assert_eq!(add(&mut held, a(1, 5)), 1);
        // The same admin again: still one.
        assert_eq!(add(&mut held, a(1, 5)), 1);
        assert_eq!(add(&mut held, a(2, 5)), 2);
        // Another counter drops the old ones.
        assert_eq!(add(&mut held, a(3, 6)), 1);
        assert_eq!(held.len(), 1);
        // Bounded.
        for k in 10..30 {
            add(&mut held, a(k, 6));
        }
        assert_eq!(held.len(), MAX_APPROVALS);
    }
}
