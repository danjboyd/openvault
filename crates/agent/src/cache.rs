//! The agent's lease cache (spec § vault-agent, "Cache rules").
//!
//! - Entries are sealed with XChaCha20-Poly1305 under a per-process random
//!   key held in locked memory, and opened per request, so a bit flip is a
//!   decryption failure, never a wrong secret. The associated data binds the
//!   caller, name and version, so entries can't be swapped.
//! - The key is the caller's full claim set as well as the name: the vault
//!   decides access per caller, so a hit only ever returns what the vault
//!   released to that same account and executable.
//! - Nothing touches disk. `INVALIDATE` drops a name for every caller;
//!   `REVOKED` drops everything.

use crypto::aead::{self, NONCE_LEN};
use memlock::LockedBuf;
use std::collections::HashMap;

/// Who asked: the claims the agent forwards with a `FETCH`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Caller {
    /// Account name.
    pub account: String,
    /// Application name (executable file name).
    pub app: String,
    /// Executable path; empty where the OS can't say.
    pub exe: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    name: String,
    caller: Caller,
}

#[derive(Debug)]
struct Entry {
    version: u64,
    nonce: [u8; NONCE_LEN],
    sealed: Vec<u8>,
    soft: u64,
    hard: u64,
}

/// A cache lookup.
#[derive(Debug)]
pub enum Lookup {
    /// Within the soft lease.
    Fresh(u64, LockedBuf),
    /// Past soft expiry, before hard: serve it and refresh in the background.
    Stale(u64, LockedBuf),
    /// Absent, expired or unreadable.
    Miss,
}

/// Most entries kept. Entries are per caller, so this bounds memory if
/// many distinct executables ask for secrets granted by account only.
pub const MAX_ENTRIES: usize = 4096;

/// Cache failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheError {
    /// Locked memory or the cipher failed.
    Crypto,
}

/// The cache.
pub struct Cache {
    key: LockedBuf,
    entries: HashMap<Key, Entry>,
    generation: u64,
}

impl core::fmt::Debug for Cache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cache")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

fn aad(name: &str, c: &Caller, version: u64) -> Vec<u8> {
    let mut a = b"openvault/agent-cache/v1".to_vec();
    for s in [name, &c.account, &c.app, &c.exe] {
        a.extend_from_slice(&u32::try_from(s.len()).unwrap_or(u32::MAX).to_be_bytes());
        a.extend_from_slice(s.as_bytes());
    }
    a.extend_from_slice(&version.to_be_bytes());
    a
}

impl Cache {
    /// An empty cache with a fresh random key.
    ///
    /// # Errors
    /// [`CacheError::Crypto`] if locked memory is unavailable.
    pub fn new() -> Result<Self, CacheError> {
        let mut key = LockedBuf::new(32).map_err(|_| CacheError::Crypto)?;
        crypto::rng::fill(key.as_mut_slice());
        Ok(Self {
            key,
            entries: HashMap::new(),
            generation: 0,
        })
    }

    /// Changes whenever entries are dropped; a fetch started under an older
    /// generation must not insert (it may predate an `INVALIDATE`).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Look up `name` for `caller` at time `now`.
    pub fn get(&mut self, name: &str, caller: &Caller, now: u64) -> Lookup {
        let k = Key {
            name: name.to_owned(),
            caller: caller.clone(),
        };
        let Some(e) = self.entries.get(&k) else {
            return Lookup::Miss;
        };
        if now >= e.hard {
            self.entries.remove(&k);
            return Lookup::Miss;
        }
        let (version, fresh) = (e.version, now < e.soft);
        match aead::open_locked(
            self.key.as_slice(),
            &e.nonce,
            &aad(name, caller, version),
            &e.sealed,
        ) {
            Ok(b) if fresh => Lookup::Fresh(version, b),
            Ok(b) => Lookup::Stale(version, b),
            Err(_) => {
                // Corrupted in memory: drop it and fetch again.
                self.entries.remove(&k);
                Lookup::Miss
            }
        }
    }

    /// Store a secret the vault released to `caller`, unless entries were
    /// dropped since `generation` was read.
    ///
    /// # Errors
    /// [`CacheError::Crypto`].
    #[allow(clippy::too_many_arguments, reason = "one entry's fields")]
    pub fn put(
        &mut self,
        generation: u64,
        name: &str,
        caller: &Caller,
        version: u64,
        value: &[u8],
        soft: u64,
        hard: u64,
    ) -> Result<(), CacheError> {
        if generation != self.generation {
            return Ok(());
        }
        if self.entries.len() >= MAX_ENTRIES
            && let Some(k) = self.entries.keys().next().cloned()
        {
            // Full: drop one entry (it costs one vault round trip later).
            self.entries.remove(&k);
        }
        let nonce: [u8; NONCE_LEN] = crypto::rng::array();
        let sealed = aead::seal(
            self.key.as_slice(),
            &nonce,
            &aad(name, caller, version),
            value,
        )
        .map_err(|_| CacheError::Crypto)?;
        self.entries.insert(
            Key {
                name: name.to_owned(),
                caller: caller.clone(),
            },
            Entry {
                version,
                nonce,
                sealed,
                soft: soft.min(hard),
                hard,
            },
        );
        Ok(())
    }

    /// Drop `name` for every caller (`INVALIDATE`).
    pub fn invalidate(&mut self, name: &str) {
        self.entries.retain(|k, _| k.name != name);
        self.generation = self.generation.wrapping_add(1);
    }

    /// Drop one caller's entry (the vault refused it on refresh).
    pub fn forget(&mut self, name: &str, caller: &Caller) {
        self.entries.remove(&Key {
            name: name.to_owned(),
            caller: caller.clone(),
        });
    }

    /// Drop everything (`REVOKED`).
    pub fn purge(&mut self) {
        self.entries.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Test hook: flip one bit of every sealed entry.
    #[cfg(test)]
    fn corrupt(&mut self) {
        for e in self.entries.values_mut() {
            if let Some(b) = e.sealed.first_mut() {
                *b ^= 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(account: &str) -> Caller {
        Caller {
            account: account.into(),
            app: "app".into(),
            exe: "/usr/bin/app".into(),
        }
    }

    #[test]
    #[allow(clippy::many_single_char_names, reason = "short test names")]
    fn leases_callers_and_invalidation() {
        let mut c = Cache::new().unwrap();
        let (a, b) = (caller("alice"), caller("bob"));
        let g = c.generation();
        c.put(g, "db/pw", &a, 3, b"s3", 100, 200).unwrap();
        assert!(matches!(c.get("db/pw", &a, 50), Lookup::Fresh(3, ref v) if v.as_slice() == b"s3"));
        assert!(
            matches!(c.get("db/pw", &b, 50), Lookup::Miss),
            "other caller"
        );
        assert!(matches!(c.get("db/pw", &a, 150), Lookup::Stale(3, _)));
        assert!(
            matches!(c.get("db/pw", &a, 200), Lookup::Miss),
            "hard expiry"
        );
        assert!(c.is_empty());

        c.put(c.generation(), "db/pw", &a, 3, b"s3", 100, 200)
            .unwrap();
        c.put(c.generation(), "db/pw", &b, 3, b"s3", 100, 200)
            .unwrap();
        c.put(c.generation(), "other", &a, 1, b"o", 100, 200)
            .unwrap();
        let before = c.generation();
        c.invalidate("db/pw");
        assert_eq!(c.len(), 1);
        // A fetch that began before the invalidation can't reinsert.
        c.put(before, "db/pw", &a, 3, b"s3", 100, 200).unwrap();
        assert!(matches!(c.get("db/pw", &a, 50), Lookup::Miss));
        c.purge();
        assert!(c.is_empty());
    }

    #[test]
    fn bit_flips_are_detected() {
        let mut c = Cache::new().unwrap();
        let a = caller("alice");
        c.put(0, "k", &a, 1, b"value", 100, 200).unwrap();
        c.corrupt();
        assert!(matches!(c.get("k", &a, 1), Lookup::Miss));
        assert!(c.is_empty());
    }

    #[test]
    fn size_is_bounded() {
        let mut c = Cache::new().unwrap();
        for i in 0..=MAX_ENTRIES {
            let who = Caller {
                account: "a".into(),
                app: "x".into(),
                exe: format!("/tmp/copy{i}"),
            };
            c.put(c.generation(), "k", &who, 1, b"v", 100, 200).unwrap();
        }
        assert_eq!(c.len(), MAX_ENTRIES);
    }
}
