//! The keeper's own view of the record history.
//!
//! The store runs in a separate process. If the keeper signed whatever tree
//! state the store reported, a compromised store could get a reordered or
//! truncated history signed, pick any counter, or answer a read with a
//! different record. So at unseal the keeper streams every committed record
//! from the store, rebuilds the Merkle frontier itself, applies the same
//! version rules as the store, and checks the result against the signed root
//! under its own key. From then on it extends its own frontier and counter
//! for each write, and checks every record the store returns against the
//! leaf hash it recorded.
//!
//! The tree and each name's view carry an in-memory MAC checked on every
//! use ([`crate::guard`], N57).

use crate::guard::{Canon, Guarded};
use crate::root::SignedRoot;
use crate::storage::Storage;
use crate::store::StoreError;
use crate::store::merkle::Frontier;
use crate::store::record::{Kind, Record};
use crypto::hash::{self, Hash};
use crypto::sign::DualPublicKey;
use proto::SecretName;
use std::collections::BTreeMap;

/// A name's latest version and whether it is deleted. The name it is
/// filed under is in the MAC, so a changed map key shows.
#[derive(Debug, Clone)]
struct Head {
    name: SecretName,
    latest: u64,
    deleted: bool,
}

/// The leaf hashes of up to [`CHUNK`] consecutive versions of one name,
/// `first` onwards (versions run 1, 2, 3... with no gaps: [`Ledger::next`]).
/// One MAC per chunk rather than per version: about 34 B a version instead
/// of about 250 (docs/memory-plan.md, option 3), and a check hashes at most
/// one chunk.
#[derive(Debug, Clone)]
struct Leaves {
    name: SecretName,
    first: u64,
    hashes: Vec<Hash>,
}

/// Versions per [`Leaves`] chunk.
const CHUNK: u64 = 64;

fn put_name(out: &mut Vec<u8>, n: &SecretName) {
    let n = n.as_str().as_bytes();
    out.extend_from_slice(&(n.len() as u64).to_be_bytes());
    out.extend_from_slice(n);
}

impl Canon for Head {
    fn canon(&self, out: &mut Vec<u8>) {
        put_name(out, &self.name);
        out.extend_from_slice(&self.latest.to_be_bytes());
        out.push(u8::from(self.deleted));
    }
}

impl Canon for Leaves {
    fn canon(&self, out: &mut Vec<u8>) {
        put_name(out, &self.name);
        out.extend_from_slice(&self.first.to_be_bytes());
        out.extend_from_slice(&(self.hashes.len() as u64).to_be_bytes());
        for h in &self.hashes {
            out.extend_from_slice(h);
        }
    }
}

/// One name: its head and its records' leaves in chunks, each guarded (a
/// check hashes the head or one chunk, whatever the number of versions).
#[derive(Debug, Clone)]
struct NameView {
    head: Guarded<Head>,
    leaves: Vec<Guarded<Leaves>>,
}

/// Where `version` sits: its chunk and its place in the chunk.
fn slot(version: u64) -> Option<(usize, usize)> {
    let i = version.checked_sub(1)?;
    Some((
        usize::try_from(i / CHUNK).ok()?,
        usize::try_from(i % CHUNK).ok()?,
    ))
}

#[derive(Debug, Clone)]
struct Tree {
    frontier: Frontier,
    counter: u64,
}

impl Canon for Tree {
    fn canon(&self, out: &mut Vec<u8>) {
        // The root hashes every frontier node, so a change to one shows.
        out.extend_from_slice(&self.frontier.size().to_be_bytes());
        out.extend_from_slice(&self.frontier.root());
        out.extend_from_slice(&self.counter.to_be_bytes());
    }
}

const TREE: &str = "ledger tree";
const HEAD: &str = "ledger name";
const LEAF: &str = "ledger leaf";

/// What the keeper knows about the committed history.
#[derive(Debug, Clone)]
pub struct Ledger {
    tree: Guarded<Tree>,
    names: BTreeMap<SecretName, NameView>,
}

/// The state a write will produce, computed before the root is signed.
#[derive(Debug)]
pub struct Next {
    frontier: Frontier,
    name: SecretName,
    version: u64,
    leaf: Hash,
    tombstone: bool,
}

impl Next {
    /// Tree size after the write.
    #[must_use]
    pub fn tree_size(&self) -> u64 {
        self.frontier.size()
    }

    /// Merkle root after the write.
    #[must_use]
    pub fn merkle_root(&self) -> Hash {
        self.frontier.root()
    }
}

impl Ledger {
    /// Rebuild from the store and verify against its signed root.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] if the root is missing or badly signed, the
    /// records break the version rules, or the rebuilt tree does not match
    /// the root; store errors.
    pub fn rebuild<S: Storage + ?Sized>(
        store: &mut S,
        root_pk: &DualPublicKey,
    ) -> Result<Self, StoreError> {
        Self::rebuild_with_root(store, root_pk).map(|(l, _)| l)
    }

    /// [`Ledger::rebuild`], also returning the verified root it was rebuilt
    /// against: the one root the caller may compare with anything else
    /// (the store is asked once; M6 review).
    ///
    /// # Errors
    /// As [`Ledger::rebuild`].
    pub fn rebuild_with_root<S: Storage + ?Sized>(
        store: &mut S,
        root_pk: &DualPublicKey,
    ) -> Result<(Self, SignedRoot), StoreError> {
        let root: SignedRoot = store.root()?.ok_or(StoreError::Corrupt)?;
        root.verify(root_pk).map_err(|_| StoreError::Corrupt)?;
        let mut l = Self {
            tree: Guarded::new(
                TREE,
                Tree {
                    frontier: Frontier::new(),
                    counter: root.body.counter,
                },
            ),
            names: BTreeMap::new(),
        };
        for i in 0..root.body.tree_size {
            let rec = store.record(i)?;
            let next = l.next(&rec).map_err(|_| StoreError::Corrupt)?;
            l.apply_tree(next);
        }
        let (size, merkle) = l.tree();
        if size != root.body.tree_size || !crypto::ct_eq(&merkle, &root.body.merkle_root) {
            return Err(StoreError::Corrupt);
        }
        Ok((l, root))
    }

    /// Bring the ledger up to the store's current signed root by applying
    /// only the records past what it already holds: an unsealed standby
    /// does this on each replicated root, instead of [`Ledger::rebuild`]
    /// (O(n) per write; M6 review). If the store's tree doesn't extend
    /// ours (a shorter tree, or a merkle root that doesn't match after the
    /// new records), it falls back to a full rebuild, which checks
    /// everything.
    ///
    /// # Errors
    /// As [`Ledger::rebuild`].
    pub fn advance<S: Storage + ?Sized>(
        &mut self,
        store: &mut S,
        root_pk: &DualPublicKey,
    ) -> Result<(), StoreError> {
        let root: SignedRoot = store.root()?.ok_or(StoreError::Corrupt)?;
        root.verify(root_pk).map_err(|_| StoreError::Corrupt)?;
        // Applied in place: on any mismatch the full rebuild below
        // replaces the whole ledger, and on its error the caller halts.
        let (ours, _) = self.tree();
        let mut extended = root.body.tree_size >= ours;
        if extended {
            for i in ours..root.body.tree_size {
                let rec = store.record(i)?;
                let Ok(next) = self.next(&rec) else {
                    extended = false;
                    break;
                };
                self.apply_tree(next);
            }
        }
        let (size, merkle) = self.tree();
        if extended && size == root.body.tree_size && crypto::ct_eq(&merkle, &root.body.merkle_root)
        {
            self.tree.update(|t| t.counter = root.body.counter);
            return Ok(());
        }
        *self = Self::rebuild(store, root_pk)?;
        Ok(())
    }

    /// The counter the next root must carry.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] at `u64::MAX`.
    pub fn next_counter(&self) -> Result<u64, StoreError> {
        self.tree
            .get()
            .counter
            .checked_add(1)
            .ok_or(StoreError::Invalid)
    }

    /// Check `rec` against the version rules and compute the tree after it.
    ///
    /// # Errors
    /// [`StoreError::Conflict`] for a wrong version; [`StoreError::NotFound`]
    /// for a tombstone on a missing or deleted name.
    pub fn next(&self, rec: &Record) -> Result<Next, StoreError> {
        let view = self.head(rec.name());
        let latest = view.map_or(0, |v| v.latest);
        if rec.version() != latest.checked_add(1).ok_or(StoreError::Invalid)? {
            return Err(StoreError::Conflict);
        }
        let tombstone = rec.kind() == Kind::Tombstone;
        if tombstone && view.is_none_or(|v| v.deleted) {
            return Err(StoreError::NotFound);
        }
        let bytes = rec.encode();
        let leaf = hash::leaf_hash(&bytes);
        let mut frontier = self.tree.get().frontier.clone();
        frontier.push(leaf)?;
        Ok(Next {
            frontier,
            name: rec.name().clone(),
            version: rec.version(),
            leaf,
            tombstone,
        })
    }

    /// `name`'s head, checked: its MAC, and that it is filed under its
    /// own name.
    fn head(&self, name: &SecretName) -> Option<&Head> {
        let h = self.names.get(name)?.head.get();
        if h.name != *name {
            crate::guard::corrupted(HEAD);
        }
        Some(h)
    }

    /// The leaf hash of `name` at `version`, checked likewise.
    fn leaf(&self, name: &SecretName, version: u64) -> Option<&Hash> {
        let (c, i) = slot(version)?;
        let l = self.names.get(name)?.leaves.get(c)?.get();
        if l.name != *name || slot(l.first) != Some((c, 0)) {
            crate::guard::corrupted(LEAF);
        }
        l.hashes.get(i)
    }

    fn apply_tree(&mut self, next: Next) {
        let head = Head {
            name: next.name.clone(),
            latest: next.version,
            deleted: next.tombstone,
        };
        let name = next.name.clone();
        let view = self.names.entry(next.name).or_insert_with(|| NameView {
            head: Guarded::new(HEAD, head.clone()),
            leaves: Vec::new(),
        });
        view.head = Guarded::new(HEAD, head);
        // `next` checked that this is the version after the latest, so it
        // goes at the end of the last chunk, or starts a new one.
        let Some((c, i)) = slot(next.version) else {
            crate::guard::corrupted(LEAF);
        };
        if c == view.leaves.len() && i == 0 {
            view.leaves.push(Guarded::new(
                LEAF,
                Leaves {
                    name,
                    first: next.version,
                    hashes: vec![next.leaf],
                },
            ));
        } else {
            let placed = view.leaves.get_mut(c).is_some_and(|g| {
                g.update(|l| {
                    let fits = l.name == name && l.hashes.len() == i;
                    if fits {
                        l.hashes.push(next.leaf);
                    }
                    fits
                })
            });
            if !placed {
                crate::guard::corrupted(LEAF);
            }
        }
        self.tree.update(|t| t.frontier = next.frontier);
    }

    /// Record a committed write (after its root is durable).
    pub fn apply(&mut self, next: Next, counter: u64) {
        self.apply_tree(next);
        self.tree.update(|t| t.counter = counter);
    }

    /// The version a new write of `name` must carry.
    #[must_use]
    pub fn next_version(&self, name: &SecretName) -> u64 {
        self.head(name).map_or(1, |v| v.latest.saturating_add(1))
    }

    /// The latest live version of `name`, if any.
    #[must_use]
    pub fn latest(&self, name: &SecretName) -> Option<u64> {
        self.head(name).filter(|v| !v.deleted).map(|v| v.latest)
    }

    /// Check that `rec` is exactly the committed record for its name and
    /// version.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] if the keeper has no such record or the bytes
    /// differ.
    pub fn verify(&self, name: &SecretName, version: u64, rec: &Record) -> Result<(), StoreError> {
        let leaf = self.leaf(name, version).ok_or(StoreError::Corrupt)?;
        if rec.name() != name
            || rec.version() != version
            || !crypto::ct_eq(&hash::leaf_hash(&rec.encode()), leaf)
        {
            return Err(StoreError::Corrupt);
        }
        Ok(())
    }

    /// The committed tree: its size and Merkle root, as the keeper holds
    /// them.
    #[must_use]
    pub fn tree(&self) -> (u64, Hash) {
        let t = self.tree.get();
        (t.frontier.size(), t.frontier.root())
    }

    /// Whether the keeper knows a committed record for this name and version.
    #[must_use]
    pub fn has(&self, name: &SecretName, version: u64) -> bool {
        self.leaf(name, version).is_some()
    }

    /// Live names under `prefix` with their latest versions, in name order,
    /// starting after `after`, at most `limit` of them, leaving out names
    /// under `skip`.
    #[must_use]
    pub fn list(
        &self,
        prefix: &str,
        after: Option<&SecretName>,
        limit: usize,
        skip: Option<&str>,
    ) -> Vec<(SecretName, u64)> {
        use core::ops::Bound;
        let start = after.map_or(Bound::Unbounded, |a| Bound::Excluded(a.clone()));
        self.names
            .range((start, Bound::Unbounded))
            .map(|(n, v)| (n, v.head.get()))
            .filter(|(n, v)| {
                if v.name != **n {
                    crate::guard::corrupted(HEAD);
                }
                !v.deleted
                    && n.as_str().starts_with(prefix)
                    && skip.is_none_or(|s| !n.as_str().starts_with(s))
            })
            .take(limit)
            .map(|(n, v)| (n.clone(), v.latest))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::root::SignedRoot;
    use crate::service::{self, SealedVault, ServiceError};
    use crate::storage::{KeyFile, Storage, TreeState};
    use crate::store::record::Record;
    use crate::store::{Store, StoreError};
    use proto::SecretName;

    /// A store process gone bad: delegates to a real store, then lies.
    #[derive(Debug)]
    struct Lying {
        inner: Store,
        /// Answer `get` with another name's latest record.
        swap_get: Option<SecretName>,
        /// Report a tree state off by one counter.
        bad_counter: bool,
        /// Hide the last committed record from `record()` (truncation).
        hide_last: bool,
    }

    impl Storage for Lying {
        fn append(&mut self, rec: &Record) -> Result<u64, StoreError> {
            self.inner.append(rec)
        }
        fn read_back(&mut self, index: u64) -> Result<Record, StoreError> {
            self.inner.read_back(index)
        }
        fn tree_state(&mut self) -> Result<TreeState, StoreError> {
            let mut t = Storage::tree_state(&mut self.inner)?;
            if self.bad_counter {
                t.next_counter = t.next_counter.saturating_add(5);
            }
            Ok(t)
        }
        fn commit_root(&mut self, root: &SignedRoot) -> Result<(), StoreError> {
            self.inner.commit_root(root)
        }
        fn root(&mut self) -> Result<Option<SignedRoot>, StoreError> {
            Storage::root(&mut self.inner)
        }
        fn latest(&mut self, name: &SecretName) -> Result<Option<Record>, StoreError> {
            Storage::latest(&mut self.inner, name)
        }
        fn get(&mut self, name: &SecretName, version: u64) -> Result<Option<Record>, StoreError> {
            match &self.swap_get {
                Some(other) => Storage::latest(&mut self.inner, other),
                None => Storage::get(&mut self.inner, name, version),
            }
        }
        fn next_version(&mut self, name: &SecretName) -> Result<u64, StoreError> {
            Storage::next_version(&mut self.inner, name)
        }
        fn list(&mut self, prefix: &str) -> Result<Vec<(SecretName, u64)>, StoreError> {
            Storage::list(&mut self.inner, prefix)
        }
        fn compact(&mut self) -> Result<(), StoreError> {
            self.inner.compact()
        }
        fn read_file(&mut self, which: KeyFile) -> Result<Option<Vec<u8>>, StoreError> {
            Storage::read_file(&mut self.inner, which)
        }
        fn record(&mut self, index: u64) -> Result<Record, StoreError> {
            if self.hide_last && index.saturating_add(1) == self.inner.tree_size() {
                // Pretend an earlier record sits here instead.
                return self.inner.record(0);
            }
            self.inner.record(index)
        }
    }

    fn n(s: &str) -> SecretName {
        SecretName::new(s).unwrap()
    }

    fn setup() -> (std::path::PathBuf, Vec<memlock::LockedBuf>) {
        let r: [u8; 8] = crypto::rng::array();
        let dir = std::env::temp_dir().join(format!("ov-ledger-{}", u64::from_be_bytes(r)));
        let (shares, mut v) =
            service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        v.put(&n("a"), b"secret-a", [0; 32], 2).unwrap();
        v.put(&n("b"), b"secret-b", [0; 32], 3).unwrap();
        (dir, shares)
    }

    fn open(
        dir: &std::path::Path,
        shares: &[memlock::LockedBuf],
        lie: impl FnOnce(&mut Lying),
    ) -> Result<service::Vault<Lying>, ServiceError> {
        let pk = crypto::sign::DualPublicKey::decode(
            &std::fs::read(dir.join(service::ROOT_PUB)).unwrap(),
        )
        .unwrap();
        let mut l = Lying {
            inner: Store::open(dir, &pk).unwrap(),
            swap_get: None,
            bad_counter: false,
            hide_last: false,
        };
        lie(&mut l);
        let mut s = SealedVault::with_storage(l).unwrap();
        s.submit(shares[0].as_slice()).unwrap();
        s.submit(shares[1].as_slice()).unwrap();
        s.unseal().map_err(|b| b.1)
    }

    /// A flipped bit in the tree or in a name's view fails its MAC (the
    /// keeper would then stop: `guard::corrupted`).
    #[test]
    fn the_tree_and_each_view_are_guarded() {
        use crate::root::RootBody;
        let key = crypto::sign::DualSigningKey::generate().unwrap();
        let r: [u8; 8] = crypto::rng::array();
        let dir = std::env::temp_dir().join(format!("ov-ledger-g-{}", u64::from_be_bytes(r)));
        let mut st = Store::open(&dir, key.public()).unwrap();
        st.append(&crate::store::tests::value("a", 1, b"x"))
            .unwrap();
        let root = RootBody {
            tree_size: st.tree_size(),
            merkle_root: st.merkle_root(),
            counter: st.next_counter(),
            timestamp: 1,
        }
        .sign(&key)
        .unwrap();
        st.commit_root(&root).unwrap();
        let mut l = super::Ledger::rebuild(&mut st, key.public()).unwrap();
        assert_eq!(l.latest(&n("a")), Some(1));
        assert!(l.tree.intact());
        l.tree.raw_mut().counter ^= 1;
        assert!(!l.tree.intact());
        let view = l.names.values_mut().next().unwrap();
        assert!(view.head.intact());
        view.head.raw_mut().deleted = true;
        assert!(!view.head.intact());
        let leaf = view.leaves.first_mut().unwrap();
        assert!(leaf.intact());
        leaf.raw_mut().hashes[0][0] ^= 1;
        assert!(!leaf.intact());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Leaves go in chunks of 64 versions: every version across chunk
    /// boundaries checks, a record from another version is refused, and a
    /// flipped bit in a later chunk is caught.
    #[test]
    fn leaves_across_chunks() {
        use crate::root::RootBody;
        let key = crypto::sign::DualSigningKey::generate().unwrap();
        let r: [u8; 8] = crypto::rng::array();
        let dir = std::env::temp_dir().join(format!("ov-ledger-c-{}", u64::from_be_bytes(r)));
        let mut st = Store::open(&dir, key.public()).unwrap();
        let mut recs = Vec::new();
        for v in 1..=150u64 {
            let name = if v % 3 == 0 { "b" } else { "a" };
            let rec = crate::store::tests::value(name, st.next_version(&n(name)), b"x");
            st.append(&rec).unwrap();
            let root = RootBody {
                tree_size: st.tree_size(),
                merkle_root: st.merkle_root(),
                counter: st.next_counter(),
                timestamp: 1,
            }
            .sign(&key)
            .unwrap();
            st.commit_root(&root).unwrap();
            recs.push(rec);
        }
        let mut l = super::Ledger::rebuild(&mut st, key.public()).unwrap();
        assert_eq!(l.latest(&n("a")), Some(100));
        assert_eq!(l.latest(&n("b")), Some(50));
        for rec in &recs {
            l.verify(rec.name(), rec.version(), rec).unwrap();
        }
        assert!(!l.has(&n("a"), 0) && !l.has(&n("a"), 101) && l.has(&n("a"), 65));
        let other = &recs[1];
        assert!(l.verify(other.name(), 65, other).is_err());
        let view = l.names.get_mut(&n("a")).unwrap();
        assert_eq!(view.leaves.len(), 2);
        assert_eq!(view.leaves[1].get().hashes.len(), 36);
        view.leaves[1].raw_mut().hashes[3][0] ^= 1;
        assert!(!view.leaves[1].intact());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn honest_store_works() {
        let (dir, shares) = setup();
        let mut v = open(&dir, &shares, |_| {}).unwrap();
        assert_eq!(v.get(&n("a"), None).unwrap().value.as_slice(), b"secret-a");
        assert_eq!(v.list("").unwrap().len(), 2);
        let page = v.list_page("", Some(&n("a")), 10).unwrap();
        assert_eq!(page, vec![(n("b"), 1)]);
        assert_eq!(v.put(&n("a"), b"a2", [0; 32], 4).unwrap(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn swapped_record_is_refused() {
        let (dir, shares) = setup();
        let mut v = open(&dir, &shares, |l| l.swap_get = Some(n("b"))).unwrap();
        assert_eq!(
            v.get(&n("a"), None).unwrap_err(),
            ServiceError::Store(StoreError::Corrupt)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forged_tree_state_halts_instead_of_signing() {
        let (dir, shares) = setup();
        let mut v = open(&dir, &shares, |l| l.bad_counter = true).unwrap();
        assert!(v.put(&n("c"), b"x", [0; 32], 4).is_err());
        assert!(v.is_halted());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rewritten_history_fails_unseal() {
        let (dir, shares) = setup();
        let e = open(&dir, &shares, |l| l.hide_last = true).unwrap_err();
        assert_eq!(e, ServiceError::Store(StoreError::Corrupt));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
