//! Compact Merkle frontier (RFC 6962 § 2.1, SHA-512/256).
//!
//! The frontier holds one perfect-subtree root per set bit of the tree size,
//! largest first. Appending merges equal-sized subtrees, so it costs
//! O(log n); the root folds the frontier right to left, which is exactly
//! RFC 6962's MTH because its split point (the largest power of two below n)
//! is the frontier's leading subtree.
//!
//! Serialized as `size u64 | count u8 | count × [32]`.

use super::StoreError;
use super::codec::Cur;
use crypto::hash::{self, HASH_LEN, Hash};

/// The compact state of a Merkle tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frontier {
    size: u64,
    nodes: Vec<Hash>,
}

impl Frontier {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of leaves.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Append an already-hashed leaf.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] if the tree is full (2^64 − 1 leaves).
    pub fn push(&mut self, leaf: Hash) -> Result<(), StoreError> {
        let merges = self.size.trailing_ones();
        let new_size = self.size.checked_add(1).ok_or(StoreError::Invalid)?;
        let mut acc = leaf;
        for _ in 0..merges {
            let left = self.nodes.pop().ok_or(StoreError::Corrupt)?;
            acc = hash::node_hash(&left, &acc);
        }
        self.nodes.push(acc);
        self.size = new_size;
        Ok(())
    }

    /// Append a record's encoded bytes as a leaf.
    ///
    /// # Errors
    /// As for [`Frontier::push`].
    pub fn push_record(&mut self, record_bytes: &[u8]) -> Result<(), StoreError> {
        self.push(hash::leaf_hash(record_bytes))
    }

    /// The Merkle tree hash (MTH); the empty tree hashes to `H("")`.
    #[must_use]
    pub fn root(&self) -> Hash {
        let mut iter = self.nodes.iter().rev();
        let Some(last) = iter.next() else {
            return hash::sha512_256(&[]);
        };
        iter.fold(*last, |acc, left| hash::node_hash(left, &acc))
    }

    /// Serialize for the snapshot.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.size.to_be_bytes());
        // At most 64 nodes (one per bit of a u64).
        out.push(u8::try_from(self.nodes.len()).unwrap_or(u8::MAX));
        for n in &self.nodes {
            out.extend_from_slice(n);
        }
        out
    }

    /// Deserialize, checking the node count matches the size.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`].
    pub fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let mut c = Cur::new(bytes);
        let size = c.u64()?;
        let count = c.u8()?;
        if u32::from(count) != size.count_ones() {
            return Err(StoreError::Corrupt);
        }
        let mut nodes = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            nodes.push(c.array::<HASH_LEN>()?);
        }
        c.finish()?;
        Ok(Self { size, nodes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| hash::leaf_hash(&i.to_be_bytes())).collect()
    }

    #[test]
    fn matches_reference_for_first_200_sizes() {
        let ls = leaves(200);
        let mut f = Frontier::new();
        assert_eq!(f.root(), hash::merkle_root(&[]));
        for (i, l) in ls.iter().enumerate() {
            f.push(*l).unwrap();
            assert_eq!(f.root(), hash::merkle_root(&ls[..=i]), "size {}", i + 1);
            assert_eq!(f.size(), (i + 1) as u64);
        }
    }

    #[test]
    fn encode_decode() {
        let mut f = Frontier::new();
        for l in leaves(13) {
            f.push(l).unwrap();
        }
        let d = Frontier::decode(&f.encode()).unwrap();
        assert_eq!(d, f);
        assert_eq!(d.root(), f.root());
    }

    #[test]
    fn decode_rejects_bad_count_and_trailing() {
        let mut f = Frontier::new();
        for l in leaves(5) {
            f.push(l).unwrap();
        }
        let mut e = f.encode();
        e[8] = 3;
        assert_eq!(Frontier::decode(&e).unwrap_err(), StoreError::Corrupt);
        let mut e = f.encode();
        e.push(0);
        assert_eq!(Frontier::decode(&e).unwrap_err(), StoreError::Corrupt);
    }

    proptest! {
        #[test]
        fn frontier_root_equals_reference(n in 0usize..300) {
            let ls = leaves(n);
            let mut f = Frontier::new();
            for l in &ls { f.push(*l).unwrap(); }
            prop_assert_eq!(f.root(), hash::merkle_root(&ls));
            let d = Frontier::decode(&f.encode()).unwrap();
            prop_assert_eq!(d.root(), f.root());
        }

        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = Frontier::decode(&bytes);
        }
    }
}
