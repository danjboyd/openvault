//! The keeper's view of the store (docs/m1-plan.md step 5).
//!
//! The keeper runs the write path but never touches the filesystem, so it
//! reaches the store through this trait: in-process ([`Store`]) for tests and
//! the single-process mode, or over a socketpair to the store process
//! (`ipc::StoreClient`). Every call can fail because the IPC form can.

use crate::root::SignedRoot;
use crate::store::record::Record;
use crate::store::{Store, StoreError, fsutil};
use crypto::hash::Hash;
use proto::SecretName;

/// See [`KeyFile::Promoted`].
pub const PROMOTED: &str = "promoted";

/// Files outside the log that the keeper needs; the store reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFile {
    /// MK sealed under RK.
    MkBlob,
    /// Signing seeds and CA key sealed under RK.
    KeysBlob,
    /// Root-signing public key.
    RootPub,
    /// Internal CA certificate.
    CaCert,
    /// The unseal key's seed (sealed admin traffic, N26).
    UnsealKey,
    /// Written when a standby is promoted (M6 piece 3): from then on it
    /// is a primary, whatever its flags say.
    Promoted,
    /// With an HSM: the signing keys for the PIN path (M8, `keys.hsm`).
    KeysHsm,
}

impl KeyFile {
    /// The file name in the data directory.
    #[must_use]
    pub fn file_name(self) -> &'static str {
        match self {
            Self::MkBlob => crate::service::MK_BLOB,
            Self::KeysBlob => crate::service::KEYS_BLOB,
            Self::RootPub => crate::service::ROOT_PUB,
            Self::CaCert => crate::service::CA_CERT,
            Self::UnsealKey => crate::adminseal::UNSEAL_KEY,
            Self::Promoted => PROMOTED,
            Self::KeysHsm => crate::service::KEYS_HSM,
        }
    }

    /// Wire code.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::MkBlob => 1,
            Self::KeysBlob => 2,
            Self::RootPub => 3,
            Self::CaCert => 4,
            Self::UnsealKey => 5,
            Self::Promoted => 6,
            Self::KeysHsm => 7,
        }
    }

    /// From a wire code.
    #[must_use]
    pub fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::MkBlob,
            2 => Self::KeysBlob,
            3 => Self::RootPub,
            4 => Self::CaCert,
            5 => Self::UnsealKey,
            6 => Self::Promoted,
            7 => Self::KeysHsm,
            _ => return None,
        })
    }
}

/// What the next signed root must cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeState {
    /// Records in the tree, pending one included.
    pub tree_size: u64,
    /// Merkle root over them.
    pub merkle_root: Hash,
    /// Counter the next root must carry.
    pub next_counter: u64,
}

/// Store operations the keeper uses.
pub trait Storage {
    /// Write-path step 3.
    ///
    /// # Errors
    /// Store errors.
    fn append(&mut self, rec: &Record) -> Result<u64, StoreError>;
    /// Write-path step 4.
    ///
    /// # Errors
    /// Store errors.
    fn read_back(&mut self, index: u64) -> Result<Record, StoreError>;
    /// Inputs for the next root.
    ///
    /// # Errors
    /// Store errors.
    fn tree_state(&mut self) -> Result<TreeState, StoreError>;
    /// Write-path step 6.
    ///
    /// # Errors
    /// Store errors.
    fn commit_root(&mut self, root: &SignedRoot) -> Result<(), StoreError>;
    /// The current signed root.
    ///
    /// # Errors
    /// Store errors.
    fn root(&mut self) -> Result<Option<SignedRoot>, StoreError>;
    /// Latest committed live value of `name`.
    ///
    /// # Errors
    /// Store errors.
    fn latest(&mut self, name: &SecretName) -> Result<Option<Record>, StoreError>;
    /// A committed value by version.
    ///
    /// # Errors
    /// Store errors.
    fn get(&mut self, name: &SecretName, version: u64) -> Result<Option<Record>, StoreError>;
    /// Version the next record for `name` must carry.
    ///
    /// # Errors
    /// Store errors.
    fn next_version(&mut self, name: &SecretName) -> Result<u64, StoreError>;
    /// Live names under `prefix`.
    ///
    /// # Errors
    /// Store errors.
    fn list(&mut self, prefix: &str) -> Result<Vec<(SecretName, u64)>, StoreError>;
    /// Compact log into snapshot.
    ///
    /// # Errors
    /// Store errors.
    fn compact(&mut self) -> Result<(), StoreError>;
    /// Read one of the key files, if present.
    ///
    /// # Errors
    /// Store errors.
    fn read_file(&mut self, which: KeyFile) -> Result<Option<Vec<u8>>, StoreError>;
    /// Committed record by global index.
    ///
    /// # Errors
    /// [`StoreError::NotFound`] past the committed size; store errors.
    fn record(&mut self, index: u64) -> Result<Record, StoreError>;
    /// A standby's catch-up: see [`Store::catch_up_begin`]. Stores that
    /// don't replicate refuse.
    ///
    /// # Errors
    /// Store errors.
    fn catch_up_begin(&mut self, _root: &SignedRoot) -> Result<(), StoreError> {
        Err(StoreError::Invalid)
    }
    /// See [`Store::catch_up_record`].
    ///
    /// # Errors
    /// Store errors.
    fn catch_up_record(&mut self, _rec: &Record) -> Result<(), StoreError> {
        Err(StoreError::Invalid)
    }
    /// Record, durably, that this standby was promoted.
    ///
    /// # Errors
    /// Store errors.
    fn mark_promoted(&mut self) -> Result<(), StoreError> {
        Err(StoreError::Invalid)
    }
    /// See [`Store::discard_pending`].
    ///
    /// # Errors
    /// Store errors.
    fn discard_pending(&mut self) -> Result<(), StoreError> {
        Err(StoreError::Invalid)
    }
    /// See [`Store::catch_up_finish`].
    ///
    /// # Errors
    /// Store errors.
    fn catch_up_finish(&mut self) -> Result<(), StoreError> {
        Err(StoreError::Invalid)
    }
    /// See [`Store::scrub`].
    ///
    /// # Errors
    /// Store errors.
    fn scrub(&mut self) -> Result<(), StoreError> {
        Err(StoreError::Invalid)
    }
    /// Write a backup bundle ([`crate::backup::write`]); its root counter.
    ///
    /// # Errors
    /// Store errors.
    fn backup(&mut self) -> Result<u64, StoreError> {
        Err(StoreError::Invalid)
    }
    /// Check the newest bundle ([`crate::backup::verify_newest`]); its
    /// root counter.
    ///
    /// # Errors
    /// Store errors.
    fn backup_verify(&mut self) -> Result<u64, StoreError> {
        Err(StoreError::Invalid)
    }
    /// The root of the bundle with this counter, if it can be restored
    /// here ([`crate::backup::restore_check`]).
    ///
    /// # Errors
    /// Store errors.
    fn restore_check(&mut self, _counter: u64) -> Result<SignedRoot, StoreError> {
        Err(StoreError::Invalid)
    }
    /// Install that bundle under the keeper's new root
    /// ([`crate::backup::restore_install`]).
    ///
    /// # Errors
    /// Store errors.
    fn restore_install(&mut self, _counter: u64, _root: &SignedRoot) -> Result<(), StoreError> {
        Err(StoreError::Invalid)
    }
}

impl Storage for Store {
    fn catch_up_begin(&mut self, root: &SignedRoot) -> Result<(), StoreError> {
        Self::catch_up_begin(self, root)
    }
    fn catch_up_record(&mut self, rec: &Record) -> Result<(), StoreError> {
        Self::catch_up_record(self, rec)
    }
    fn catch_up_finish(&mut self) -> Result<(), StoreError> {
        Self::catch_up_finish(self)
    }
    fn discard_pending(&mut self) -> Result<(), StoreError> {
        Self::discard_pending(self)
    }
    fn scrub(&mut self) -> Result<(), StoreError> {
        Self::scrub(self)
    }
    fn backup(&mut self) -> Result<u64, StoreError> {
        crate::backup::write(self)
    }
    fn backup_verify(&mut self) -> Result<u64, StoreError> {
        crate::backup::verify_newest(self.dir(), self.root_pk())
    }
    fn restore_check(&mut self, counter: u64) -> Result<SignedRoot, StoreError> {
        crate::backup::restore_check(self, counter)
    }
    fn restore_install(&mut self, counter: u64, root: &SignedRoot) -> Result<(), StoreError> {
        crate::backup::restore_install(self, counter, root)
    }
    fn mark_promoted(&mut self) -> Result<(), StoreError> {
        fsutil::replace(self.dir(), PROMOTED, b"promoted\n")
    }
    fn append(&mut self, rec: &Record) -> Result<u64, StoreError> {
        Store::append(self, rec)
    }

    fn read_back(&mut self, index: u64) -> Result<Record, StoreError> {
        Store::read_back(self, index)
    }

    fn tree_state(&mut self) -> Result<TreeState, StoreError> {
        Ok(TreeState {
            tree_size: self.tree_size(),
            merkle_root: self.merkle_root(),
            next_counter: self.next_counter(),
        })
    }

    fn commit_root(&mut self, root: &SignedRoot) -> Result<(), StoreError> {
        Store::commit_root(self, root)
    }

    fn root(&mut self) -> Result<Option<SignedRoot>, StoreError> {
        Ok(Store::root(self).cloned())
    }

    fn latest(&mut self, name: &SecretName) -> Result<Option<Record>, StoreError> {
        Ok(Store::latest(self, name).cloned())
    }

    fn get(&mut self, name: &SecretName, version: u64) -> Result<Option<Record>, StoreError> {
        Ok(Store::get(self, name, version).cloned())
    }

    fn next_version(&mut self, name: &SecretName) -> Result<u64, StoreError> {
        Ok(Store::next_version(self, name))
    }

    fn list(&mut self, prefix: &str) -> Result<Vec<(SecretName, u64)>, StoreError> {
        Ok(Store::list(self, prefix))
    }

    fn compact(&mut self) -> Result<(), StoreError> {
        Store::compact(self)
    }

    fn read_file(&mut self, which: KeyFile) -> Result<Option<Vec<u8>>, StoreError> {
        fsutil::read_opt(&self.dir().join(which.file_name()))
    }

    fn record(&mut self, index: u64) -> Result<Record, StoreError> {
        Store::record(self, index)
    }
}
