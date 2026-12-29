//! The vault service core: the write path (spec § Integrity "Write path")
//! and reads, joining the store and the keeper.
//!
//! Process separation comes later in M1; then `Store` lives in the storage
//! process and `Unsealed` in the keeper, and the calls below become imsg
//! round trips. The order of steps does not change.
//!
//! Any failure after a record is appended is fatal: the vault refuses all
//! further work, and the operator restarts it. On restart the store drops
//! the uncommitted record (docs/m1-plan.md "Recovery").

use crate::adminseal::{self, KEEPER_PUB, KeeperPub, UNSEAL_KEY};
use crate::keeper::{self, CeremonyOutput, KeeperError, Sealed, Unsealed};
use crate::ledger::Ledger;
use crate::pki::{Ca, PkiError};
use crate::root::{RootBody, SignedRoot};
use crate::storage::{KeyFile, Storage};
use crate::store::record::Record;
use crate::store::{Store, StoreError, fsutil};
use core::fmt;
use crypto::e2e::AgentKemSecret;
use crypto::hash::Hash;
use crypto::record::RecordAad;
use crypto::sign::DualPublicKey;
use memlock::LockedBuf;
use proto::name::SecretName;
use std::path::Path;

/// File holding MK sealed under RK.
pub const MK_BLOB: &str = "mk.blob";
/// File holding the signing seeds sealed under RK.
pub const KEYS_BLOB: &str = "keys.blob";
/// With an HSM: the signing keys for the PIN path (M8).
pub const KEYS_HSM: &str = "keys.hsm";
/// File holding the root-signing public key (needed to verify the store
/// before unseal).
pub const ROOT_PUB: &str = "root.pub";
/// The internal CA certificate (DER). Admins and agents pin it.
pub const CA_CERT: &str = "ca.crt";
/// The TLS server certificate (DER).
pub const TLS_CERT: &str = "tls.crt";
/// The TLS server key (PKCS#8, unencrypted, 0600): DECISIONS F4.
pub const TLS_KEY: &str = "tls.key";
/// The logger's client certificate for the collector (N45).
pub const LOGGER_CERT: &str = "logger.crt";
/// A primary's node certificate and key, for replicating to its standby.
pub const NODE_CERT: &str = "node.crt";
/// See [`NODE_CERT`].
pub const NODE_KEY: &str = "node.key";
/// The standby's server certificate and key, written to `init -o`; the
/// operator installs them as the standby's `tls.crt` and `tls.key`.
pub const STANDBY_CERT: &str = "standby.crt";
/// See [`STANDBY_CERT`].
pub const STANDBY_KEY: &str = "standby.key";
/// The standby's own node certificate and key, written to `init -o`: the
/// operator installs them as the standby's `node.crt` and `node.key`, so
/// once promoted it can replicate to a new standby (re-seeding).
pub const STANDBY_NODE_CERT: &str = "standby-node.crt";
/// See [`STANDBY_NODE_CERT`].
pub const STANDBY_NODE_KEY: &str = "standby-node.key";
/// The logger's key (PKCS#8, unencrypted, 0600, like [`TLS_KEY`]).
pub const LOGGER_KEY: &str = "logger.key";
/// The collector's server certificate, in `vaultd init -o`'s output.
pub const COLLECT_CERT: &str = "collect.crt";
/// The collector's key, in `vaultd init -o`'s output.
pub const COLLECT_KEY: &str = "collect.key";

/// Service failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    /// Storage error.
    Store(StoreError),
    /// Keeper error.
    Keeper(KeeperError),
    /// No such secret (or it was deleted).
    NotFound,
    /// The vault already holds a key ceremony's output.
    AlreadyInitialised,
    /// The vault has no key ceremony output yet.
    NotInitialised,
    /// Certificate generation or issuance failed.
    Pki(PkiError),
    /// An earlier write failed after its record was appended. Restart.
    Halted,
    /// A pushed policy failed to parse or validate.
    Policy,
    /// An admin signature the keeper requires was missing or invalid.
    AdminAuth,
    /// Unseal refused: a witness has seen a newer root (see `witness`).
    RolledBack,
    /// Unseal refused: no rollback witness reachable or configured.
    NoWitness,
    /// The standby can't be reached or didn't confirm: no standby, no
    /// write (the write was undone; nothing halted).
    StandbyUnavailable,
    /// Written and committed here, but the standby didn't confirm the
    /// root (nor the catch-up after it): not confirmed to the client
    /// (N52). A read shows whether it is there.
    NotReplicated,
    /// The standby holds a different history at our counter: it is never
    /// written over; the operator decides (runbook).
    StandbyDiverged,
    /// The admin already has `ops::MAX_PENDING_PER_ADMIN` pending operations.
    TooManyPending,
    /// A signed request outside the clock window, a replay, or a policy not
    /// newer than the stored one.
    Stale,
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => write!(f, "store: {e:?}"),
            Self::Keeper(e) => write!(f, "keeper: {e}"),
            Self::NotFound => f.write_str("not found"),
            Self::AlreadyInitialised => f.write_str("vault already initialised"),
            Self::NotInitialised => f.write_str("vault not initialised"),
            Self::Pki(e) => write!(f, "pki: {e}"),
            Self::Halted => f.write_str("vault halted after a failed write; restart it"),
            Self::Policy => f.write_str("policy rejected"),
            Self::AdminAuth => f.write_str("admin signature rejected"),
            Self::RolledBack => f.write_str("a rollback witness has seen a newer root"),
            Self::NoWitness => f.write_str("no rollback witness reachable"),
            Self::StandbyUnavailable => f.write_str("the standby did not confirm the write"),
            Self::NotReplicated => f.write_str("written here, but the standby did not confirm it"),
            Self::StandbyDiverged => f.write_str("the standby holds a different history"),
            Self::TooManyPending => f.write_str("too many pending operations for this admin"),
            Self::Stale => f.write_str("stale request"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<StoreError> for ServiceError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<PkiError> for ServiceError {
    fn from(e: PkiError) -> Self {
        Self::Pki(e)
    }
}

impl From<crypto::Error> for ServiceError {
    fn from(e: crypto::Error) -> Self {
        Self::Keeper(KeeperError::Crypto(e))
    }
}

impl From<KeeperError> for ServiceError {
    fn from(e: KeeperError) -> Self {
        Self::Keeper(e)
    }
}

type Result<T> = core::result::Result<T, ServiceError>;

fn read_required(dir: &Path, name: &str) -> Result<Vec<u8>> {
    fsutil::read_opt(&dir.join(name))?.ok_or(ServiceError::NotInitialised)
}

/// First install: generate the internal CA and the TLS server certificate
/// for `server_names`, run the key ceremony, and write blobs, certificates
/// and the genesis root. Returns the shares (show each once to its holder)
/// and the running vault.
///
/// # Errors
/// [`ServiceError::AlreadyInitialised`] if blobs or a root exist;
/// [`ServiceError::Pki`] for bad server names.
pub fn initialise(
    dir: &Path,
    k: u8,
    n: u8,
    now: u64,
    server_names: &[String],
) -> Result<(Vec<LockedBuf>, Vault)> {
    initialise_with(dir, k, n, now, server_names, None)
}

/// [`initialise`] for a vault with an HSM (M8): MK goes into `device`
/// behind `pin`, records are format 2, and `keys.hsm` is written for the
/// PIN path. The shares still unseal it (recovery, the standby).
///
/// # Errors
/// As [`initialise`]; the device's refusal.
pub fn initialise_hsm(
    dir: &Path,
    k: u8,
    n: u8,
    now: u64,
    server_names: &[String],
    device: &mut dyn crate::hsm::Device,
    pin: &[u8],
) -> Result<(Vec<LockedBuf>, Vault)> {
    initialise_with(dir, k, n, now, server_names, Some((device, pin)))
}

fn initialise_with(
    dir: &Path,
    k: u8,
    n: u8,
    now: u64,
    server_names: &[String],
    hsm: Option<(&mut dyn crate::hsm::Device, &[u8])>,
) -> Result<(Vec<LockedBuf>, Vault)> {
    let io = |e: std::io::Error| ServiceError::Store(StoreError::from(e));
    std::fs::create_dir_all(dir).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io)?;
    }
    for f in [
        MK_BLOB,
        KEYS_BLOB,
        KEYS_HSM,
        ROOT_PUB,
        CA_CERT,
        TLS_KEY,
        UNSEAL_KEY,
        KEEPER_PUB,
        crate::audit::AUDIT_PUB,
        crate::store::ROOT_FILE,
    ] {
        if dir.join(f).exists() {
            return Err(ServiceError::AlreadyInitialised);
        }
    }
    let ca = Ca::generate(now)?;
    let tls = ca.issue_server(server_names, now)?;
    let (out, keeper) = match hsm {
        None => keeper::ceremony(k, n, now, &ca.key_pkcs8())?,
        Some((device, pin)) => keeper::ceremony_hsm(k, n, now, &ca.key_pkcs8(), device, pin)?,
    };
    let CeremonyOutput {
        shares,
        mk_blob,
        keys_blob,
        genesis_root,
        keys_hsm,
    } = out;
    fsutil::replace(dir, MK_BLOB, &mk_blob)?;
    fsutil::replace(dir, KEYS_BLOB, &keys_blob)?;
    if let Some(k) = keys_hsm {
        fsutil::replace(dir, KEYS_HSM, &k)?;
    }
    fsutil::replace(dir, ROOT_PUB, &keeper.root_public().encode())?;
    fsutil::replace(dir, CA_CERT, ca.cert_der())?;
    fsutil::replace(dir, TLS_CERT, &tls.cert_der)?;
    fsutil::replace(dir, TLS_KEY, &tls.key_pkcs8)?;
    // Sealed admin traffic (N26): the unseal key at rest, and what
    // vaultctl pins.
    let unseal = AgentKemSecret::generate()?;
    fsutil::replace(dir, UNSEAL_KEY, unseal.expose_seed())?;
    let pinned = KeeperPub {
        unseal: unseal.public_key()?,
        admin: keeper.admin_seal_public()?,
        root: keeper.root_public().clone(),
    };
    fsutil::replace(dir, KEEPER_PUB, &pinned.encode())?;
    fsutil::replace(
        dir,
        crate::audit::AUDIT_PUB,
        &keeper.audit_public().encode(),
    )?;
    let mut store = Store::open(dir, keeper.root_public())?;
    store.commit_root(&genesis_root)?;
    let ledger = Ledger::rebuild(&mut store, keeper.root_public())?;
    Ok((shares, Vault::new(store, keeper, ledger)))
}

/// A sealed vault: its store verified against the root key, awaiting shares.
#[derive(Debug)]
pub struct SealedVault<S: Storage = Store> {
    root_pk: DualPublicKey,
    storage: S,
    shares: Sealed,
    admin_get: bool,
    /// Seconds from unseal to the daily restart (N60).
    restart_every: u64,
    unseal_key: AgentKemSecret,
    unseal_nonce: [u8; 16],
    /// Request IDs of shares already opened this start: a share is used
    /// once, so a frontend can't record shares and replay them later.
    used_rids: Vec<[u8; 16]>,
    /// Asked before unseal (piece 2 of M6).
    witnesses: crate::witness::Witnesses,
    /// A standby: applies the primary's replication, serves no secrets.
    standby: bool,
    /// A primary's link to its standby, handed to the vault at unseal.
    link: Option<Box<dyn crate::replica::Link + Send>>,
    /// When the last scrub passed (0: not yet).
    last_scrub: u64,
    /// Admins' approvals of an unseal without witnesses (N40).
    without: Vec<crate::without::Approval>,
    /// The HSM, for `hsm-pin` unseal (M8).
    hsm: Option<Box<dyn crate::hsm::Device>>,
}

/// Shares accepted per keeper start before it refuses more (a restart
/// clears it). Far above any threshold; it bounds the replay list.
const MAX_SHARE_REQUESTS: usize = 1024;

impl SealedVault<Store> {
    /// Open and verify the store in `dir` (crash recovery runs here, before
    /// unseal). Single-process mode and tests.
    ///
    /// # Errors
    /// [`ServiceError::NotInitialised`], or `Corrupt` from the store.
    pub fn open(dir: &Path) -> Result<Self> {
        let root_pk = DualPublicKey::decode(&read_required(dir, ROOT_PUB)?)
            .map_err(|_| ServiceError::Store(StoreError::Corrupt))?;
        Self::with_storage(Store::open(dir, &root_pk)?)
    }
}

impl<S: Storage> SealedVault<S> {
    /// Wrap an already-verified store (the store process opened it).
    ///
    /// # Errors
    /// [`ServiceError::NotInitialised`] if there is no root or root key.
    pub fn with_storage(mut storage: S) -> Result<Self> {
        let pk = storage
            .read_file(KeyFile::RootPub)?
            .ok_or(ServiceError::NotInitialised)?;
        let root_pk =
            DualPublicKey::decode(&pk).map_err(|_| ServiceError::Store(StoreError::Corrupt))?;
        if storage.root()?.is_none() {
            return Err(ServiceError::NotInitialised);
        }
        let seed = zeroize::Zeroizing::new(
            storage
                .read_file(KeyFile::UnsealKey)?
                .ok_or(ServiceError::NotInitialised)?,
        );
        let unseal_key = AgentKemSecret::from_seed(&seed)?;
        Ok(Self {
            root_pk,
            storage,
            shares: Sealed::new(),
            admin_get: false,
            restart_every: RESTART_EVERY,
            unseal_key,
            unseal_nonce: crypto::rng::array(),
            used_rids: Vec::new(),
            witnesses: crate::witness::Witnesses::none_needed(),
            standby: false,
            link: None,
            last_scrub: 0,
            without: Vec::new(),
            hsm: None,
        })
    }

    /// When the last scrub passed (0: not yet).
    #[must_use]
    pub const fn last_scrub(&self) -> u64 {
        self.last_scrub
    }

    /// The sealed scrub: the store's part only (no key to check the inner
    /// AEAD tags with). See [`Vault::scrub`].
    ///
    /// # Errors
    /// The failure; the caller halts.
    pub fn scrub(&mut self, now: u64) -> Result<()> {
        if let Err(e) = self.storage.scrub() {
            eprintln!("vaultd[keeper]: scrub failed, halting: {e}");
            return Err(e.into());
        }
        self.last_scrub = now;
        Ok(())
    }

    /// Run as a standby (M6 piece 3): apply the primary's replication;
    /// serve no secrets until promoted. A vault once promoted is never a
    /// standby again, whatever its flags say: replication from its old
    /// primary would be a split brain.
    #[must_use]
    pub fn with_standby(mut self, standby: bool) -> Self {
        if standby
            && !matches!(
                self.storage.read_file(crate::storage::KeyFile::Promoted),
                Ok(None)
            )
        {
            eprintln!(
                "vaultd: this vault was promoted (or its marker can't be read): \
                 serving as a primary; --standby ignored"
            );
            self.standby = false;
            return self;
        }
        self.standby = standby;
        self
    }

    /// Whether this is a standby.
    #[must_use]
    pub fn is_standby(&self) -> bool {
        self.standby
    }

    /// Replicate every write to a standby over `link`, once unsealed.
    #[must_use]
    pub fn with_link(mut self, link: Box<dyn crate::replica::Link + Send>) -> Self {
        self.link = Some(link);
        self
    }

    /// The store, for a standby's replication (records and roots are
    /// ciphertext and public signatures: no key is needed).
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consult these rollback witnesses before unsealing (default: none,
    /// and none needed: tests).
    #[must_use]
    pub fn with_witnesses(mut self, w: crate::witness::Witnesses) -> Self {
        self.witnesses = w;
        self
    }

    /// The witnesses, to allow one unseal without them (N40).
    pub fn witnesses_mut(&mut self) -> &mut crate::witness::Witnesses {
        &mut self.witnesses
    }

    /// One admin's `ADMIN_UNSEAL_WITHOUT` (N40): recent, for the root this
    /// sealed vault holds, signed by an admin certificate from the vault's
    /// CA. Only a gate: see [`crate::without`]. Returns how many different
    /// admins now approve.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] for a stale request or another counter;
    /// [`ServiceError::AdminAuth`] for a bad signature; store errors.
    pub fn approve_without(&mut self, req: &proto::vault::VaultMsg, now: u64) -> Result<usize> {
        let proto::vault::VaultMsg::AdminUnsealWithout(m) = req else {
            return Err(ServiceError::Policy);
        };
        let skew = crate::agents::POLICY_CLOCK_SKEW;
        if m.issued_at > now.saturating_add(skew) || m.issued_at < now.saturating_sub(skew) {
            return Err(ServiceError::Policy);
        }
        let root = self.storage.root()?.ok_or(ServiceError::NotInitialised)?;
        root.verify(&self.root_pk)
            .map_err(|_| ServiceError::Store(StoreError::Corrupt))?;
        if root.body.counter != m.counter {
            return Err(ServiceError::Policy);
        }
        let ca = self
            .storage
            .read_file(KeyFile::CaCert)?
            .ok_or(ServiceError::NotInitialised)?;
        let msg = adminseal::request_message(req)?;
        let name = crate::adminsig::verify(&ca, &m.auth, adminseal::REQUEST_LABEL, &msg, now)
            .ok_or(ServiceError::AdminAuth)?;
        let key = crate::adminsig::cert_key(&m.auth.cert_der).ok_or(ServiceError::AdminAuth)?;
        let n = crate::without::add(
            &mut self.without,
            crate::without::Approval {
                key,
                name: name.clone(),
                counter: m.counter,
                auth: m.auth.clone(),
                msg,
            },
        );
        eprintln!(
            "vaultd[keeper]: {name} approves unsealing root {} without witnesses ({n} of {})",
            m.counter,
            crate::without::NEEDED
        );
        Ok(n)
    }

    fn check_witnesses(&mut self, local: &SignedRoot) -> Result<()> {
        self.witnesses
            .check(local, &self.root_pk, |line| {
                eprintln!("vaultd[keeper]: {line}");
            })
            .map_err(|r| {
                eprintln!("vaultd[keeper]: unseal refused: {r}");
                match r {
                    crate::witness::Refusal::RolledBack(_) => ServiceError::RolledBack,
                    crate::witness::Refusal::NoWitness(_) => ServiceError::NoWitness,
                }
            })
    }

    /// After a bad share or a failed unseal: a new nonce, so shares sealed
    /// before it no longer open.
    pub fn renew_nonce(&mut self) {
        self.unseal_nonce = crypto::rng::array();
    }

    /// The nonce shares must be sealed with for this keeper start.
    #[must_use]
    pub fn unseal_nonce(&self) -> [u8; 16] {
        self.unseal_nonce
    }

    /// Open a share sealed to the unseal key for request `rid` and this
    /// start's nonce.
    ///
    /// # Errors
    /// [`KeeperError::BadShare`] for anything else.
    pub fn open_share(&mut self, rid: &[u8; 16], blob: &[u8]) -> Result<LockedBuf> {
        self.open_unseal(rid, blob, false)
    }

    /// Open an HSM PIN sealed to the unseal key (`hsm-pin`); as
    /// [`Self::open_share`], under the PIN's own context.
    ///
    /// # Errors
    /// As [`Self::open_share`].
    pub fn open_pin(&mut self, rid: &[u8; 16], blob: &[u8]) -> Result<LockedBuf> {
        self.open_unseal(rid, blob, true)
    }

    fn open_unseal(&mut self, rid: &[u8; 16], blob: &[u8], pin: bool) -> Result<LockedBuf> {
        let bad = ServiceError::Keeper(KeeperError::BadShare);
        if self.used_rids.contains(rid) || self.used_rids.len() >= MAX_SHARE_REQUESTS {
            return Err(bad);
        }
        let info = if pin {
            adminseal::unseal_pin_info(rid, &self.unseal_nonce)?
        } else {
            adminseal::unseal_info(rid, &self.unseal_nonce)?
        };
        let share = crypto::e2e::open_with(&self.unseal_key, &info, blob).map_err(|_| bad)?;
        self.used_rids.push(*rid);
        Ok(share)
    }

    /// Allow admin reads of secret values (break-glass). Off by default
    /// (spec § Commands: `get`, "off by default"; open decision 12).
    #[must_use]
    pub fn allow_admin_get(mut self, allow: bool) -> Self {
        self.admin_get = allow;
        self
    }

    /// Seconds from unseal to the daily restart; [`RESTART_EVERY`] unless
    /// a drill shortens it (`vaultd -D -T`).
    #[must_use]
    pub fn restart_every(mut self, secs: u64) -> Self {
        self.restart_every = secs.max(1);
        self
    }

    /// Give back the verified store (the store process serves it).
    #[must_use]
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Submit one share.
    ///
    /// # Errors
    /// [`KeeperError::BadShare`].
    pub fn submit(&mut self, share: &[u8]) -> Result<keeper::Progress> {
        Ok(self.shares.submit(share)?)
    }

    fn blobs(&mut self) -> Result<(Vec<u8>, Vec<u8>)> {
        let mk = self
            .storage
            .read_file(KeyFile::MkBlob)?
            .ok_or(ServiceError::NotInitialised)?;
        let keys = self
            .storage
            .read_file(KeyFile::KeysBlob)?
            .ok_or(ServiceError::NotInitialised)?;
        Ok((mk, keys))
    }

    /// Unseal with the shares held. On failure the vault stays sealed and the
    /// shares are discarded.
    ///
    /// # Errors
    /// Keeper errors; [`KeeperError::WrongKey`] also if the blobs' signing key
    /// does not match the store's root key.
    pub fn unseal(self) -> core::result::Result<Vault<S>, Box<(Self, ServiceError)>> {
        self.unseal_with(None)
    }

    /// Unseal by HSM PIN (`hsm-pin`, M8): the device ([`Self::with_hsm`])
    /// opens a session with `pin`, and `keys.hsm` gives the signing keys;
    /// MK stays in the HSM. History and witnesses are checked first, as
    /// for shares.
    ///
    /// # Errors
    /// As [`Self::unseal`]; [`ServiceError::Policy`] with no HSM
    /// configured; [`KeeperError::Hsm`] for a wrong PIN or a device
    /// failure.
    pub fn unseal_pin(
        self,
        pin: &[u8],
    ) -> core::result::Result<Vault<S>, Box<(Self, ServiceError)>> {
        self.unseal_with(Some(pin))
    }

    fn open_keeper(&mut self, pin: Option<&[u8]>) -> Result<keeper::Unsealed> {
        let Some(pin) = pin else {
            let (mk, keys) = self.blobs()?;
            return Ok(self.shares.unseal(&mk, &keys)?);
        };
        let device = self.hsm.as_mut().ok_or(ServiceError::Policy)?;
        let session = device
            .open(pin)
            .map_err(|e| ServiceError::Keeper(KeeperError::Hsm(e)))?;
        let keys = self
            .storage
            .read_file(KeyFile::KeysHsm)?
            .ok_or(ServiceError::NotInitialised)?;
        Ok(keeper::unseal_pin(session, &keys)?)
    }

    fn unseal_with(
        mut self,
        pin: Option<&[u8]>,
    ) -> core::result::Result<Vault<S>, Box<(Self, ServiceError)>> {
        // Rebuild and verify the history against the root key (public),
        // then ask the witnesses about that same verified root: a
        // rolled-back database never unseals, and the store is asked for
        // its root once, so it can't show the witnesses one root and the
        // ledger another.
        let (ledger, root) = match Ledger::rebuild_with_root(&mut self.storage, &self.root_pk) {
            Ok(x) => x,
            Err(e) => {
                self.shares.reset();
                return Err(Box::new((self, e.into())));
            }
        };
        // Two admins' approvals of this very root allow it without
        // witnesses (N40), checked in full once unsealed.
        if crate::without::distinct(&self.without, root.body.counter) >= crate::without::NEEDED {
            self.witnesses.allow_once_without();
        }
        if let Err(e) = self.check_witnesses(&root) {
            self.shares.reset();
            return Err(Box::new((self, e)));
        }
        let opened = self.open_keeper(pin);
        self.shares.reset();
        match opened {
            // The history above was verified with this same key.
            Ok(keeper) if keeper.root_public() == &self.root_pk => {
                let mut v = Vault::new(self.storage, keeper, ledger);
                v.admin_get = self.admin_get;
                v.standby = self.standby;
                v.restart_every = self.restart_every;
                v.last_scrub = self.last_scrub;
                if let Some(link) = self.link {
                    v.set_link(link);
                }
                if self.witnesses.used_without() {
                    let approvals = self
                        .without
                        .into_iter()
                        .filter(|a| a.counter == root.body.counter)
                        .collect();
                    v.without = Some(crate::without::Pending {
                        approvals,
                        confirmed: false,
                        witnesses: self.witnesses,
                        unsealed: root,
                        since: std::collections::BTreeMap::new(),
                        next_at: 0,
                    });
                }
                Ok(v)
            }
            Ok(_) => Err(Box::new((
                self,
                ServiceError::Keeper(KeeperError::WrongKey),
            ))),
            Err(e) => Err(Box::new((self, e))),
        }
    }

    /// Unseal by PIN through this HSM (`hsm-pin`).
    #[must_use]
    pub fn with_hsm(mut self, device: Box<dyn crate::hsm::Device>) -> Self {
        self.hsm = Some(device);
        self
    }
}

/// A verified admin signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminId {
    /// Name from the certificate.
    pub name: String,
    /// SHA-256 of the certificate DER, as the allowlist lists it.
    pub cert: [u8; 32],
    /// SHA-256 of the certificate's public key ([`crate::adminsig::cert_key`]).
    pub key: [u8; 32],
}

/// A secret read from the vault.
#[derive(Debug)]
pub struct Secret {
    /// Version returned.
    pub version: u64,
    /// When this version was written (seconds since the epoch).
    pub created_at: u64,
    /// Plaintext, in locked memory.
    pub value: LockedBuf,
}

/// The running, unsealed vault.
#[derive(Debug)]
pub struct Vault<S: Storage = Store> {
    store: S,
    keeper: Unsealed,
    ledger: Ledger,
    halted: bool,
    admin_get: bool,
    /// Signed admin requests seen in the freshness window (replay check).
    recent: Vec<([u8; 16], u64)>,
    /// When this vault was unsealed: signed requests issued earlier are
    /// refused, since `recent` doesn't outlive a restart.
    unsealed_at: u64,
    /// Roots signed since the audit log last took them.
    new_roots: Vec<SignedRoot>,
    /// A standby: applies replication, serves no secrets (M6 piece 3).
    standby: bool,
    /// A primary's link to its standby (`-R`): every write goes there
    /// before the root is signed.
    link: Option<crate::replica::Linked>,
    /// A standby's first promote vote: the admin's key and when (N44).
    promote_vote: Option<([u8; 32], u64)>,
    /// When the last scrub passed (Unix seconds; 0: not yet).
    last_scrub: u64,
    /// When the nightly backup and the weekly check last ran (or were
    /// last tried: a failure is retried after [`HOUSEKEEPING_RETRY`]).
    last_backup: u64,
    last_backup_verify: u64,
    /// Unsealed without witnesses: what is left to check (N40).
    without: Option<crate::without::Pending>,
    /// Seconds from unseal to the daily restart, and when it is due
    /// (N60; `None`: this vault does not restart daily).
    restart_every: u64,
    restart_at: Option<u64>,
}

/// How long an HSM vault serves before the whole process set restarts
/// and re-reads its state from disk (spec § Integrity; N53, N60).
pub const RESTART_EVERY: u64 = 24 * 60 * 60;

/// How often the integrity scrub runs (M6 piece 4).
pub const SCRUB_EVERY: u64 = 24 * 60 * 60;
/// How often a backup bundle is written (M6 piece 5).
pub const BACKUP_EVERY: u64 = 24 * 60 * 60;
/// How often the newest bundle is checked (`backup verify`).
pub const BACKUP_VERIFY_EVERY: u64 = 7 * 24 * 60 * 60;
/// How soon a failed backup or check is tried again.
pub const HOUSEKEEPING_RETRY: u64 = 60 * 60;

/// How long a first promote vote waits for the second admin's.
pub const PROMOTE_WINDOW: u64 = 15 * 60;

/// Signed one-admin requests remembered per freshness window.
const MAX_RECENT: usize = 4096;

impl<S: Storage> Vault<S> {
    pub(crate) fn new(store: S, keeper: Unsealed, ledger: Ledger) -> Self {
        Self {
            store,
            keeper,
            ledger,
            halted: false,
            admin_get: false,
            recent: Vec::new(),
            unsealed_at: 0,
            new_roots: Vec::new(),
            standby: false,
            link: None,
            promote_vote: None,
            last_scrub: 0,
            last_backup: 0,
            last_backup_verify: 0,
            without: None,
            restart_every: RESTART_EVERY,
            restart_at: None,
        }
    }

    /// Just unsealed at `now`. Signed admin requests issued before this
    /// are refused from now on: the replay list is in memory only, so a
    /// request captured before a restart would otherwise be accepted once
    /// more (N67). An admin whose clock runs behind the vault's gets
    /// "stale" until it catches up, at most the allowed skew, and retries.
    ///
    /// Also schedules the daily restart (N60). Only a vault with an HSM
    /// restarts daily, since one PIN unseals it again; a quorum-only vault
    /// or a standby does not (spec decision 3: quorum is for recovery, MK
    /// rotation and the standby).
    pub fn mark_unsealed(&mut self, now: u64) {
        self.unsealed_at = now;
        self.restart_at = (self.keeper.record_format() == crypto::record::FORMAT_HSM
            && !self.standby)
            .then(|| now.saturating_add(self.restart_every));
    }

    /// Whether the daily restart is due.
    #[must_use]
    pub fn restart_due(&self, now: u64) -> bool {
        self.restart_at
            .is_some_and(|t| crate::clock::lapsed(t, now, self.restart_every))
    }

    /// Whether MK is held only by the HSM (unsealed by PIN, M8).
    #[must_use]
    pub const fn mk_in_hsm(&self) -> bool {
        self.keeper.mk_in_hsm()
    }

    /// A root this vault signed: for the audit log and, after an unseal
    /// without witnesses, the recheck.
    fn note_root(&mut self, root: SignedRoot) {
        if let Some(w) = self.without.as_mut() {
            w.note(&root);
        }
        self.new_roots.push(root);
    }

    /// After an unseal without witnesses (N40): verify each approval in
    /// full, against the CA key and the admin allowlist; fewer than two
    /// listed admins halts the vault. Nothing to do otherwise.
    ///
    /// # Errors
    /// [`ServiceError::AdminAuth`] (the vault is then halted).
    pub fn confirm_without(&mut self, now: u64) -> Result<()> {
        let Some(w) = self.without.as_ref().filter(|w| !w.confirmed) else {
            return Ok(());
        };
        let approvals = w.approvals.clone();
        let mut keys = Vec::new();
        let mut names = Vec::new();
        for a in &approvals {
            // Its time was checked when it came; its certificate must be
            // valid when it is used.
            if let Ok(id) = self.verify_admin_id(&a.auth, adminseal::REQUEST_LABEL, &a.msg, now)
                && !keys.contains(&id.key)
            {
                keys.push(id.key);
                names.push(id.name);
            }
        }
        if keys.len() < crate::without::NEEDED {
            eprintln!(
                "vaultd[keeper]: unsealed without witnesses, but fewer than {} listed admins \
                 approved it: halting",
                crate::without::NEEDED
            );
            self.halted = true;
            return Err(ServiceError::AdminAuth);
        }
        eprintln!(
            "vaultd[keeper]: unsealed without witnesses, approved by {}",
            names.join(" and ")
        );
        if let Some(w) = self.without.as_mut() {
            w.confirmed = true;
        }
        Ok(())
    }

    /// After an unseal without witnesses: ask them again, at most every
    /// [`crate::without::RECHECK_EVERY`]. The first to answer must agree
    /// with this vault's history, or the vault halts.
    pub fn witness_recheck_if_due(&mut self, now: u64) {
        if self.halted {
            return;
        }
        let pk = self.keeper.root_public().clone();
        let newest = self
            .ledger
            .next_counter()
            .map_or(0, |c| c.saturating_sub(1));
        let Some(w) = self
            .without
            .as_mut()
            .filter(|w| crate::clock::lapsed(w.next_at, now, crate::without::RECHECK_EVERY))
        else {
            return;
        };
        w.next_at = now.saturating_add(crate::without::RECHECK_EVERY);
        let since = &w.since;
        match w
            .witnesses
            .recheck(&w.unsealed, newest, |c| since.get(&c).copied(), &pk)
        {
            crate::witness::Recheck::Pending => {}
            crate::witness::Recheck::Agreed(why) => {
                eprintln!("vaultd[keeper]: {why}; witnesses back");
                self.without = None;
            }
            crate::witness::Recheck::RolledBack(why) => {
                eprintln!("vaultd[keeper]: {why}: halting");
                self.halted = true;
            }
        }
    }

    /// Write a backup bundle now (`backup now`); its root counter.
    ///
    /// # Errors
    /// Store errors (nothing pending must be in the way; a standby or a
    /// store that can't back up refuses).
    pub fn backup_now(&mut self, now: u64) -> Result<u64> {
        self.live()?;
        let c = self.store.backup()?;
        self.last_backup = now;
        Ok(c)
    }

    /// Check the newest bundle (`backup verify`); its root counter.
    ///
    /// # Errors
    /// [`StoreError::NotFound`] with none; [`StoreError::Corrupt`] for a
    /// bundle that fails.
    pub fn backup_verify(&mut self, now: u64) -> Result<u64> {
        self.live()?;
        let c = self.store.backup_verify()?;
        self.last_backup_verify = now;
        Ok(c)
    }

    /// Restore the database from the backup bundle with this root counter
    /// (`restore --allow-rollback`, after two admins). The keeper signs a
    /// new root over the bundle's tree with the next counter, so the
    /// rollback is a newer root and no witness refuses it; the audit log
    /// gets both counters. A standby linked to this vault now holds a
    /// different history: it refuses to be written over (writes then
    /// fail) until it is seeded again from this vault.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] on a standby; store errors for a missing
    /// bundle or one that isn't this vault's.
    pub fn restore(&mut self, counter: u64, now: u64) -> Result<u64> {
        let old = self.restore_check(counter)?;
        let next = self.ledger.next_counter()?;
        let root = self.keeper.sign_root(RootBody {
            tree_size: old.body.tree_size,
            merkle_root: old.body.merkle_root,
            counter: next,
            timestamp: now,
        })?;
        if let Err(e) = self.store.restore_install(counter, &root) {
            // The store finishes or refuses at its next open; don't serve
            // a view that may be half one and half the other.
            self.halted = true;
            return Err(e.into());
        }
        eprintln!(
            "vaultd[keeper]: restored backup {counter} (root counter {}) as root counter {next}",
            old.body.counter
        );
        self.note_root(root);
        if let Some(l) = self.link.as_mut() {
            l.current = false;
        }
        if let Err(e) = self.refresh_ledger() {
            self.halted = true;
            return Err(e);
        }
        Ok(next)
    }

    /// Whether the bundle with this counter can be restored here: its root
    /// (checked by the store, and here under the keeper's root key).
    ///
    /// # Errors
    /// [`ServiceError::Policy`] on a standby; store errors.
    pub fn restore_check(&mut self, counter: u64) -> Result<SignedRoot> {
        self.live()?;
        if self.standby {
            return Err(ServiceError::Policy);
        }
        let old = self.store.restore_check(counter)?;
        old.verify(self.keeper.root_public())
            .map_err(|_| ServiceError::Store(StoreError::Corrupt))?;
        Ok(old)
    }

    /// The nightly backup and the weekly check, when due (a primary only;
    /// a standby's copy is the primary's). Failures are logged and tried
    /// again an hour later; they don't stop the vault.
    pub fn backups_if_due(&mut self, now: u64) {
        if self.standby || self.halted {
            return;
        }
        let due = |last: u64, every: u64| crate::clock::due(last, now, every);
        let retry = |every: u64| now.saturating_sub(every).saturating_add(HOUSEKEEPING_RETRY);
        if due(self.last_backup, BACKUP_EVERY) {
            match self.backup_now(now) {
                Ok(c) => eprintln!("vaultd[keeper]: backup written (counter {c})"),
                // Nothing committed yet: nothing to back up.
                Err(ServiceError::Store(StoreError::Conflict)) if self.ledger.tree().0 == 0 => {
                    self.last_backup = now;
                }
                Err(e) => {
                    eprintln!("vaultd[keeper]: backup failed: {e}");
                    self.last_backup = retry(BACKUP_EVERY);
                }
            }
        }
        if due(self.last_backup_verify, BACKUP_VERIFY_EVERY) {
            match self.backup_verify(now) {
                Ok(c) => eprintln!("vaultd[keeper]: backup verified (counter {c})"),
                Err(ServiceError::Store(StoreError::NotFound)) => self.last_backup_verify = now,
                Err(e) => {
                    eprintln!("vaultd[keeper]: BACKUP VERIFY FAILED: {e}");
                    self.last_backup_verify = retry(BACKUP_VERIFY_EVERY);
                }
            }
        }
    }

    /// When the last scrub passed (0: not yet).
    #[must_use]
    pub const fn last_scrub(&self) -> u64 {
        self.last_scrub
    }

    /// The integrity scrub (M6 piece 4): the store re-reads everything
    /// from disk against what it holds and the signed root; then every
    /// committed record must be the one the keeper's ledger committed,
    /// and every sealed value must decrypt (its inner AEAD tag). Any
    /// failure halts the vault: nothing is repaired in memory.
    ///
    /// # Errors
    /// The failure, after halting.
    pub fn scrub(&mut self, now: u64) -> Result<()> {
        self.live()?;
        let r = (|| -> Result<()> {
            self.store.scrub()?;
            let (size, merkle) = self.ledger.tree();
            let root = self.store.root()?;
            let corrupt = || ServiceError::Store(StoreError::Corrupt);
            if root.as_ref().map_or(0, |r| r.body.tree_size) != size
                || root
                    .as_ref()
                    .is_some_and(|r| !crypto::ct_eq(&r.body.merkle_root, &merkle))
            {
                return Err(corrupt());
            }
            for i in 0..size {
                let rec = self.store.record(i)?;
                self.ledger.verify(rec.name(), rec.version(), &rec)?;
                if let Some(sealed) = rec.sealed() {
                    drop(self.keeper.open_record(&rec.aad(), &sealed)?);
                }
            }
            Ok(())
        })();
        match r {
            Ok(()) => {
                self.last_scrub = now;
                Ok(())
            }
            Err(e) => {
                eprintln!("vaultd[keeper]: scrub failed, halting: {e}");
                self.halted = true;
                Err(e)
            }
        }
    }

    /// Sign an audit entry's hash with the audit key.
    ///
    /// # Errors
    /// Signing failures.
    pub fn sign_audit(&self, entry_hash: &[u8]) -> Result<crypto::sign::DualSignature> {
        Ok(self.keeper.sign_audit(entry_hash)?)
    }

    /// The audit-signing public key.
    #[must_use]
    pub fn audit_public(&self) -> &DualPublicKey {
        self.keeper.audit_public()
    }

    /// The roots signed since the last call, oldest first, for the audit
    /// log (every root is also an audit entry).
    pub fn take_new_roots(&mut self) -> Vec<SignedRoot> {
        core::mem::take(&mut self.new_roots)
    }

    /// Open a `put` or `rotate` value sealed for request `rid`.
    ///
    /// # Errors
    /// [`ServiceError::AdminAuth`] if it doesn't open: the frontend changed
    /// it, or vaultctl pinned another vault's keys.
    pub fn open_put(
        &self,
        rid: &[u8; 16],
        name: &SecretName,
        blob: &[u8],
        rotate: bool,
    ) -> Result<LockedBuf> {
        let info = adminseal::put_info(rid, name, rotate)?;
        self.keeper
            .open_admin(&info, blob)
            .map_err(|_| ServiceError::AdminAuth)
    }

    /// The keeper's receipt for an admin request it carried out.
    ///
    /// # Errors
    /// Signing failure.
    pub fn sign_receipt(
        &self,
        request: &proto::vault::VaultMsg,
        reply: &proto::vault::VaultMsg,
    ) -> Result<Vec<u8>> {
        let msg = adminseal::receipt_message(request, reply)?;
        Ok(self.keeper.sign_receipt(&msg)?.encode())
    }

    /// Check the admin signature on a `put`, `rotate`, `revoke` or `enroll`
    /// ([`adminseal::auth_mut`]): a listed admin signed this exact request,
    /// recently, and it hasn't been seen before.
    ///
    /// # Errors
    /// [`ServiceError::AdminAuth`] for a missing or bad signature or a
    /// replay; [`ServiceError::Policy`] for a stale one.
    pub fn check_signed_request(
        &mut self,
        req: &proto::vault::VaultMsg,
        now: u64,
    ) -> Result<AdminId> {
        let mut copy = req.clone();
        let (auth, issued_at) = adminseal::auth_mut(&mut copy).ok_or(ServiceError::AdminAuth)?;
        let auth = auth.clone();
        let msg = adminseal::request_message(req)?;
        let who = self.verify_admin_id(&auth, adminseal::REQUEST_LABEL, &msg, now)?;
        let skew = crate::agents::POLICY_CLOCK_SKEW;
        if issued_at > now.saturating_add(skew)
            || issued_at < now.saturating_sub(skew)
            || issued_at < self.unsealed_at
        {
            return Err(ServiceError::Policy);
        }
        // Replays inside the freshness window: remember request IDs for it.
        self.recent
            .retain(|(_, t)| t.saturating_add(2 * skew) >= now);
        let rid = *req.request_id();
        if self.recent.iter().any(|(r, _)| *r == rid) || self.recent.len() >= MAX_RECENT {
            return Err(ServiceError::AdminAuth);
        }
        self.recent.push((rid, issued_at));
        Ok(who)
    }

    /// Whether a failed write has halted the vault.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.halted
    }

    /// Stop serving: the keeper reports the halt and the parent restarts
    /// the set sealed.
    pub fn halt(&mut self) {
        self.halted = true;
    }

    fn live(&self) -> Result<()> {
        if self.halted {
            Err(ServiceError::Halted)
        } else {
            Ok(())
        }
    }

    /// The root-signing public key.
    #[must_use]
    pub fn root_public(&self) -> &DualPublicKey {
        self.keeper.root_public()
    }

    /// Whether this is a standby.
    #[must_use]
    pub fn is_standby(&self) -> bool {
        self.standby
    }

    /// One admin's vote to promote this standby (N44): the first is
    /// remembered for [`PROMOTE_WINDOW`]; a second from a different admin
    /// in that time promotes it, durably. Returns whether it promoted.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] if this is not a standby; store errors.
    pub fn promote(&mut self, who: &AdminId, now: u64) -> Result<bool> {
        if !self.standby {
            return Err(ServiceError::Policy);
        }
        let first = self
            .promote_vote
            .filter(|(_, t)| crate::clock::within(*t, now, PROMOTE_WINDOW));
        match first {
            Some((key, _)) if key != who.key => {
                self.settle_pending(now)?;
                self.store.mark_promoted()?;
                self.standby = false;
                self.promote_vote = None;
                self.refresh_ledger()?;
                Ok(true)
            }
            // The same admin again only renews the vote.
            _ => {
                self.promote_vote = Some((who.key, now));
                Ok(false)
            }
        }
    }

    /// At promotion, settle what the old primary left uncommitted here. An
    /// open catch-up is abandoned. A pending record (the old primary died
    /// between sending it and its root, perhaps after confirming the write
    /// to its client) is kept if it checks out as the old primary's own
    /// would have: the version rules, the tree, and (sealed) a decrypt
    /// under our key; then signed into a root as a write of ours. Anything
    /// that doesn't check out is discarded. Either way the new primary
    /// starts with nothing pending, so its first write isn't refused.
    fn settle_pending(&mut self, now: u64) -> Result<()> {
        let committed = self.store.root()?.map_or(0, |r| r.body.tree_size);
        if self.store.tree_state()?.tree_size != committed {
            // A catch-up holds no pending record of its own (its begin
            // discarded any): abandoning it leaves the committed store.
            if committed.checked_add(1) != Some(self.store.tree_state()?.tree_size) {
                self.store.discard_pending()?;
            }
        }
        let t = self.store.tree_state()?;
        if t.tree_size == committed {
            return Ok(());
        }
        if committed.checked_add(1) != Some(t.tree_size) {
            return Err(ServiceError::Store(StoreError::Corrupt));
        }
        let kept = (|| -> Result<Option<(crate::ledger::Next, u64)>> {
            let rec = self.store.read_back(committed)?;
            let Ok(next) = self.ledger.next(&rec) else {
                return Ok(None);
            };
            let counter = self.ledger.next_counter()?;
            if next.tree_size() != t.tree_size
                || !crypto::ct_eq(&next.merkle_root(), &t.merkle_root)
                || t.next_counter != counter
            {
                return Ok(None);
            }
            if let Some(sealed) = rec.sealed()
                && self.keeper.open_record(&rec.aad(), &sealed).is_err()
            {
                return Ok(None);
            }
            Ok(Some((next, counter)))
        })()?;
        let Some((next, counter)) = kept else {
            eprintln!("vaultd[keeper]: promote: discarded a pending record that did not check out");
            self.store.discard_pending()?;
            return Ok(());
        };
        let root = self.keeper.sign_root(RootBody {
            tree_size: next.tree_size(),
            merkle_root: next.merkle_root(),
            counter,
            timestamp: now,
        })?;
        if let Err(e) = self.store.commit_root(&root) {
            self.halted = true;
            return Err(e.into());
        }
        eprintln!("vaultd[keeper]: promote: committed the old primary's last record");
        self.note_root(root);
        self.ledger.apply(next, counter);
        Ok(())
    }

    /// A primary's standby, for `status`: `None` without one; whether it
    /// is known to hold our root.
    #[must_use]
    pub fn standby_current(&self) -> Option<bool> {
        self.link.as_ref().map(|l| l.current)
    }

    /// Replicate every write to a standby over `link` (M6 piece 3).
    pub fn set_link(&mut self, link: Box<dyn crate::replica::Link + Send>) {
        self.link = Some(crate::replica::Linked {
            link,
            current: false,
        });
    }

    /// Bring the standby to our committed root, unless it is known to be
    /// there: hello, then a catch-up if it is behind.
    ///
    /// # Errors
    /// [`ServiceError::StandbyUnavailable`], [`ServiceError::StandbyDiverged`],
    /// or [`ServiceError::RolledBack`] if the standby holds a newer root.
    fn sync_standby(&mut self) -> Result<()> {
        use crate::replica::{Standing, append_msg, call_state, hello, root_msg, standing};
        use proto::vault::ReplPhase;
        let Some(linked) = self.link.as_mut() else {
            return Ok(());
        };
        if linked.current {
            return Ok(());
        }
        let link = linked.link.as_mut();
        let pk = self.keeper.root_public().clone();
        let down = |_| ServiceError::StandbyUnavailable;
        let seen = call_state(link, &hello(), &pk).map_err(down)?;
        let ours = self.store.root()?;
        match standing(ours.as_ref(), seen.root.as_ref()) {
            Standing::Current => {}
            Standing::Ahead => return Err(ServiceError::RolledBack),
            Standing::Diverged => return Err(ServiceError::StandbyDiverged),
            Standing::Behind { from } => {
                let ours = ours.ok_or(ServiceError::Store(StoreError::Corrupt))?;
                call_state(link, &root_msg(ReplPhase::CatchupBegin, &ours), &pk).map_err(down)?;
                for i in from..ours.body.tree_size {
                    let rec = self.store.record(i)?;
                    call_state(link, &append_msg(i, &rec, true), &pk).map_err(down)?;
                }
                let done = call_state(link, &root_msg(ReplPhase::CatchupFinish, &ours), &pk)
                    .map_err(down)?;
                if done.root.as_ref() != Some(&ours) {
                    return Err(ServiceError::StandbyDiverged);
                }
            }
        }
        if let Some(l) = self.link.as_mut() {
            l.current = true;
        }
        Ok(())
    }

    /// Write-path step 5: the standby appends the record and must answer
    /// the same tree as ours.
    fn standby_append(
        &mut self,
        index: u64,
        rec: &Record,
        next: &crate::ledger::Next,
    ) -> Result<()> {
        let Some(link) = self.link.as_mut().map(|l| l.link.as_mut()) else {
            return Ok(());
        };
        let pk = self.keeper.root_public().clone();
        let msg = crate::replica::append_msg(index, rec, false);
        match crate::replica::call_state(link, &msg, &pk) {
            Ok(s)
                if s.tree_size == next.tree_size()
                    && crypto::ct_eq(&s.merkle_root, &next.merkle_root()) =>
            {
                Ok(())
            }
            _ => Err(ServiceError::StandbyUnavailable),
        }
    }

    /// After the local commit: the root to the standby. If it doesn't
    /// arrive, the standby holds the record pending and the next write's
    /// hello catches it up.
    fn standby_root(&mut self, root: &SignedRoot) -> bool {
        let Some(linked) = self.link.as_mut() else {
            return true;
        };
        let link = linked.link.as_mut();
        let pk = self.keeper.root_public().clone();
        let msg = crate::replica::root_msg(proto::vault::ReplPhase::Commit, root);
        match crate::replica::call_state(link, &msg, &pk) {
            Ok(s) if s.root.as_ref() == Some(root) => true,
            _ => {
                linked.current = false;
                false
            }
        }
    }

    /// The store, for a standby's replication. After a root commits, call
    /// [`Vault::refresh_ledger`].
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Rebuild the ledger from the store's verified history: an unsealed
    /// standby's store moves under it as replication commits roots.
    ///
    /// # Errors
    /// Store errors (the ledger is then left as it was).
    pub fn refresh_ledger(&mut self) -> Result<()> {
        let pk = self.keeper.root_public().clone();
        self.ledger = Ledger::rebuild(&mut self.store, &pk)?;
        Ok(())
    }

    /// An unsealed standby's ledger follows a replicated root: only the
    /// new records ([`Ledger::advance`]).
    ///
    /// # Errors
    /// As [`Vault::refresh_ledger`].
    pub fn follow_ledger(&mut self) -> Result<()> {
        let pk = self.keeper.root_public().clone();
        self.ledger.advance(&mut self.store, &pk)?;
        Ok(())
    }

    fn ca(&mut self) -> Result<Ca> {
        self.live()?;
        let ca_cert = self
            .store
            .read_file(KeyFile::CaCert)?
            .ok_or(ServiceError::NotInitialised)?;
        Ok(Ca::from_parts(self.keeper.ca_key_pkcs8(), &ca_cert)?)
    }

    /// Issue an admin client certificate (DER) for a P-256 public key.
    ///
    /// # Errors
    /// [`ServiceError::Pki`], or a missing `ca.crt`.
    pub fn issue_admin(&mut self, name: &str, spki_der: &[u8], now: u64) -> Result<Vec<u8>> {
        Ok(self.ca()?.issue_admin(name, spki_der, now)?)
    }

    /// Issue the logger's key and client certificate (N45).
    ///
    /// # Errors
    /// [`ServiceError::Pki`], or a missing `ca.crt`.
    pub fn issue_logger(&mut self, now: u64) -> Result<crate::pki::KeyAndCert> {
        Ok(self.ca()?.issue_logger(now)?)
    }

    /// Issue the primary's node client certificate (replication).
    ///
    /// # Errors
    /// [`ServiceError::Pki`], or a missing `ca.crt`.
    pub fn issue_node(&mut self, now: u64) -> Result<crate::pki::KeyAndCert> {
        Ok(self.ca()?.issue_node(now)?)
    }

    /// Issue a collector's key and server certificate for `names`.
    ///
    /// # Errors
    /// [`ServiceError::Pki`] for bad names, or a missing `ca.crt`.
    pub fn issue_collector(
        &mut self,
        names: &[String],
        now: u64,
    ) -> Result<crate::pki::KeyAndCert> {
        Ok(self.ca()?.issue_server(names, now)?)
    }

    /// Verify an admin's own signature (see `adminsig`). The CA certificate
    /// comes through the store, so it is first checked against the CA
    /// private key the keeper holds, and the certificate must be on the
    /// admin allowlist ([`crate::admins`]). Returns the admin's name.
    ///
    /// # Errors
    /// [`ServiceError::AdminAuth`]; store errors.
    pub fn verify_admin(
        &mut self,
        auth: &proto::vault::AdminAuth,
        label: &str,
        msg: &[u8],
        now: u64,
    ) -> Result<String> {
        self.verify_admin_id(auth, label, msg, now)
            .map(|id| id.name)
    }

    /// [`Vault::verify_admin`], returning who signed: name, certificate
    /// fingerprint and key ID.
    ///
    /// # Errors
    /// As [`Vault::verify_admin`].
    pub fn verify_admin_id(
        &mut self,
        auth: &proto::vault::AdminAuth,
        label: &str,
        msg: &[u8],
        now: u64,
    ) -> Result<AdminId> {
        self.live()?;
        let ca_cert = self
            .store
            .read_file(KeyFile::CaCert)?
            .ok_or(ServiceError::NotInitialised)?;
        let ca = Ca::from_parts(self.keeper.ca_key_pkcs8(), &ca_cert)?;
        let name = crate::adminsig::verify(ca.cert_der(), auth, label, msg, now)
            .ok_or(ServiceError::AdminAuth)?;
        let cert = crate::admins::fingerprint(&auth.cert_der);
        if !crate::admins::listed(self, &cert)? {
            return Err(ServiceError::AdminAuth);
        }
        let key = crate::adminsig::cert_key(&auth.cert_der).ok_or(ServiceError::AdminAuth)?;
        Ok(AdminId { name, cert, key })
    }

    /// Fold the log into a new snapshot (spec § Storage format).
    ///
    /// # Errors
    /// [`ServiceError::Halted`]; store I/O errors.
    pub fn compact(&mut self) -> Result<()> {
        self.live()?;
        Ok(self.store.compact()?)
    }

    /// The current signed root.
    ///
    /// # Errors
    /// Store errors.
    pub fn root(&mut self) -> Result<Option<SignedRoot>> {
        Ok(self.store.root()?)
    }

    /// Write path steps 3–6 for an already-built record. Fails closed.
    fn commit(&mut self, rec: &Record, original: Option<&[u8]>, now: u64) -> Result<u64> {
        // The keeper's own view decides the version rules and the new tree;
        // the store is only cross-checked against it.
        let next = self.ledger.next(rec)?;
        let counter = self.ledger.next_counter()?;
        // No standby, no write: refused before anything is written.
        self.sync_standby()?;
        let index = match self.store.append(rec) {
            Ok(i) => i,
            // Refused before anything was written: not fatal.
            Err(e @ (StoreError::Conflict | StoreError::NotFound | StoreError::Invalid)) => {
                return Err(e.into());
            }
            // I/O or corruption: the log may hold a partial entry. Halt.
            Err(e) => {
                self.halted = true;
                return Err(e.into());
            }
        };
        crate::failpoint("write.after_append");
        let after_append = (|| -> Result<bool> {
            let corrupt = || ServiceError::Store(StoreError::Corrupt);
            if index.checked_add(1) != Some(next.tree_size()) {
                return Err(corrupt());
            }
            // Step 4: read back through a fresh handle and verify.
            let back = self.store.read_back(index)?;
            if back.encode() != rec.encode() {
                return Err(ServiceError::Keeper(KeeperError::Crypto(
                    crypto::Error::IntegrityFault,
                )));
            }
            if let (Some(pt), Some(sealed)) = (original, back.sealed()) {
                self.keeper.verify_readback(&back.aad(), &sealed, pt)?;
            }
            crate::failpoint("write.after_readback");
            // The store must agree with the keeper's tree and counter.
            let t = self.store.tree_state()?;
            if t.tree_size != next.tree_size()
                || !crypto::ct_eq(&t.merkle_root, &next.merkle_root())
                || t.next_counter != counter
            {
                return Err(corrupt());
            }
            // Step 5: the standby has it too, with the same tree.
            self.standby_append(index, rec, &next)?;
            crate::failpoint("write.after_standby");
            // Step 6: sign and commit the new root.
            let root = self.keeper.sign_root(RootBody {
                tree_size: next.tree_size(),
                merkle_root: next.merkle_root(),
                counter,
                timestamp: now,
            })?;
            crate::failpoint("write.after_sign");
            self.store.commit_root(&root)?;
            crate::failpoint("write.after_commit");
            let replicated = self.standby_root(&root);
            self.note_root(root);
            Ok(replicated)
        })();
        match after_append {
            // The standby didn't confirm, before any root was signed: undo
            // the append here and refuse the write; nothing halts.
            Err(ServiceError::StandbyUnavailable) => {
                if let Some(l) = self.link.as_mut() {
                    l.current = false;
                }
                if let Err(e) = self.store.discard_pending() {
                    self.halted = true;
                    return Err(e.into());
                }
                return Err(ServiceError::StandbyUnavailable);
            }
            Err(e) => {
                self.halted = true;
                return Err(e);
            }
            Ok(replicated) => {
                self.ledger.apply(next, counter);
                // The standby holds the record but not its root, and drops
                // an unrooted record when it restarts: bring it level now
                // (a catch-up) or don't confirm the write (N52). It stays
                // committed here; the client sees it with a read.
                if !replicated && self.sync_standby().is_err() {
                    return Err(ServiceError::NotReplicated);
                }
            }
        }
        Ok(rec.version())
    }

    /// Store a new version of `name`. Returns the version written.
    ///
    /// # Errors
    /// [`ServiceError::Halted`]; store or keeper errors (fatal ones halt).
    pub fn put(
        &mut self,
        name: &SecretName,
        value: &[u8],
        policy_hash: Hash,
        now: u64,
    ) -> Result<u64> {
        self.live()?;
        let version = self.ledger.next_version(name);
        let aad = RecordAad {
            format_version: self.keeper.record_format(),
            name: name.as_str(),
            version,
            policy_hash: &policy_hash,
        };
        // Steps 1–2 (MK check, seal with double-wrap compare).
        let sealed = match self.keeper.seal_record(&aad, value) {
            Ok(s) => s,
            Err(e @ KeeperError::MkCorrupt) => {
                self.halted = true;
                return Err(e.into());
            }
            Err(e) => return Err(e.into()),
        };
        let rec = Record::value(name, version, policy_hash, now, &sealed)?;
        self.commit(&rec, Some(value), now)
    }

    /// Delete `name` (a tombstone; older versions stay readable by version).
    ///
    /// # Errors
    /// [`ServiceError::NotFound`] if absent or already deleted.
    pub fn delete(&mut self, name: &SecretName, now: u64) -> Result<u64> {
        self.live()?;
        let v = self.ledger.latest(name).ok_or(ServiceError::NotFound)?;
        let latest = self
            .store
            .get(name, v)?
            .ok_or(ServiceError::Store(StoreError::Corrupt))?;
        self.ledger.verify(name, v, &latest)?;
        let next = self.ledger.next_version(name);
        let rec = Record::tombstone(name, next, *latest.policy_hash(), now);
        self.commit(&rec, None, now)
    }

    /// Read `name`: the latest version, or a specific one.
    ///
    /// # Errors
    /// [`ServiceError::NotFound`]; decryption failure is an integrity error.
    pub fn get(&mut self, name: &SecretName, version: Option<u64>) -> Result<Secret> {
        self.live()?;
        let v = match version {
            Some(v) => v,
            None => self.ledger.latest(name).ok_or(ServiceError::NotFound)?,
        };
        if !self.ledger.has(name, v) {
            return Err(ServiceError::NotFound);
        }
        // The ledger holds this version: a store that says it has no such
        // record is lying or damaged, not "not found" (a tombstone is a
        // record, and reads as not found below).
        let rec = self
            .store
            .get(name, v)?
            .ok_or(ServiceError::Store(StoreError::Corrupt))?;
        // The store is a separate process: the record must be exactly the
        // one the keeper committed (the AAD alone would not catch an older
        // version or another name's record).
        self.ledger.verify(name, v, &rec)?;
        let sealed = rec.sealed().ok_or(ServiceError::NotFound)?;
        let value = self.keeper.open_record(&rec.aad(), &sealed)?;
        Ok(Secret {
            version: rec.version(),
            created_at: rec.created_at(),
            value,
        })
    }

    /// The latest live version of `name`, from the keeper's ledger.
    #[must_use]
    pub fn latest_version(&self, name: &SecretName) -> Option<u64> {
        self.ledger.latest(name)
    }

    /// Whether `name` was ever written, deleted or not.
    #[must_use]
    pub fn ever_written(&self, name: &SecretName) -> bool {
        self.ledger.next_version(name) > 1
    }

    /// Issue a 1-hour agent certificate for an enrolled identity key.
    ///
    /// # Errors
    /// [`ServiceError::Halted`]; PKI and store errors.
    pub fn issue_agent(&mut self, id: &[u8; 16], identity: &[u8], now: u64) -> Result<Vec<u8>> {
        self.live()?;
        let ca_cert = self
            .store
            .read_file(KeyFile::CaCert)?
            .ok_or(ServiceError::NotInitialised)?;
        let ca = Ca::from_parts(self.keeper.ca_key_pkcs8(), &ca_cert)?;
        Ok(ca.issue_agent(id, identity, now)?)
    }

    /// Whether admin reads of values are enabled (`serve -g`).
    #[must_use]
    pub fn admin_get_allowed(&self) -> bool {
        self.admin_get
    }

    /// Enable or disable admin reads of values.
    pub fn set_admin_get(&mut self, allow: bool) {
        self.admin_get = allow;
    }

    /// Live names under `prefix` with their latest versions.
    ///
    /// # Errors
    /// [`ServiceError::Halted`].
    pub fn list(&mut self, prefix: &str) -> Result<Vec<(SecretName, u64)>> {
        self.live()?;
        Ok(self.ledger.list(prefix, None, usize::MAX, None))
    }

    /// One page of [`Vault::list`] for admins: names after `after`, at most
    /// `limit`, without the vault's own `sys/` records.
    ///
    /// # Errors
    /// [`ServiceError::Halted`].
    pub fn list_page(
        &mut self,
        prefix: &str,
        after: Option<&SecretName>,
        limit: usize,
    ) -> Result<Vec<(SecretName, u64)>> {
        self.live()?;
        Ok(self
            .ledger
            .list(prefix, after, limit, Some(crate::agents::SYS_PREFIX)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Vec<String> {
        vec!["vault.test".into()]
    }

    fn name(s: &str) -> SecretName {
        SecretName::new(s).unwrap()
    }

    fn tmp() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ov-svc-{}", hex(&crypto::rng::array::<8>())));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn hex(b: &[u8]) -> String {
        use core::fmt::Write;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    /// A store that shows its first `honest_after` root reads one root,
    /// and its own after that (M6 review: the witness check and the
    /// ledger must see the same root).
    struct TwoFaced {
        inner: Store,
        shown: SignedRoot,
        calls: usize,
        honest_after: usize,
    }

    impl Storage for TwoFaced {
        fn append(&mut self, rec: &Record) -> core::result::Result<u64, StoreError> {
            self.inner.append(rec)
        }
        fn read_back(&mut self, i: u64) -> core::result::Result<Record, StoreError> {
            self.inner.read_back(i)
        }
        fn tree_state(&mut self) -> core::result::Result<crate::storage::TreeState, StoreError> {
            Storage::tree_state(&mut self.inner)
        }
        fn commit_root(&mut self, r: &SignedRoot) -> core::result::Result<(), StoreError> {
            self.inner.commit_root(r)
        }
        fn root(&mut self) -> core::result::Result<Option<SignedRoot>, StoreError> {
            self.calls += 1;
            if self.calls <= self.honest_after {
                return Ok(Some(self.shown.clone()));
            }
            Storage::root(&mut self.inner)
        }
        fn latest(&mut self, n: &SecretName) -> core::result::Result<Option<Record>, StoreError> {
            Storage::latest(&mut self.inner, n)
        }
        fn get(
            &mut self,
            n: &SecretName,
            v: u64,
        ) -> core::result::Result<Option<Record>, StoreError> {
            Storage::get(&mut self.inner, n, v)
        }
        fn next_version(&mut self, n: &SecretName) -> core::result::Result<u64, StoreError> {
            Storage::next_version(&mut self.inner, n)
        }
        fn list(&mut self, p: &str) -> core::result::Result<Vec<(SecretName, u64)>, StoreError> {
            Storage::list(&mut self.inner, p)
        }
        fn compact(&mut self) -> core::result::Result<(), StoreError> {
            self.inner.compact()
        }
        fn read_file(&mut self, w: KeyFile) -> core::result::Result<Option<Vec<u8>>, StoreError> {
            Storage::read_file(&mut self.inner, w)
        }
        fn record(&mut self, i: u64) -> core::result::Result<Record, StoreError> {
            self.inner.record(i)
        }
    }

    struct Saw(SignedRoot);

    impl crate::witness::Witness for Saw {
        fn name(&self) -> String {
            "test".into()
        }
        fn latest(&mut self) -> crate::witness::Seen {
            crate::witness::Seen::Root(self.0.clone())
        }
    }

    /// A rolled-back store that shows the newest root to the witness
    /// check and its own older root to the ledger must not unseal.
    #[test]
    fn a_store_cannot_show_witnesses_one_root_and_the_ledger_another() {
        let dir = tmp();
        let old = tmp();
        let (shares, mut v) = initialise(&dir, 2, 3, 10, &names()).unwrap();
        let n = name("app/x");
        v.put(&n, b"one", [0; 32], 11).unwrap();
        for e in std::fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), old.join(e.file_name())).unwrap();
            }
        }
        v.put(&n, b"two", [0; 32], 12).unwrap();
        let newest = v.root().unwrap().unwrap();
        let pk = v.root_public().clone();
        drop(v);

        // The open call and one more see the newest root: the reads the
        // old code made before rebuilding.
        for honest_after in [1, 2] {
            let fake = TwoFaced {
                inner: Store::open(&old, &pk).unwrap(),
                shown: newest.clone(),
                calls: 0,
                honest_after,
            };
            let w = crate::witness::Witnesses::new(vec![Box::new(Saw(newest.clone()))], false);
            let mut sv = SealedVault::with_storage(fake).unwrap().with_witnesses(w);
            sv.submit(shares[0].as_slice()).unwrap();
            sv.submit(shares[1].as_slice()).unwrap();
            assert!(
                sv.unseal().is_err(),
                "unsealed rolled back ({honest_after})"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(old).unwrap();
    }

    #[test]
    fn put_get_delete_list_and_reopen() {
        let dir = tmp();
        let (shares, mut v) = initialise(&dir, 2, 3, 10, &names()).unwrap();
        let n = name("app/db/password");
        assert_eq!(v.put(&n, b"one", [0; 32], 11).unwrap(), 1);
        assert_eq!(v.put(&n, b"two", [0; 32], 12).unwrap(), 2);
        assert_eq!(v.get(&n, None).unwrap().value.as_slice(), b"two");
        assert_eq!(v.get(&n, Some(1)).unwrap().value.as_slice(), b"one");
        assert_eq!(v.list("app/").unwrap().len(), 1);
        assert_eq!(v.root().unwrap().unwrap().body.counter, 3);
        let (_k, spki) = crate::pki::generate_admin_key().unwrap();
        assert!(!v.issue_admin("alice", &spki, 11).unwrap().is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(TLS_KEY))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        drop(v);

        let mut s = SealedVault::open(&dir).unwrap();
        s.submit(shares[2].as_slice()).unwrap();
        s.submit(shares[0].as_slice()).unwrap();
        let mut v = s.unseal().map_err(|b| b.1).unwrap();
        assert_eq!(v.get(&n, None).unwrap().value.as_slice(), b"two");
        assert_eq!(v.delete(&n, 13).unwrap(), 3);
        assert_eq!(v.get(&n, None).unwrap_err(), ServiceError::NotFound);
        assert_eq!(v.delete(&n, 14).unwrap_err(), ServiceError::NotFound);
        assert_eq!(v.put(&n, b"four", [0; 32], 15).unwrap(), 4);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_append_halts_the_vault() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp();
        let (_shares, mut v) = initialise(&dir, 2, 3, 1, &names()).unwrap();
        let log = dir.join("log");
        if !log.exists() {
            std::fs::write(&log, b"").unwrap();
        }
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o400)).unwrap();
        if std::fs::OpenOptions::new().append(true).open(&log).is_err() {
            assert!(v.put(&name("a"), b"x", [0; 32], 2).is_err());
            assert!(v.is_halted());
            assert_eq!(
                v.put(&name("a"), b"x", [0; 32], 3).unwrap_err(),
                ServiceError::Halted
            );
        }
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn initialise_twice_refused_and_wrong_vault_shares_refused() {
        let a = tmp();
        let b = tmp();
        let (_, _va) = initialise(&a, 2, 3, 1, &names()).unwrap();
        assert_eq!(
            initialise(&a, 2, 3, 1, &names()).unwrap_err(),
            ServiceError::AlreadyInitialised
        );
        let (sb, _vb) = initialise(&b, 2, 3, 1, &names()).unwrap();
        let mut s = SealedVault::open(&a).unwrap();
        s.submit(sb[0].as_slice()).unwrap();
        s.submit(sb[1].as_slice()).unwrap();
        let e = s.unseal().unwrap_err().1;
        assert_eq!(e, ServiceError::Keeper(KeeperError::WrongKey));
        for d in [a, b] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn uninitialised_dir_refused() {
        let d = tmp();
        assert_eq!(
            SealedVault::open(&d).unwrap_err(),
            ServiceError::NotInitialised
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
