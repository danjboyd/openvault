//! The keeper's key handling (spec § Key hierarchy, § Unseal, § Integrity).
//!
//! The keeper is the only process that ever holds RK, MK or the signing keys.
//! This module is the keeper's logic; process separation and the sandbox
//! wrap it later in M1 (docs/m1-plan.md).
//!
//! Key hierarchy as built here:
//!
//! 1. Shamir shares (held by people) reconstruct **RK** at unseal. RK is
//!    dropped (wiped) as soon as the two blobs below are open.
//! 2. `mk.blob`: **MK**, sealed under RK.
//! 3. `keys.blob`: the root-signing and audit-signing seeds and the internal
//!    CA key (PKCS#8), sealed under RK. The TLS server key is not here: see
//!    DECISIONS F4.
//! 4. MK wraps every secret's DEK (`crypto::record`).
//!
//! A vault with an HSM (M8, N58, N59): MK is an AES-256 key (`mk.blob` of
//! kind [`KIND_MK_HSM`]) and DEKs are wrapped in the YubiHSM's format
//! (storage format 2). Unsealed by quorum, the keeper does that in
//! software under MK; unsealed by PIN ([`unseal_pin`]), it holds only an
//! HSM session, and the signing keys come from `keys.hsm`.
//!
//! Blob layout: `magic "OVKB" | version u8 | kind u8 | mk_kcv [32] |
//! nonce [24] | sealed`. AAD is everything before `nonce`, so the kind and the
//! KCV cannot be swapped. `mk_kcv` is the KCV of MK (in both blobs, so either
//! can be checked against the other); it lets the keeper confirm MK after
//! unseal and recheck it before every write (spec write path step 1).

use crate::root::{RootBody, SignedRoot};
use core::fmt;
use crypto::e2e::AgentKemSecret;
use crypto::keys::{KEY_LEN, Key32};
use crypto::record::{self, RecordAad, SealedRecord, SoftWrap};
use crypto::sign::{DualPublicKey, DualSigningKey};
use crypto::{aead, ct_eq, kcv, rng, shamir};
use memlock::LockedBuf;

const MAGIC: &[u8; 4] = b"OVKB";
const BLOB_VERSION: u8 = 1;
const KIND_MK: u8 = 1;
const KIND_KEYS: u8 = 2;
/// `mk.blob` of a vault with an HSM: MK is the HSM's AES-256 wrap key.
pub const KIND_MK_HSM: u8 = 3;
const HEADER_LEN: usize = 4 + 1 + 1 + kcv::KCV_LEN;
const MK_KCV_LABEL: &[u8] = b"openvault/mk";
const TAG_ROOT_SEEDS: u8 = 1;
const TAG_AUDIT_SEEDS: u8 = 2;
const TAG_CA_KEY: u8 = 3;
const TAG_ADMIN_SEAL: u8 = 4;

/// Keeper failures. Messages carry no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeeperError {
    /// A cryptographic operation failed.
    Crypto(crypto::Error),
    /// A blob was malformed, of the wrong kind, or did not open.
    BadBlob,
    /// The shares reconstruct a key that does not open the blobs.
    WrongKey,
    /// A share failed its checksum or does not belong with the others.
    BadShare,
    /// MK no longer matches its KCV: memory corruption. Fatal.
    MkCorrupt,
    /// The HSM refused (wrong PIN, locked, unavailable).
    Hsm(crate::hsm::HsmError),
}

impl fmt::Display for KeeperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => write!(f, "crypto: {e}"),
            Self::BadBlob => f.write_str("bad key blob"),
            Self::WrongKey => f.write_str("shares do not open this vault"),
            Self::BadShare => f.write_str("bad share"),
            Self::MkCorrupt => f.write_str("master key failed its check value"),
            Self::Hsm(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for KeeperError {}

impl From<crypto::Error> for KeeperError {
    fn from(e: crypto::Error) -> Self {
        Self::Crypto(e)
    }
}

type Result<T> = core::result::Result<T, KeeperError>;

fn header(kind: u8, mk_kcv: &[u8; kcv::KCV_LEN]) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    h.extend_from_slice(MAGIC);
    h.push(BLOB_VERSION);
    h.push(kind);
    h.extend_from_slice(mk_kcv);
    h
}

fn seal_blob(
    rk: &Key32,
    kind: u8,
    mk_kcv: &[u8; kcv::KCV_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut out = header(kind, mk_kcv);
    let nonce: [u8; aead::NONCE_LEN] = rng::array();
    let sealed = aead::seal(rk.expose(), &nonce, &out, plaintext)?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Returns the plaintext and the blob's MK KCV.
fn open_blob(rk: &Key32, kind: u8, blob: &[u8]) -> Result<(LockedBuf, [u8; kcv::KCV_LEN])> {
    if blob.len() < HEADER_LEN + aead::NONCE_LEN + aead::TAG_LEN {
        return Err(KeeperError::BadBlob);
    }
    let (head, rest) = blob.split_at(HEADER_LEN);
    let (magic, rest_h) = head.split_at(4);
    let (ver_kind, kcv_bytes) = rest_h.split_at(2);
    if magic != MAGIC || ver_kind != [BLOB_VERSION, kind] {
        return Err(KeeperError::BadBlob);
    }
    let mk_kcv: [u8; kcv::KCV_LEN] = kcv_bytes.try_into().map_err(|_| KeeperError::BadBlob)?;
    let (nonce, sealed) = rest.split_at(aead::NONCE_LEN);
    let nonce: [u8; aead::NONCE_LEN] = nonce.try_into().map_err(|_| KeeperError::BadBlob)?;
    let pt = aead::open_locked(rk.expose(), &nonce, head, sealed).map_err(|e| match e {
        crypto::Error::Decrypt => KeeperError::WrongKey,
        other => KeeperError::Crypto(other),
    })?;
    Ok((pt, mk_kcv))
}

/// Encode the key bundle: repeated `tag u8 | len u16be | bytes`.
fn encode_bundle(items: &[(u8, &[u8])]) -> Result<LockedBuf> {
    let total: usize = items
        .iter()
        .map(|(_, b)| 3usize.saturating_add(b.len()))
        .sum();
    let mut buf = LockedBuf::new(total).map_err(crypto::Error::from)?;
    let out = buf.as_mut_slice();
    let mut pos = 0usize;
    for (tag, bytes) in items {
        let len = u16::try_from(bytes.len()).map_err(|_| KeeperError::BadBlob)?;
        let end = pos.saturating_add(3).saturating_add(bytes.len());
        let dst = out.get_mut(pos..end).ok_or(KeeperError::BadBlob)?;
        let (hdr, body) = dst.split_at_mut(3);
        hdr.copy_from_slice(&[*tag, len.to_be_bytes()[0], len.to_be_bytes()[1]]);
        body.copy_from_slice(bytes);
        pos = end;
    }
    Ok(buf)
}

/// Find one tag in a bundle. Every tag must appear exactly once.
fn bundle_item(bundle: &[u8], want: u8) -> Result<&[u8]> {
    let mut rest = bundle;
    let mut found: Option<&[u8]> = None;
    while !rest.is_empty() {
        let (hdr, tail) = rest.split_at_checked(3).ok_or(KeeperError::BadBlob)?;
        let [tag, hi, lo] = <[u8; 3]>::try_from(hdr).map_err(|_| KeeperError::BadBlob)?;
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let (body, tail) = tail.split_at_checked(len).ok_or(KeeperError::BadBlob)?;
        if tag == want {
            if found.is_some() {
                return Err(KeeperError::BadBlob);
            }
            found = Some(body);
        }
        rest = tail;
    }
    found.ok_or(KeeperError::BadBlob)
}

/// Everything the first-install key ceremony produces (spec § Key ceremony).
#[derive(Debug)]
pub struct CeremonyOutput {
    /// One share per holder, each shown once and then wiped.
    pub shares: Vec<LockedBuf>,
    /// MK sealed under RK, for the store.
    pub mk_blob: Vec<u8>,
    /// Signing seeds sealed under RK, for the store.
    pub keys_blob: Vec<u8>,
    /// The first signed root: empty tree, counter 1.
    pub genesis_root: SignedRoot,
    /// With an HSM: the signing keys for the PIN path (`keys.hsm`).
    pub keys_hsm: Option<Vec<u8>>,
}

/// MK as the keeper holds it.
enum Mk {
    /// Format 1: XChaCha20-Poly1305 wraps.
    Xchacha(Key32),
    /// Format 2 in software (an HSM vault unsealed by quorum).
    Ccm(SoftWrap),
    /// Format 2 in the HSM (unsealed by PIN): MK isn't here at all.
    Hsm {
        session: Box<dyn crate::hsm::Session>,
        probe: Vec<u8>,
    },
}

impl core::fmt::Debug for Mk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Xchacha(_) => "Mk::Xchacha",
            Self::Ccm(_) => "Mk::Ccm",
            Self::Hsm { .. } => "Mk::Hsm",
        })
    }
}

/// Generate RK, MK and the signing keys, seal them and the internal CA key
/// (`ca_key_pkcs8`, generated by the caller), split RK `k`-of-`n`.
/// Returns the ceremony output and the unsealed keeper (RK already wiped).
///
/// # Errors
/// Crypto or locked-memory failures; invalid `k`/`n`; an empty CA key.
pub fn ceremony(k: u8, n: u8, now: u64, ca_key_pkcs8: &[u8]) -> Result<(CeremonyOutput, Unsealed)> {
    ceremony_inner(k, n, now, ca_key_pkcs8, None)
}

/// [`ceremony`] for a vault with an HSM: MK is put into `device` behind
/// `pin`, `mk.blob` is of kind [`KIND_MK_HSM`], and `keys.hsm` is written
/// and then opened once through the device, which checks that the device
/// holds this MK.
///
/// # Errors
/// As [`ceremony`]; [`KeeperError::Hsm`] if the device refuses.
pub fn ceremony_hsm(
    k: u8,
    n: u8,
    now: u64,
    ca_key_pkcs8: &[u8],
    device: &mut dyn crate::hsm::Device,
    pin: &[u8],
) -> Result<(CeremonyOutput, Unsealed)> {
    let (out, keeper) = ceremony_inner(k, n, now, ca_key_pkcs8, Some((device, pin)))?;
    Ok((out, keeper))
}

fn ceremony_inner(
    k: u8,
    n: u8,
    now: u64,
    ca_key_pkcs8: &[u8],
    hsm: Option<(&mut dyn crate::hsm::Device, &[u8])>,
) -> Result<(CeremonyOutput, Unsealed)> {
    let rk = Key32::generate()?;
    let mk = Key32::generate()?;
    let root_key = DualSigningKey::generate()?;
    let audit_key = DualSigningKey::generate()?;
    let admin_seal = AgentKemSecret::generate()?;
    let mk_kcv = kcv::compute(mk.expose(), MK_KCV_LABEL)?;

    let mk_kind = if hsm.is_some() { KIND_MK_HSM } else { KIND_MK };
    let mk_blob = seal_blob(&rk, mk_kind, &mk_kcv, mk.expose())?;
    let bundle = encode_bundle(&[
        (TAG_ROOT_SEEDS, root_key.expose_seeds()),
        (TAG_AUDIT_SEEDS, audit_key.expose_seeds()),
        (TAG_CA_KEY, ca_key_pkcs8),
        (TAG_ADMIN_SEAL, admin_seal.expose_seed()),
    ])?;
    let ca_key = LockedBuf::from_slice(ca_key_pkcs8).map_err(crypto::Error::from)?;
    let keys_blob = seal_blob(&rk, KIND_KEYS, &mk_kcv, bundle.as_slice())?;
    let shares = shamir::split(&rk, k, n)?;
    drop(rk);

    let (mk, keys_hsm) = match hsm {
        None => (Mk::Xchacha(mk), None),
        Some((device, pin)) => {
            device.put_mk(pin, mk.expose()).map_err(KeeperError::Hsm)?;
            let soft = SoftWrap(mk);
            let file = crate::hsm::seal_keys(&soft, &mk_kcv, bundle.as_slice())?;
            // The device must hold this very MK: open the file through it.
            let session = device.open(pin).map_err(KeeperError::Hsm)?;
            crate::hsm::open_keys(session.as_ref(), &file).map_err(|_| KeeperError::WrongKey)?;
            (Mk::Ccm(soft), Some(file))
        }
    };
    let keeper = Unsealed {
        mk,
        mk_kcv,
        root_key,
        audit_key,
        ca_key,
        admin_seal,
    };
    let genesis_root = keeper.sign_root(RootBody {
        tree_size: 0,
        merkle_root: crypto::hash::merkle_root(&[]),
        counter: 1,
        timestamp: now,
    })?;
    Ok((
        CeremonyOutput {
            shares,
            mk_blob,
            keys_blob,
            genesis_root,
            keys_hsm,
        },
        keeper,
    ))
}

/// Unseal progress after a share is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// More shares are needed.
    NeedMore {
        /// Distinct shares held.
        have: u8,
        /// Threshold.
        need: u8,
    },
    /// Enough shares are held; call [`Sealed::unseal`].
    Ready,
}

/// The sealed keeper: collects shares until it reaches the threshold.
#[derive(Debug, Default)]
pub struct Sealed {
    shares: Vec<LockedBuf>,
}

impl Sealed {
    /// A keeper holding no shares.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept one share (checksum verified, duplicates ignored). A share
    /// from a different split, or with a different threshold, replaces the
    /// shares held so far.
    ///
    /// # Errors
    /// [`KeeperError::BadShare`].
    pub fn submit(&mut self, share: &[u8]) -> Result<Progress> {
        shamir::check_share(share).map_err(|_| KeeperError::BadShare)?;
        // Layout (crypto::shamir): version, threshold, set_id[8], x, ...
        let need = *share.get(1).ok_or(KeeperError::BadShare)?;
        let set_id = share.get(2..10).ok_or(KeeperError::BadShare)?;
        if let Some(first) = self.shares.first() {
            let s = first.as_slice();
            if s.get(1) != Some(&need) || !ct_eq(s.get(2..10).unwrap_or_default(), set_id) {
                // Share checksums are unkeyed, so the held shares may be the
                // forgery. Start over from this one rather than let a bad
                // first share block every real one until restart.
                self.shares.clear();
            }
        }
        let x = share.get(10).ok_or(KeeperError::BadShare)?;
        let dup = self.shares.iter().any(|s| s.as_slice().get(10) == Some(x));
        if !dup {
            self.shares
                .push(LockedBuf::from_slice(share).map_err(crypto::Error::from)?);
        }
        let have = u8::try_from(self.shares.len()).unwrap_or(u8::MAX);
        Ok(if have >= need {
            Progress::Ready
        } else {
            Progress::NeedMore { have, need }
        })
    }

    /// Discard every held share (operator abort, or after a failed unseal).
    pub fn reset(&mut self) {
        self.shares.clear();
    }

    /// Reconstruct RK, open both blobs, verify MK, wipe RK and the shares.
    ///
    /// On failure the shares are discarded, so a bad share cannot poison
    /// later attempts.
    ///
    /// # Errors
    /// [`KeeperError::BadShare`] if reconstruction fails;
    /// [`KeeperError::WrongKey`] if RK does not open the blobs;
    /// [`KeeperError::BadBlob`] / [`KeeperError::MkCorrupt`] for damaged blobs.
    pub fn unseal(&mut self, mk_blob: &[u8], keys_blob: &[u8]) -> Result<Unsealed> {
        let result = self.unseal_inner(mk_blob, keys_blob);
        self.reset();
        result
    }

    fn unseal_inner(&self, mk_blob: &[u8], keys_blob: &[u8]) -> Result<Unsealed> {
        let views: Vec<&[u8]> = self.shares.iter().map(LockedBuf::as_slice).collect();
        let rk = shamir::combine(&views).map_err(|_| KeeperError::BadShare)?;
        let kind = mk_blob.get(5).copied().ok_or(KeeperError::BadBlob)?;
        if kind != KIND_MK && kind != KIND_MK_HSM {
            return Err(KeeperError::BadBlob);
        }
        let (mk_bytes, mk_kcv) = open_blob(&rk, kind, mk_blob)?;
        let (bundle, keys_kcv) = open_blob(&rk, KIND_KEYS, keys_blob)?;
        drop(rk);
        if mk_bytes.len() != KEY_LEN || !ct_eq(&mk_kcv, &keys_kcv) {
            return Err(KeeperError::BadBlob);
        }
        if !kcv::verify(mk_bytes.as_slice(), MK_KCV_LABEL, &mk_kcv)? {
            return Err(KeeperError::MkCorrupt);
        }
        let key = Key32::from_slice(mk_bytes.as_slice())?;
        let mk = if kind == KIND_MK_HSM {
            Mk::Ccm(SoftWrap(key))
        } else {
            Mk::Xchacha(key)
        };
        from_bundle(mk, mk_kcv, bundle.as_slice())
    }
}

/// What [`Sealed::rotate`] made: the keeper under the old master key (to
/// open the records), the keeper under the new one (to seal them again),
/// and the new `mk.blob` and `keys.blob`, both sealed under the same RK.
#[derive(Debug)]
pub struct Rotation {
    /// The keeper with the old MK.
    pub old: Unsealed,
    /// The keeper with the new MK; the signing keys, CA key and admin-seal
    /// key are the same.
    pub new: Unsealed,
    /// The new MK, sealed under RK (kind [`KIND_MK`]: software, format 1).
    pub mk_blob: Vec<u8>,
    /// The same key bundle, sealed under RK with the new MK's check value.
    pub keys_blob: Vec<u8>,
}

impl Sealed {
    /// Master key rotation (`vaultd rotate-master`, DECISIONS N65): with
    /// the threshold of shares held, rebuild RK, open both blobs, make a
    /// new MK and seal it and the same key bundle under RK again. A vault
    /// whose MK was of the HSM kind comes out with a software MK. Wipes
    /// RK and the shares.
    ///
    /// # Errors
    /// As [`Sealed::unseal`]; crypto failures.
    pub fn rotate(&mut self, mk_blob: &[u8], keys_blob: &[u8]) -> Result<Rotation> {
        let result = self.rotate_inner(mk_blob, keys_blob);
        self.reset();
        result
    }

    fn rotate_inner(&self, mk_blob: &[u8], keys_blob: &[u8]) -> Result<Rotation> {
        let views: Vec<&[u8]> = self.shares.iter().map(LockedBuf::as_slice).collect();
        let rk = shamir::combine(&views).map_err(|_| KeeperError::BadShare)?;
        let kind = mk_blob.get(5).copied().ok_or(KeeperError::BadBlob)?;
        if kind != KIND_MK && kind != KIND_MK_HSM {
            return Err(KeeperError::BadBlob);
        }
        let (old_bytes, old_kcv) = open_blob(&rk, kind, mk_blob)?;
        let (bundle, keys_kcv) = open_blob(&rk, KIND_KEYS, keys_blob)?;
        if old_bytes.len() != KEY_LEN || !ct_eq(&old_kcv, &keys_kcv) {
            return Err(KeeperError::BadBlob);
        }
        if !kcv::verify(old_bytes.as_slice(), MK_KCV_LABEL, &old_kcv)? {
            return Err(KeeperError::MkCorrupt);
        }
        let old_key = Key32::from_slice(old_bytes.as_slice())?;
        let old_mk = if kind == KIND_MK_HSM {
            Mk::Ccm(SoftWrap(old_key))
        } else {
            Mk::Xchacha(old_key)
        };
        let new_key = Key32::generate()?;
        let new_kcv = kcv::compute(new_key.expose(), MK_KCV_LABEL)?;
        let new_mk_blob = seal_blob(&rk, KIND_MK, &new_kcv, new_key.expose())?;
        let new_keys_blob = seal_blob(&rk, KIND_KEYS, &new_kcv, bundle.as_slice())?;
        drop(rk);
        Ok(Rotation {
            old: from_bundle(old_mk, old_kcv, bundle.as_slice())?,
            new: from_bundle(Mk::Xchacha(new_key), new_kcv, bundle.as_slice())?,
            mk_blob: new_mk_blob,
            keys_blob: new_keys_blob,
        })
    }
}

fn from_bundle(mk: Mk, mk_kcv: [u8; kcv::KCV_LEN], bundle: &[u8]) -> Result<Unsealed> {
    let root_key = DualSigningKey::from_seeds(bundle_item(bundle, TAG_ROOT_SEEDS)?)?;
    let audit_key = DualSigningKey::from_seeds(bundle_item(bundle, TAG_AUDIT_SEEDS)?)?;
    let ca_key =
        LockedBuf::from_slice(bundle_item(bundle, TAG_CA_KEY)?).map_err(crypto::Error::from)?;
    let admin_seal = AgentKemSecret::from_seed(bundle_item(bundle, TAG_ADMIN_SEAL)?)?;
    Ok(Unsealed {
        mk,
        mk_kcv,
        root_key,
        audit_key,
        ca_key,
        admin_seal,
    })
}

/// Unseal by HSM PIN (`hsm-pin` mode): `session` is the device opened
/// with the PIN; `keys_hsm` is the `keys.hsm` file. MK stays in the HSM.
///
/// # Errors
/// [`KeeperError::WrongKey`] if the file doesn't open under the HSM's key
/// (another vault's HSM, or a damaged file); [`KeeperError::BadBlob`].
pub fn unseal_pin(session: Box<dyn crate::hsm::Session>, keys_hsm: &[u8]) -> Result<Unsealed> {
    let opened =
        crate::hsm::open_keys(session.as_ref(), keys_hsm).map_err(|_| KeeperError::WrongKey)?;
    let probe = crate::hsm::probe_of(keys_hsm).map_err(|_| KeeperError::BadBlob)?;
    from_bundle(
        Mk::Hsm { session, probe },
        opened.mk_kcv,
        opened.bundle.as_slice(),
    )
}

/// The unsealed keeper. Dropping it wipes every key it holds.
#[derive(Debug)]
pub struct Unsealed {
    mk: Mk,
    mk_kcv: [u8; kcv::KCV_LEN],
    root_key: DualSigningKey,
    audit_key: DualSigningKey,
    ca_key: LockedBuf,
    admin_seal: AgentKemSecret,
}

impl Unsealed {
    /// The internal CA key (PKCS#8), for issuing certificates.
    #[must_use]
    pub fn ca_key_pkcs8(&self) -> &[u8] {
        self.ca_key.as_slice()
    }

    /// The root-signing public key (for the store and the standby).
    #[must_use]
    pub fn root_public(&self) -> &DualPublicKey {
        self.root_key.public()
    }

    /// The admin seal public key (X-Wing), pinned by vaultctl.
    ///
    /// # Errors
    /// Never for a key made here.
    pub fn admin_seal_public(&self) -> Result<Vec<u8>> {
        Ok(self.admin_seal.public_key()?)
    }

    /// Open a value an admin sealed to the keeper under `info`
    /// ([`crate::adminseal`]).
    ///
    /// # Errors
    /// `Decrypt` for anything not sealed to this key under `info`.
    pub fn open_admin(&self, info: &[u8], blob: &[u8]) -> Result<LockedBuf> {
        Ok(crypto::e2e::open_with(&self.admin_seal, info, blob)?)
    }

    /// Sign a receipt for an admin request ([`crate::adminseal`]).
    ///
    /// # Errors
    /// Signing failure.
    pub fn sign_receipt(&self, msg: &[u8]) -> Result<crypto::sign::DualSignature> {
        Ok(self.root_key.sign(crate::adminseal::RECEIPT_LABEL, msg)?)
    }

    /// The audit-signing public key.
    #[must_use]
    pub fn audit_public(&self) -> &DualPublicKey {
        self.audit_key.public()
    }

    /// Write-path step 1: MK still matches its KCV.
    ///
    /// # Errors
    /// [`KeeperError::MkCorrupt`] (fatal: the caller aborts).
    pub fn check_mk(&self) -> Result<()> {
        let key = match &self.mk {
            Mk::Xchacha(k) | Mk::Ccm(SoftWrap(k)) => k,
            Mk::Hsm { session, probe } => {
                return crate::hsm::check_probe(session.as_ref(), probe)
                    .map_err(|_| KeeperError::MkCorrupt);
            }
        };
        if kcv::verify(key.expose(), MK_KCV_LABEL, &self.mk_kcv)? {
            Ok(())
        } else {
            Err(KeeperError::MkCorrupt)
        }
    }

    /// The storage format this keeper writes: 1, or 2 with an HSM.
    #[must_use]
    pub fn record_format(&self) -> u16 {
        match self.mk {
            Mk::Xchacha(_) => record::FORMAT_VERSION,
            Mk::Ccm(_) | Mk::Hsm { .. } => record::FORMAT_HSM,
        }
    }

    /// Whether MK is held only by the HSM (unsealed by PIN).
    #[must_use]
    pub const fn mk_in_hsm(&self) -> bool {
        matches!(self.mk, Mk::Hsm { .. })
    }

    fn wrapper(&self) -> Option<&dyn record::DekWrap> {
        match &self.mk {
            Mk::Xchacha(_) => None,
            Mk::Ccm(w) => Some(w),
            Mk::Hsm { session, .. } => Some(session.as_ref()),
        }
    }

    /// Write-path steps 1 and 2: check MK, then encrypt the secret with a
    /// fresh DEK wrapped twice under MK.
    ///
    /// # Errors
    /// [`KeeperError::MkCorrupt`], or a crypto error (including
    /// `IntegrityFault` if the two wraps differ).
    pub fn seal_record(&self, aad: &RecordAad<'_>, plaintext: &[u8]) -> Result<SealedRecord> {
        self.check_mk()?;
        match (&self.mk, self.wrapper()) {
            (Mk::Xchacha(k), _) => Ok(record::seal(k, aad, plaintext)?),
            (_, Some(w)) => Ok(record::seal_hsm(w, aad, plaintext)?),
            (_, None) => Err(KeeperError::Crypto(crypto::Error::InvalidInput)),
        }
    }

    /// Write-path step 4: decrypt what the store read back from disk and
    /// compare with the original plaintext.
    ///
    /// # Errors
    /// `IntegrityFault` on any mismatch.
    pub fn verify_readback(
        &self,
        aad: &RecordAad<'_>,
        rec: &SealedRecord,
        original: &[u8],
    ) -> Result<()> {
        let pt = self
            .open_record(aad, rec)
            .map_err(|_| KeeperError::Crypto(crypto::Error::IntegrityFault))?;
        if ct_eq(pt.as_slice(), original) {
            Ok(())
        } else {
            Err(KeeperError::Crypto(crypto::Error::IntegrityFault))
        }
    }

    /// Decrypt a stored record.
    ///
    /// # Errors
    /// `Decrypt` for any damaged or mismatched record.
    pub fn open_record(&self, aad: &RecordAad<'_>, rec: &SealedRecord) -> Result<LockedBuf> {
        match (&self.mk, aad.format_version) {
            (Mk::Xchacha(k), record::FORMAT_VERSION) => Ok(record::open(k, aad, rec)?),
            (Mk::Ccm(_) | Mk::Hsm { .. }, record::FORMAT_HSM) => {
                let w = self
                    .wrapper()
                    .ok_or(KeeperError::Crypto(crypto::Error::Decrypt))?;
                Ok(record::open_hsm(w, aad, rec)?)
            }
            _ => Err(KeeperError::Crypto(crypto::Error::Decrypt)),
        }
    }

    /// Write-path step 6: sign a new database root.
    ///
    /// # Errors
    /// Signing failure (including self-verification failure).
    pub fn sign_root(&self, body: RootBody) -> Result<SignedRoot> {
        body.sign(&self.root_key)
            .map_err(|_| KeeperError::Crypto(crypto::Error::IntegrityFault))
    }

    /// Sign an audit entry.
    ///
    /// # Errors
    /// Signing failure.
    pub fn sign_audit(&self, entry: &[u8]) -> Result<crypto::sign::DualSignature> {
        Ok(self.audit_key.sign("audit", entry)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PH: [u8; 32] = [1u8; 32];

    fn aad(name: &str, version: u64) -> RecordAad<'_> {
        RecordAad {
            format_version: record::FORMAT_VERSION,
            name,
            version,
            policy_hash: &PH,
        }
    }

    fn unseal_with(out: &CeremonyOutput, idx: &[usize]) -> Result<Unsealed> {
        let mut s = Sealed::new();
        for i in idx {
            s.submit(out.shares[*i].as_slice())?;
        }
        s.unseal(&out.mk_blob, &out.keys_blob)
    }

    #[test]
    fn ceremony_then_quorum_unseal_round_trips() {
        let (out, k1) = ceremony(3, 5, 1, b"ca-key").unwrap();
        out.genesis_root.verify(k1.root_public()).unwrap();
        assert_eq!(out.genesis_root.body.counter, 1);
        let rec = k1.seal_record(&aad("a/b", 1), b"value").unwrap();

        let k2 = unseal_with(&out, &[4, 0, 2]).unwrap();
        assert_eq!(k2.root_public(), k1.root_public());
        assert_eq!(k2.audit_public(), k1.audit_public());
        assert_eq!(k2.ca_key_pkcs8(), b"ca-key");
        assert_eq!(
            k2.open_record(&aad("a/b", 1), &rec).unwrap().as_slice(),
            b"value"
        );
    }

    #[test]
    fn progress_and_duplicates() {
        let (out, _) = ceremony(3, 5, 1, b"ca-key").unwrap();
        let mut s = Sealed::new();
        assert_eq!(
            s.submit(out.shares[0].as_slice()).unwrap(),
            Progress::NeedMore { have: 1, need: 3 }
        );
        assert_eq!(
            s.submit(out.shares[0].as_slice()).unwrap(),
            Progress::NeedMore { have: 1, need: 3 }
        );
        assert_eq!(
            s.submit(out.shares[1].as_slice()).unwrap(),
            Progress::NeedMore { have: 2, need: 3 }
        );
        assert_eq!(s.submit(out.shares[2].as_slice()).unwrap(), Progress::Ready);
    }

    #[test]
    fn too_few_shares_fail_and_reset() {
        let (out, _) = ceremony(3, 5, 1, b"ca-key").unwrap();
        let mut s = Sealed::new();
        s.submit(out.shares[0].as_slice()).unwrap();
        s.submit(out.shares[1].as_slice()).unwrap();
        assert_eq!(
            s.unseal(&out.mk_blob, &out.keys_blob).unwrap_err(),
            KeeperError::BadShare
        );
        // Shares were discarded: a fresh full set still works.
        unseal_with(&out, &[0, 1, 2]).unwrap();
    }

    #[test]
    fn shares_from_another_vault_are_refused() {
        let (a, _) = ceremony(2, 3, 1, b"ca-key").unwrap();
        let (b, _) = ceremony(2, 3, 1, b"ca-key").unwrap();
        // A share from another split replaces the held ones (the first
        // could have been a forgery), so it can't block the real set.
        let mut s = Sealed::new();
        s.submit(b.shares[1].as_slice()).unwrap();
        assert_eq!(
            s.submit(a.shares[0].as_slice()).unwrap(),
            Progress::NeedMore { have: 1, need: 2 }
        );
        assert_eq!(s.submit(a.shares[1].as_slice()).unwrap(), Progress::Ready);
        s.unseal(&a.mk_blob, &a.keys_blob).unwrap();
        // A complete set of B's shares does not open A's blobs.
        let mut s = Sealed::new();
        s.submit(b.shares[0].as_slice()).unwrap();
        s.submit(b.shares[1].as_slice()).unwrap();
        assert_eq!(
            s.unseal(&a.mk_blob, &a.keys_blob).unwrap_err(),
            KeeperError::WrongKey
        );
    }

    #[test]
    fn typo_in_share_refused() {
        let (out, _) = ceremony(2, 3, 1, b"ca-key").unwrap();
        let mut bad = out.shares[0].as_slice().to_vec();
        bad[20] ^= 0x10;
        assert_eq!(
            Sealed::new().submit(&bad).unwrap_err(),
            KeeperError::BadShare
        );
    }

    #[test]
    fn damaged_or_swapped_blobs_refused() {
        let (out, _) = ceremony(2, 3, 1, b"ca-key").unwrap();
        for i in 0..out.mk_blob.len() {
            let mut b = out.mk_blob.clone();
            b[i] ^= 1;
            assert!(
                unseal_with(&out_with(&out, Some(b), None), &[0, 1]).is_err(),
                "mk byte {i}"
            );
        }
        // Swapping the two blobs fails on the kind byte.
        let swapped = out_with(&out, Some(out.keys_blob.clone()), Some(out.mk_blob.clone()));
        assert_eq!(
            unseal_with(&swapped, &[0, 1]).unwrap_err(),
            KeeperError::BadBlob
        );
    }

    fn out_with(o: &CeremonyOutput, mk: Option<Vec<u8>>, keys: Option<Vec<u8>>) -> CeremonyOutput {
        CeremonyOutput {
            shares: o
                .shares
                .iter()
                .map(|s| LockedBuf::from_slice(s.as_slice()).unwrap())
                .collect(),
            mk_blob: mk.unwrap_or_else(|| o.mk_blob.clone()),
            keys_blob: keys.unwrap_or_else(|| o.keys_blob.clone()),
            genesis_root: o.genesis_root.clone(),
            keys_hsm: o.keys_hsm.clone(),
        }
    }

    #[test]
    fn write_path_crypto_steps() {
        let (_, k) = ceremony(2, 3, 1, b"ca-key").unwrap();
        let a = aad("db/x", 2);
        k.check_mk().unwrap();
        let rec = k.seal_record(&a, b"pw").unwrap();
        k.verify_readback(&a, &rec, b"pw").unwrap();
        assert!(k.verify_readback(&a, &rec, b"pX").is_err());
        let root = k
            .sign_root(RootBody {
                tree_size: 1,
                merkle_root: [3u8; 32],
                counter: 2,
                timestamp: 5,
            })
            .unwrap();
        root.verify(k.root_public()).unwrap();
        let sig = k.sign_audit(b"entry").unwrap();
        crypto::sign::verify(k.audit_public(), "audit", b"entry", &sig).unwrap();
    }

    #[test]
    fn bundle_rejects_duplicates_and_truncation() {
        let b = encode_bundle(&[(1, b"aa"), (2, b"bbb")]).unwrap();
        assert_eq!(bundle_item(b.as_slice(), 2).unwrap(), b"bbb");
        assert_eq!(
            bundle_item(b.as_slice(), 3).unwrap_err(),
            KeeperError::BadBlob
        );
        let dup = encode_bundle(&[(1, b"aa"), (1, b"cc")]).unwrap();
        assert_eq!(
            bundle_item(dup.as_slice(), 1).unwrap_err(),
            KeeperError::BadBlob
        );
        let s = b.as_slice();
        assert_eq!(
            bundle_item(&s[..s.len() - 1], 2).unwrap_err(),
            KeeperError::BadBlob
        );
    }
}
