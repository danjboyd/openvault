//! The HSM seam (M8, docs/m8-plan.md; DECISIONS N58, N59).
//!
//! A vault with an HSM keeps MK in the device as a non-exportable wrap
//! key and wraps every DEK with it (storage format 2). Unsealed by PIN,
//! the keeper holds only a [`Session`]: MK never enters host memory. The
//! signing keys can't live in a YubiHSM (no ML-DSA), so they are sealed in
//! `keys.hsm` under a key-encryption key that the HSM wraps; the PIN path
//! unwraps it, opens the seeds and wipes it.
//!
//! [`Simulated`] stands in for the device in tests: it holds MK in this
//! process, so it proves nothing about "never in host memory"; the real
//! YubiHSM 2 back end and its checks wait for a device (docs/m8-plan.md,
//! "Needs the device").

use crypto::keys::Key32;
use crypto::record::{DekWrap, SoftWrap};
use crypto::{aead, ct_eq, hash, rng};
use memlock::LockedBuf;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// An open, authenticated HSM session that wraps under MK.
pub trait Session: DekWrap + Send + core::fmt::Debug {}
impl<T: DekWrap + Send + core::fmt::Debug> Session for T {}

/// Why the HSM refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmError {
    /// The PIN didn't authenticate.
    WrongPin,
    /// Too many wrong PINs: the device refuses until reset.
    Locked,
    /// No MK installed (or already installed, at the ceremony).
    NoKey,
    /// The device or its connector failed.
    Device,
}

impl core::fmt::Display for HsmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::WrongPin => "wrong HSM PIN",
            Self::Locked => "HSM locked after too many wrong PINs",
            Self::NoKey => "HSM key not installed as expected",
            Self::Device => "HSM unavailable",
        })
    }
}

/// An HSM the keeper can use.
pub trait Device: Send + core::fmt::Debug {
    /// The ceremony: install `mk` as the vault's wrap key, usable only
    /// after authenticating with `pin`, wrap and unwrap only, never
    /// exportable.
    ///
    /// # Errors
    /// [`HsmError`].
    fn put_mk(&mut self, pin: &[u8], mk: &[u8]) -> Result<(), HsmError>;
    /// A session authenticated by `pin`.
    ///
    /// # Errors
    /// [`HsmError`].
    fn open(&mut self, pin: &[u8]) -> Result<Box<dyn Session>, HsmError>;
}

/// Wrong PINs a [`Simulated`] device accepts before it locks (the
/// YubiHSM 2 counts in the device; the number is its own).
pub const SIM_MAX_FAILURES: u32 = 8;

#[derive(Default)]
struct SimState {
    pin_hash: Option<[u8; 32]>,
    mk: Option<Zeroizing<Vec<u8>>>,
    failures: u32,
}

/// A software stand-in for the YubiHSM 2. Cloning shares the device.
#[derive(Clone, Default)]
pub struct Simulated(Arc<Mutex<SimState>>);

impl core::fmt::Debug for Simulated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Simulated").finish_non_exhaustive()
    }
}

fn pin_hash(pin: &[u8]) -> [u8; 32] {
    hash::sha256(pin)
}

impl Device for Simulated {
    fn put_mk(&mut self, pin: &[u8], mk: &[u8]) -> Result<(), HsmError> {
        let mut s = self.0.lock().map_err(|_| HsmError::Device)?;
        if s.mk.is_some() {
            return Err(HsmError::NoKey);
        }
        s.pin_hash = Some(pin_hash(pin));
        s.mk = Some(Zeroizing::new(mk.to_vec()));
        Ok(())
    }

    fn open(&mut self, pin: &[u8]) -> Result<Box<dyn Session>, HsmError> {
        let mut s = self.0.lock().map_err(|_| HsmError::Device)?;
        if s.failures >= SIM_MAX_FAILURES {
            return Err(HsmError::Locked);
        }
        let ok = s.pin_hash.is_some_and(|h| ct_eq(&h, &pin_hash(pin)));
        if !ok {
            s.failures = s.failures.saturating_add(1);
            return Err(HsmError::WrongPin);
        }
        s.failures = 0;
        let mk = s.mk.as_ref().ok_or(HsmError::NoKey)?;
        let key = Key32::from_slice(mk).map_err(|_| HsmError::Device)?;
        Ok(Box::new(SoftWrap(key)))
    }
}

const SIM_MAGIC: &[u8; 6] = b"OVSIM1";

impl Simulated {
    /// Load a simulated device saved by [`Simulated::save`]. DEVELOPMENT
    /// ONLY (`vaultd -D -H FILE`): the file holds MK in the clear.
    ///
    /// # Errors
    /// I/O errors; a malformed file.
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let b =
            Zeroizing::new(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
        let (magic, rest) = b
            .split_at_checked(SIM_MAGIC.len())
            .ok_or("simulated HSM file too short")?;
        if magic != SIM_MAGIC || rest.len() != 64 {
            return Err(format!("{}: not a simulated HSM", path.display()));
        }
        let (h, mk) = rest.split_at(32);
        let state = SimState {
            pin_hash: Some(h.try_into().map_err(|_| "bad file")?),
            mk: Some(Zeroizing::new(mk.to_vec())),
            failures: 0,
        };
        Ok(Self(Arc::new(Mutex::new(state))))
    }

    /// Save this device (owner-only file). DEVELOPMENT ONLY.
    ///
    /// # Errors
    /// I/O errors; a device with no MK.
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        use std::io::Write;
        let s = self.0.lock().map_err(|_| "simulated HSM poisoned")?;
        let (Some(h), Some(mk)) = (s.pin_hash, s.mk.as_ref()) else {
            return Err("simulated HSM has no key".into());
        };
        let mut b = Zeroizing::new(SIM_MAGIC.to_vec());
        b.extend_from_slice(&h);
        b.extend_from_slice(mk);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        f.write_all(&b)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("{}: {e}", path.display()))
    }
}

// ---- keys.hsm ----
//
// `magic "OVKH" | version u8 | mk_kcv [32] | probe_len u16 | probe |
//  kek_len u16 | wrapped_kek | nonce [24] | sealed bundle`
//
// `probe` is [`PROBE`] wrapped under MK: unwrapping it checks that the
// HSM's key is this vault's MK (the KCV can't be computed without MK).
// `wrapped_kek` is a fresh 32-byte key wrapped under MK; the bundle (the
// same as in `keys.blob`) is sealed under it with XChaCha20-Poly1305, AAD
// everything before the nonce.

const MAGIC: &[u8; 4] = b"OVKH";
const VERSION: u8 = 1;
/// What the MK probe unwraps to.
pub const PROBE: &[u8; 32] = b"openvault/hsm-mk-probe/v1\0\0\0\0\0\0\0";

/// Seal `bundle` for the PIN path, wrapping under `w` (MK in software at
/// the ceremony).
///
/// # Errors
/// Crypto failures.
pub fn seal_keys(
    w: &dyn DekWrap,
    mk_kcv: &[u8; crypto::kcv::KCV_LEN],
    bundle: &[u8],
) -> crypto::Result<Vec<u8>> {
    let probe = w.wrap_dek(PROBE)?;
    let kek = Key32::generate()?;
    let wrapped_kek = w.wrap_dek(kek.expose())?;
    let mut out = MAGIC.to_vec();
    out.push(VERSION);
    out.extend_from_slice(mk_kcv);
    for part in [&probe, &wrapped_kek] {
        let len = u16::try_from(part.len()).map_err(|_| crypto::Error::InvalidInput)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    let nonce: [u8; aead::NONCE_LEN] = rng::array();
    let sealed = aead::seal(kek.expose(), &nonce, &out, bundle)?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// What [`open_keys`] returns.
#[derive(Debug)]
pub struct OpenedKeys {
    /// The key bundle (as in `keys.blob`).
    pub bundle: LockedBuf,
    /// MK's KCV, as recorded.
    pub mk_kcv: [u8; crypto::kcv::KCV_LEN],
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> crypto::Result<&'a [u8]> {
    let (head, rest) = b.split_at_checked(n).ok_or(crypto::Error::Decrypt)?;
    *b = rest;
    Ok(head)
}

/// Open `keys.hsm` with the HSM session: check the probe, unwrap the KEK,
/// open the bundle, wipe the KEK.
///
/// # Errors
/// `Decrypt` for a file that doesn't open under this HSM's key (another
/// vault's, or damaged).
pub fn open_keys(s: &dyn DekWrap, file: &[u8]) -> crypto::Result<OpenedKeys> {
    let mut b = file;
    if take(&mut b, 4)? != MAGIC || take(&mut b, 1)? != [VERSION] {
        return Err(crypto::Error::Decrypt);
    }
    let mk_kcv: [u8; crypto::kcv::KCV_LEN] = take(&mut b, crypto::kcv::KCV_LEN)?
        .try_into()
        .map_err(|_| crypto::Error::Decrypt)?;
    let mut parts = [&[][..]; 2];
    for p in &mut parts {
        let len = u16::from_be_bytes(
            take(&mut b, 2)?
                .try_into()
                .map_err(|_| crypto::Error::Decrypt)?,
        );
        *p = take(&mut b, usize::from(len))?;
    }
    let head_len = file.len().saturating_sub(b.len());
    let head = file.get(..head_len).ok_or(crypto::Error::Decrypt)?;
    let nonce: [u8; aead::NONCE_LEN] = take(&mut b, aead::NONCE_LEN)?
        .try_into()
        .map_err(|_| crypto::Error::Decrypt)?;
    let [probe, wrapped_kek] = parts;
    let back = s.unwrap_dek(probe)?;
    if !ct_eq(back.as_slice(), PROBE) {
        return Err(crypto::Error::Decrypt);
    }
    let kek = s.unwrap_dek(wrapped_kek)?;
    let bundle = aead::open_locked(kek.as_slice(), &nonce, head, b)?;
    drop(kek);
    Ok(OpenedKeys { bundle, mk_kcv })
}

/// Check that a session still wraps under this vault's MK (write path
/// step 1 in `hsm-pin` mode): unwrap the probe and compare.
///
/// # Errors
/// `IntegrityFault` if it doesn't.
pub fn check_probe(s: &dyn DekWrap, keys_hsm_probe: &[u8]) -> crypto::Result<()> {
    let back = s
        .unwrap_dek(keys_hsm_probe)
        .map_err(|_| crypto::Error::IntegrityFault)?;
    if ct_eq(back.as_slice(), PROBE) {
        Ok(())
    } else {
        Err(crypto::Error::IntegrityFault)
    }
}

/// The probe in a `keys.hsm` file, for [`check_probe`].
///
/// # Errors
/// `Decrypt` for a malformed file.
pub fn probe_of(file: &[u8]) -> crypto::Result<Vec<u8>> {
    let mut b = file;
    take(&mut b, 4 + 1 + crypto::kcv::KCV_LEN)?;
    let len = u16::from_be_bytes(
        take(&mut b, 2)?
            .try_into()
            .map_err(|_| crypto::Error::Decrypt)?,
    );
    Ok(take(&mut b, usize::from(len))?.to_vec())
}

#[cfg(test)]
mod vault_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_hsm_opens_only_with_the_vaults_key() {
        let mk = Key32::generate().unwrap();
        let mut dev = Simulated::default();
        dev.put_mk(b"1234", mk.expose()).unwrap();
        assert_eq!(
            dev.put_mk(b"1234", mk.expose()).err(),
            Some(HsmError::NoKey)
        );
        let soft = SoftWrap(Key32::from_slice(mk.expose()).unwrap());
        let file = seal_keys(&soft, &[9; 32], b"the bundle").unwrap();
        let s = dev.open(b"1234").unwrap();
        let k = open_keys(s.as_ref(), &file).unwrap();
        assert_eq!(k.bundle.as_slice(), b"the bundle");
        assert_eq!(k.mk_kcv, [9; 32]);
        check_probe(s.as_ref(), &probe_of(&file).unwrap()).unwrap();
        // Another vault's HSM.
        let other = SoftWrap(Key32::generate().unwrap());
        assert!(open_keys(&other, &file).is_err());
        assert!(check_probe(&other, &probe_of(&file).unwrap()).is_err());
        // Any changed byte.
        for i in 0..file.len() {
            let mut bad = file.clone();
            bad[i] ^= 1;
            assert!(open_keys(s.as_ref(), &bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn wrong_pins_lock_the_simulator() {
        let mut dev = Simulated::default();
        dev.put_mk(b"right", &[1; 32]).unwrap();
        for _ in 0..SIM_MAX_FAILURES {
            assert_eq!(dev.open(b"wrong").err(), Some(HsmError::WrongPin));
        }
        assert_eq!(dev.open(b"right").err(), Some(HsmError::Locked));
    }
}
