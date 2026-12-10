//! The Platform Crypto Provider back end (Windows only). docs/m5-service.md,
//! "Keys in the Platform Crypto Provider".
//!
//! Every call here is a documented `NCrypt` or TBS function; the byte layouts
//! they return are parsed in [`crate::blob`]. Not yet run on a Windows host
//! (docs/m5-plan.md, W2).
#![allow(
    unsafe_code,
    reason = "FFI to ncrypt.dll and tbs.dll; each block is documented"
)]

use crate::blob;
use platform_tpm::{Blobs, Error, KeyBlob, Result, Signed};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_OAEP_PADDING_INFO,
    BCRYPT_OPAQUE_KEY_BLOB, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptBuffer, BCryptBufferDesc, BCryptGenRandom,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG,
    NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT, NCRYPT_CLAIM_PLATFORM, NCRYPT_KEY_USAGE_PROPERTY,
    NCRYPT_LENGTH_PROPERTY, NCRYPT_MACHINE_KEY_FLAG, NCRYPT_PAD_OAEP_FLAG,
    NCRYPT_PCP_EKCERT_PROPERTY, NCRYPT_PCP_EKNVCERT_PROPERTY, NCRYPT_PCP_EKPUB_PROPERTY,
    NCRYPT_PCP_IDENTITY_KEY, NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
    NCRYPT_PCP_RSA_SCHEME_HASH_ALG_PROPERTY, NCRYPT_PCP_RSA_SCHEME_PROPERTY,
    NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY, NCRYPT_SECURITY_DESCR_PROPERTY, NCRYPT_SILENT_FLAG,
    NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE, NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE,
    NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK, NCryptCreateClaim, NCryptCreatePersistedKey,
    NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt, NCryptExportKey, NCryptFinalizeKey,
    NCryptFreeObject, NCryptGetProperty, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty, NCryptSignHash,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::TpmBaseServices::{TBS_TCGLOG_SRTM_CURRENT, Tbsi_Get_TCG_Log_Ex};
use windows_sys::core::{HRESULT, PCWSTR};
use zeroize::Zeroizing;

/// `TBS_E_INSUFFICIENT_BUFFER` (tbs.h): the answer to a size query.
const TBS_E_INSUFFICIENT_BUFFER: u32 = 0x8028_4005;
/// `NCRYPTBUFFER_VERSION`.
const BUFFER_VERSION: u32 = 0;
/// Upper bound on any variable-size output we accept from the PCP.
const MAX_OUT: u32 = 1 << 20;

fn ok(hr: HRESULT) -> Result<()> {
    if hr >= 0 { Ok(()) } else { Err(Error::Tpm) }
}

/// A NUL-terminated UTF-16 string.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// An `NCrypt` provider or key handle, freed on drop.
struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle came from NCryptOpenStorageProvider,
            // NCryptOpenKey or NCryptCreatePersistedKey and is freed once.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

impl Handle {
    /// Delete the key from the PCP's store. `NCryptDeleteKey` frees the
    /// handle too, so it isn't freed again.
    fn delete(mut self) {
        let h = core::mem::replace(&mut self.0, 0);
        // SAFETY: `h` is a live key handle, consumed here.
        // No flags: the PCP refuses NCRYPT_SILENT_FLAG here (NTE_BAD_FLAGS,
        // seen on the Windows host), which would leave the key behind.
        unsafe { NCryptDeleteKey(h, 0) };
    }
}

/// Run an `NCrypt` call that fills a caller buffer: once to size it, once to
/// fill it.
fn two_call(mut f: impl FnMut(*mut u8, u32, *mut u32) -> HRESULT) -> Result<Vec<u8>> {
    let mut len = 0u32;
    ok(f(core::ptr::null_mut(), 0, &raw mut len))?;
    if len == 0 || len > MAX_OUT {
        return Err(Error::Format);
    }
    let mut out = vec![0u8; usize::try_from(len).map_err(|_| Error::Format)?];
    let mut got = 0u32;
    ok(f(out.as_mut_ptr(), len, &raw mut got))?;
    out.truncate(usize::try_from(got).map_err(|_| Error::Format)?);
    Ok(out)
}

fn get_property(h: usize, name: PCWSTR) -> Result<Vec<u8>> {
    two_call(|p, n, r| {
        // SAFETY: `p` is null or points to `n` writable bytes; `name` is a
        // static wide string.
        unsafe { NCryptGetProperty(h, name, p, n, r, 0) }
    })
}

fn set_property(h: usize, name: PCWSTR, value: &[u8]) -> Result<()> {
    let n = u32::try_from(value.len()).map_err(|_| Error::InvalidInput)?;
    // SAFETY: `value` is `n` readable bytes for the call's duration.
    ok(unsafe { NCryptSetProperty(h, name, value.as_ptr(), n, NCRYPT_SILENT_FLAG) })
}

fn set_agent_acl(h: usize) -> Result<()> {
    let (sd, size) = crate::sec::agent_object_sddl(false)
        .and_then(|s| crate::sec::descriptor_sized(&s))
        .map_err(|_| Error::Tpm)?;
    // SAFETY: a self-relative descriptor of `size` bytes, alive for the
    // call; the flags say only its DACL is applied.
    ok(unsafe {
        NCryptSetProperty(
            h,
            NCRYPT_SECURITY_DESCR_PROPERTY,
            sd.0.cast::<u8>(),
            size,
            DACL_SECURITY_INFORMATION,
        )
    })
}

fn export(h: usize, blob_type: PCWSTR) -> Result<Vec<u8>> {
    two_call(|p, n, r| {
        // SAFETY: as in `get_property`; no export key, no parameters.
        unsafe { NCryptExportKey(h, 0, blob_type, core::ptr::null(), p, n, r, 0) }
    })
}

fn random_tag() -> Result<String> {
    let mut b = [0u8; 8];
    // SAFETY: `b` is 8 writable bytes; the system RNG needs no handle.
    let st = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            b.as_mut_ptr(),
            8,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st < 0 {
        return Err(Error::Tpm);
    }
    Ok(b.iter().fold(String::with_capacity(16), |mut s, x| {
        use core::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    }))
}

fn oaep() -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: core::ptr::null_mut(),
        cbLabel: 0,
    }
}

/// The agent's keys in the Platform Crypto Provider.
pub struct Pcp {
    prov: Handle,
    keys: Option<Keys>,
}

struct Keys {
    ident: Handle,
    ak: Handle,
    seed: Handle,
    sealed: Vec<u8>,
    ek_public: Vec<u8>,
    ak_public: Vec<u8>,
    ident_public: Vec<u8>,
}

impl core::fmt::Debug for Pcp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pcp")
            .field("loaded", &self.keys.is_some())
            .finish_non_exhaustive()
    }
}

/// `TPM_ALG_RSASSA` and `TPM_ALG_SHA256`, as the PCP's RSA scheme
/// properties take them (a 32-bit value each; checked on the host).
const TPM_ALG_RSASSA: u32 = 0x0014;
const TPM_ALG_SHA256: u32 = 0x000b;

/// Key names in the PCP's machine store; Blobs hold these, not keys.
fn name(b: &[u8]) -> Result<Vec<u16>> {
    let s = core::str::from_utf8(b).map_err(|_| Error::Format)?;
    if !s.starts_with("OpenVault-") || s.len() > 64 || s.contains('\0') {
        return Err(Error::Format);
    }
    Ok(wide(s))
}

impl Pcp {
    /// Open the Platform Crypto Provider. `tcti` must be empty or `pcp`:
    /// the Linux TCTI strings mean nothing here.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for another `tcti`; [`Error::Connect`] if
    /// the provider (and so the TPM) is unavailable.
    pub fn open(tcti: &str) -> Result<Self> {
        if !(tcti.is_empty() || tcti == "pcp") {
            return Err(Error::InvalidInput);
        }
        let mut h = 0usize;
        // SAFETY: `h` is a valid out pointer; the provider name is static.
        ok(unsafe { NCryptOpenStorageProvider(&raw mut h, MS_PLATFORM_CRYPTO_PROVIDER, 0) })
            .map_err(|_| Error::Connect)?;
        Ok(Self {
            prov: Handle(h),
            keys: None,
        })
    }

    fn create(
        &self,
        name: &[u16],
        alg: PCWSTR,
        setup: impl Fn(usize) -> Result<()>,
    ) -> Result<Handle> {
        let mut h = 0usize;
        // SAFETY: `name` is NUL-terminated and outlives the call; `h` is a
        // valid out pointer. Machine key: the service account, not a user
        // profile, owns it. No overwrite flag: an existing name fails.
        ok(unsafe {
            NCryptCreatePersistedKey(
                self.prov.0,
                &raw mut h,
                alg,
                name.as_ptr(),
                0,
                NCRYPT_MACHINE_KEY_FLAG,
            )
        })?;
        let key = Handle(h);
        // Not exportable: the PCP default, left as is. Usable by SYSTEM,
        // Administrators and the agent's service SID, named explicitly
        // (enrollment runs as an administrator, the service as itself).
        if let Err(e) = setup(key.0)
            .and_then(|()| set_agent_acl(key.0))
            .and_then(|()| {
                // SAFETY: `key.0` is a key handle not yet finalized.
                ok(unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) })
            })
        {
            key.delete();
            return Err(e);
        }
        Ok(key)
    }

    fn open_key(&self, name: &[u16]) -> Result<Handle> {
        let mut h = 0usize;
        // SAFETY: as in `create`.
        ok(unsafe {
            NCryptOpenKey(
                self.prov.0,
                &raw mut h,
                name.as_ptr(),
                0,
                NCRYPT_MACHINE_KEY_FLAG,
            )
        })?;
        Ok(Handle(h))
    }

    /// Create the identity key, the AK and the seed key in the PCP, encrypt
    /// `kem_seed` under the seed key, and load the result.
    ///
    /// # Errors
    /// [`Error::Tpm`], [`Error::Format`].
    pub fn provision(&mut self, kem_seed: &[u8]) -> Result<Blobs> {
        let tag = random_tag()?;
        let names = ["ident", "ak", "seed"].map(|k| format!("OpenVault-{tag}-{k}"));
        let usage = |flag: u32| {
            move |h: usize| set_property(h, NCRYPT_KEY_USAGE_PROPERTY, &flag.to_le_bytes())
        };
        let ident = self.create(
            &wide(&names[0]),
            BCRYPT_ECDSA_P256_ALGORITHM,
            usage(NCRYPT_ALLOW_SIGNING_FLAG),
        )?;
        // RSA 2048 with RSASSA and SHA-256: the PCP gives ECC AKs a fixed
        // ECDSA-SHA-1 scheme, and has scheme properties for RSA only (N42).
        let ak = match self.create(&wide(&names[1]), BCRYPT_RSA_ALGORITHM, |h| {
            set_property(h, NCRYPT_LENGTH_PROPERTY, &2048u32.to_le_bytes())?;
            set_property(
                h,
                NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
                &NCRYPT_PCP_IDENTITY_KEY.to_le_bytes(),
            )?;
            set_property(
                h,
                NCRYPT_PCP_RSA_SCHEME_PROPERTY,
                &TPM_ALG_RSASSA.to_le_bytes(),
            )?;
            set_property(
                h,
                NCRYPT_PCP_RSA_SCHEME_HASH_ALG_PROPERTY,
                &TPM_ALG_SHA256.to_le_bytes(),
            )
        }) {
            Ok(k) => k,
            Err(e) => {
                ident.delete();
                return Err(e);
            }
        };
        let seed = match self.create(&wide(&names[2]), BCRYPT_RSA_ALGORITHM, |h| {
            set_property(h, NCRYPT_LENGTH_PROPERTY, &2048u32.to_le_bytes())?;
            usage(NCRYPT_ALLOW_DECRYPT_FLAG)(h)
        }) {
            Ok(k) => k,
            Err(e) => {
                ident.delete();
                ak.delete();
                return Err(e);
            }
        };
        let built = (|| {
            let sealed = encrypt(seed.0, kem_seed)?;
            Ok(Blobs {
                ident: KeyBlob {
                    public: blob::pcp_key_public(&export(ident.0, BCRYPT_OPAQUE_KEY_BLOB)?)?,
                    private: names[0].as_bytes().to_vec(),
                },
                ak: KeyBlob {
                    public: blob::pcp_key_public(&export(ak.0, BCRYPT_OPAQUE_KEY_BLOB)?)?,
                    private: names[1].as_bytes().to_vec(),
                },
                seed: KeyBlob {
                    public: names[2].as_bytes().to_vec(),
                    private: sealed,
                },
            })
        })();
        match built {
            Ok(b) => {
                drop((ident, ak, seed));
                self.load(&b)?;
                Ok(b)
            }
            Err(e) => {
                ident.delete();
                ak.delete();
                seed.delete();
                Err(e)
            }
        }
    }

    /// Open the keys `b` names, and check that their public areas are the
    /// ones recorded at enrollment (a key swapped under the same name is
    /// refused).
    ///
    /// # Errors
    /// [`Error::Tpm`], [`Error::Format`].
    pub fn load(&mut self, b: &Blobs) -> Result<()> {
        let ident = self.open_key(&name(&b.ident.private)?)?;
        let ak = self.open_key(&name(&b.ak.private)?)?;
        let seed = self.open_key(&name(&b.seed.public)?)?;
        let ident_public = blob::pcp_key_public(&export(ident.0, BCRYPT_OPAQUE_KEY_BLOB)?)?;
        let ak_public = blob::pcp_key_public(&export(ak.0, BCRYPT_OPAQUE_KEY_BLOB)?)?;
        if ident_public != b.ident.public || ak_public != b.ak.public {
            return Err(Error::Format);
        }
        let (exp, modulus) =
            blob::rsa_public(&get_property(self.prov.0, NCRYPT_PCP_EKPUB_PROPERTY)?)?;
        let ek_public = blob::ek_rsa_template(&exp, &modulus)?;
        self.keys = Some(Keys {
            ident,
            ak,
            seed,
            sealed: b.seed.private.clone(),
            ek_public,
            ak_public,
            ident_public,
        });
        Ok(())
    }

    fn keys(&self) -> Result<&Keys> {
        self.keys.as_ref().ok_or(Error::InvalidInput)
    }

    /// The identity key's SEC1 uncompressed point.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] before [`Pcp::load`]; [`Error::Format`].
    pub fn ident_point(&self) -> Result<[u8; 65]> {
        blob::ecc_p256_public(&export(self.keys()?.ident.0, BCRYPT_ECCPUBLIC_BLOB)?)
    }

    /// Public areas (`TPMT_PUBLIC`) of the EK, the AK and the identity key.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] before [`Pcp::load`].
    pub fn publics(&self) -> Result<[Vec<u8>; 3]> {
        let k = self.keys()?;
        Ok([
            k.ek_public.clone(),
            k.ak_public.clone(),
            k.ident_public.clone(),
        ])
    }

    /// The EK certificate: the DER copy in the TPM's NV storage, else the
    /// one Windows fetched from the manufacturer.
    #[must_use]
    pub fn ek_certificate(&mut self) -> Option<Vec<u8>> {
        get_property(self.prov.0, NCRYPT_PCP_EKNVCERT_PROPERTY)
            .or_else(|_| get_property(self.prov.0, NCRYPT_PCP_EKCERT_PROPERTY))
            .ok()
    }

    /// Sign a SHA-256 digest with the identity key; returns `(r, s)`.
    ///
    /// # Errors
    /// [`Error::Tpm`], [`Error::Format`].
    pub fn sign_digest(&mut self, digest: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
        let h = self.keys()?.ident.0;
        let sig = two_call(|p, n, r| {
            // SAFETY: `digest` is 32 readable bytes; ECDSA takes no padding
            // info; `p` is null or `n` writable bytes.
            unsafe {
                NCryptSignHash(
                    h,
                    core::ptr::null(),
                    digest.as_ptr(),
                    32,
                    p,
                    n,
                    r,
                    NCRYPT_SILENT_FLAG,
                )
            }
        })?;
        blob::p1363_p256(&sig)
    }

    /// Decrypt the KEM seed.
    ///
    /// # Errors
    /// [`Error::Tpm`].
    pub fn unseal_seed(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let k = self.keys()?;
        let input = &k.sealed;
        let n = u32::try_from(input.len()).map_err(|_| Error::Format)?;
        let pad = oaep();
        let mut out = Zeroizing::new(vec![0u8; 256]);
        let mut got = 0u32;
        // SAFETY: `input` is `n` readable bytes, `out` 256 writable bytes
        // (the modulus size bounds the plaintext), `pad` outlives the call.
        ok(unsafe {
            NCryptDecrypt(
                k.seed.0,
                input.as_ptr(),
                n,
                (&raw const pad).cast(),
                out.as_mut_ptr(),
                256,
                &raw mut got,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        })?;
        out.truncate(usize::try_from(got).map_err(|_| Error::Format)?);
        Ok(out)
    }

    /// Quote the SHA-256 PCRs in `pcrs` (0–23) with the AK, bound to
    /// `nonce`.
    ///
    /// # Errors
    /// [`Error::InvalidInput`]; [`Error::Tpm`]; [`Error::Format`].
    pub fn quote(&mut self, nonce: &[u8], pcrs: &[u8]) -> Result<Signed> {
        Ok(self.platform_claim(nonce, pcrs)?.quote)
    }

    /// A quote together with the current boot's TCG event log (TBS).
    ///
    /// # Errors
    /// As [`Pcp::quote`].
    pub fn platform_claim(&mut self, nonce: &[u8], pcrs: &[u8]) -> Result<blob::PlatformClaim> {
        let mut mask = 0u32;
        for &i in pcrs {
            if i > 23 {
                return Err(Error::InvalidInput);
            }
            mask |= 1 << i;
        }
        if mask == 0 || nonce.is_empty() || nonce.len() > 64 {
            return Err(Error::InvalidInput);
        }
        let mut mask_bytes = mask.to_le_bytes();
        let mut nonce_buf = nonce.to_vec();
        let mut bufs = [
            buffer(NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK, &mut mask_bytes)?,
            buffer(NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE, &mut nonce_buf)?,
        ];
        let desc = desc(&mut bufs);
        let ak = self.keys()?.ak.0;
        let out = two_call(|p, n, r| {
            // SAFETY: `desc` points at `bufs`, whose buffers live until the
            // end of this function; `p` is null or `n` writable bytes.
            // The AK is the authority key and there is no subject: the
            // other way round the PCP returns E_INVALIDARG (seen on the host).
            unsafe { NCryptCreateClaim(0, ak, NCRYPT_CLAIM_PLATFORM, &raw const desc, p, n, r, 0) }
        })?;
        let mut claim = blob::platform_claim(&out)?;
        // The claim has no log; TBS gives the current boot's.
        claim.log = self.event_log()?;
        Ok(claim)
    }

    /// Certify the identity key with the AK, bound to `nonce`.
    ///
    /// # Errors
    /// [`Error::InvalidInput`]; [`Error::Tpm`]; [`Error::Format`].
    pub fn certify_ident(&mut self, nonce: &[u8]) -> Result<Signed> {
        if nonce.is_empty() || nonce.len() > 64 {
            return Err(Error::InvalidInput);
        }
        let mut nonce_buf = nonce.to_vec();
        let mut bufs = [buffer(
            NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE,
            &mut nonce_buf,
        )?];
        let desc = desc(&mut bufs);
        let k = self.keys()?;
        let (subject, authority) = (k.ident.0, k.ak.0);
        let out = two_call(|p, n, r| {
            // SAFETY: as in `platform_claim`.
            unsafe {
                NCryptCreateClaim(
                    subject,
                    authority,
                    NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
                    &raw const desc,
                    p,
                    n,
                    r,
                    0,
                )
            }
        })?;
        blob::key_claim(&out)
    }

    /// Credential activation through the PCP: recovers the secret the vault
    /// wrapped with `crypto::tpm::make_credential` for this AK and EK.
    ///
    /// # Errors
    /// [`Error::InvalidInput`]; [`Error::Tpm`] if it wasn't made for us.
    pub fn activate(&mut self, id_object: &[u8], secret: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let ak = self.keys()?.ak.0;
        set_property(
            ak,
            NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY,
            &blob::activation_blob(id_object, secret)?,
        )?;
        get_property(ak, NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY).map(Zeroizing::new)
    }

    /// Delete the loaded keys from the PCP's store (re-enrollment, tests).
    /// Without loaded keys, nothing happens.
    pub fn delete_keys(&mut self) {
        if let Some(k) = self.keys.take() {
            k.ident.delete();
            k.ak.delete();
            k.seed.delete();
        }
    }

    /// The current boot's TCG event log (`Tbsi_Get_TCG_Log_Ex`).
    ///
    /// # Errors
    /// [`Error::Tpm`], [`Error::Format`].
    pub fn event_log(&mut self) -> Result<Vec<u8>> {
        let mut len = 0u32;
        // SAFETY: a null buffer asks for the size only.
        let rc = unsafe {
            Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, core::ptr::null_mut(), &raw mut len)
        };
        if rc != 0 && rc != TBS_E_INSUFFICIENT_BUFFER {
            return Err(Error::Tpm);
        }
        if len == 0 || len > MAX_OUT {
            return Err(Error::Format);
        }
        let mut out = vec![0u8; usize::try_from(len).map_err(|_| Error::Format)?];
        // SAFETY: `out` is `len` writable bytes.
        let rc =
            unsafe { Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, out.as_mut_ptr(), &raw mut len) };
        if rc != 0 {
            return Err(Error::Tpm);
        }
        out.truncate(usize::try_from(len).map_err(|_| Error::Format)?);
        Ok(out)
    }
}

fn encrypt(seed_key: usize, plain: &[u8]) -> Result<Vec<u8>> {
    let n = u32::try_from(plain.len()).map_err(|_| Error::InvalidInput)?;
    let pad = oaep();
    two_call(|p, cap, r| {
        // SAFETY: `plain` is `n` readable bytes; `pad` outlives the call.
        unsafe {
            NCryptEncrypt(
                seed_key,
                plain.as_ptr(),
                n,
                (&raw const pad).cast(),
                p,
                cap,
                r,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        }
    })
}

fn buffer(kind: u32, data: &mut [u8]) -> Result<BCryptBuffer> {
    Ok(BCryptBuffer {
        cbBuffer: u32::try_from(data.len()).map_err(|_| Error::InvalidInput)?,
        BufferType: kind,
        pvBuffer: data.as_mut_ptr().cast(),
    })
}

fn desc(bufs: &mut [BCryptBuffer]) -> BCryptBufferDesc {
    BCryptBufferDesc {
        ulVersion: BUFFER_VERSION,
        // At most two buffers.
        cBuffers: u32::try_from(bufs.len()).unwrap_or(0),
        pBuffers: bufs.as_mut_ptr(),
    }
}
