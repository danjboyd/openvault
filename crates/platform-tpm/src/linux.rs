//! The tss-esapi implementation (Linux).

use crate::{Blobs, Error, KeyBlob, Result, Signed};
use std::str::FromStr;
use tss_esapi::Context;
use tss_esapi::abstraction::{AsymmetricAlgorithmSelection, ak, ek};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{AuthHandle, KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{
    HashingAlgorithm, PublicAlgorithm, SignatureSchemeAlgorithm,
};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Data, Digest, EccPoint, EccScheme, EncryptedSecret, HashScheme, HashcheckTicket, IdObject,
    KeyedHashScheme, Nonce, PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder,
    PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData, Signature,
    SignatureScheme, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
use tss_esapi::utils::TpmsContext;
use zeroize::Zeroizing;

fn tpm<T>(r: tss_esapi::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Tpm)
}

/// One open TPM.
///
/// A TPM holds only about three transient objects at once, and without a
/// resource manager (swtpm on a socket, or `/dev/tpm0`) nothing swaps
/// them out. So every object here is kept as a saved context
/// (`TPM2_ContextSave`), loaded only for the command that needs it, and
/// flushed right after: at most two objects are ever loaded.
pub struct Tpm {
    ctx: Context,
    srk: TpmsContext,
    ek: TpmsContext,
    ek_alg: AsymmetricAlgorithmSelection,
    ek_public: Public,
    loaded: Option<Loaded>,
}

impl core::fmt::Debug for Tpm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tpm")
            .field("loaded", &self.loaded.is_some())
            .finish_non_exhaustive()
    }
}

/// The agent's objects, as saved contexts plus their public areas.
struct Loaded {
    ident: TpmsContext,
    ak: TpmsContext,
    seed: TpmsContext,
    ident_public: Public,
    ak_public: Public,
}

/// The SRK template: ECC P-256 restricted decryption, AES-128-CFB.
fn srk_template() -> Result<Public> {
    let attrs = tpm(ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_restricted(true)
        .with_decrypt(true)
        .build())?;
    tpm(PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(tpm(
            PublicEccParametersBuilder::new_restricted_decryption_key(
                SymmetricDefinitionObject::AES_128_CFB,
                EccCurve::NistP256,
            )
            .build(),
        )?)
        .with_ecc_unique_identifier(EccPoint::default())
        .build())
}

/// The identity key template: unrestricted ECDSA-SHA256 on P-256.
fn ident_template() -> Result<Public> {
    let attrs = tpm(ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .build())?;
    tpm(PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(tpm(
            PublicEccParametersBuilder::new_unrestricted_signing_key(
                EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
                EccCurve::NistP256,
            )
            .build(),
        )?)
        .with_ecc_unique_identifier(EccPoint::default())
        .build())
}

/// The sealed-data template: a keyed-hash object holding caller data. Not
/// `sensitiveDataOrigin` (the data comes from outside), not `sign` or
/// `decrypt` (it can only be unsealed).
fn seal_template() -> Result<Public> {
    let attrs = tpm(ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .build())?;
    tpm(PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build())
}

fn blob(public: &Public, private: &Private) -> Result<KeyBlob> {
    Ok(KeyBlob {
        public: tpm(public.marshall())?,
        private: private.value().to_vec(),
    })
}

fn unblob(b: &KeyBlob) -> Result<(Public, Private)> {
    let public = Public::unmarshall(&b.public).map_err(|_| Error::Format)?;
    let private = Private::try_from(b.private.clone()).map_err(|_| Error::Format)?;
    Ok((public, private))
}

/// The 65-byte uncompressed point of an ECC public area.
fn ecc_point(public: &Public) -> Result<[u8; 65]> {
    let Public::Ecc { unique, .. } = public else {
        return Err(Error::Format);
    };
    // Coordinates may come back without leading zeros: right-align them.
    let (x, y) = (pad32(unique.x().value())?, pad32(unique.y().value())?);
    let mut out = [0u8; 65];
    let (head, xy) = out.split_at_mut(1);
    let (ox, oy) = xy.split_at_mut(32);
    head.copy_from_slice(&[0x04]);
    ox.copy_from_slice(&x);
    oy.copy_from_slice(&y);
    Ok(out)
}

/// A big-endian integer of at most 32 bytes, left-padded to 32.
fn pad32(b: &[u8]) -> Result<[u8; 32]> {
    let start = 32usize.checked_sub(b.len()).ok_or(Error::Format)?;
    let mut out = [0u8; 32];
    out.get_mut(start..)
        .ok_or(Error::Format)?
        .copy_from_slice(b);
    Ok(out)
}

/// ECDSA `(r, s)` from a `TPMT_SIGNATURE`, left-padded to 32 bytes each.
fn ecdsa_rs(sig: &Signature) -> Result<([u8; 32], [u8; 32])> {
    let Signature::EcDsa(s) = sig else {
        return Err(Error::Format);
    };
    Ok((
        pad32(s.signature_r().value())?,
        pad32(s.signature_s().value())?,
    ))
}

/// Saves `h`'s context and flushes it from the TPM.
fn park(ctx: &mut Context, h: KeyHandle) -> Result<TpmsContext> {
    let saved = ctx.context_save(ObjectHandle::from(h));
    let _ = ctx.flush_context(ObjectHandle::from(h));
    tpm(saved)
}

fn unpark(ctx: &mut Context, saved: &TpmsContext) -> Result<KeyHandle> {
    Ok(KeyHandle::from(tpm(ctx.context_load(saved.clone()))?))
}

/// Runs `f` with `saved` loaded, then flushes it whatever `f` returned.
fn with1<T>(
    ctx: &mut Context,
    saved: &TpmsContext,
    f: impl FnOnce(&mut Context, KeyHandle) -> Result<T>,
) -> Result<T> {
    let h = unpark(ctx, saved)?;
    let r = f(ctx, h);
    let _ = ctx.flush_context(ObjectHandle::from(h));
    r
}

/// Runs `f` with two saved contexts loaded, then flushes both.
fn with2<T>(
    ctx: &mut Context,
    a: &TpmsContext,
    b: &TpmsContext,
    f: impl FnOnce(&mut Context, KeyHandle, KeyHandle) -> Result<T>,
) -> Result<T> {
    let ha = unpark(ctx, a)?;
    let r = match unpark(ctx, b) {
        Ok(hb) => {
            let r = f(ctx, ha, hb);
            let _ = ctx.flush_context(ObjectHandle::from(hb));
            r
        }
        Err(e) => Err(e),
    };
    let _ = ctx.flush_context(ObjectHandle::from(ha));
    r
}

impl Tpm {
    /// Open the TPM named by `tcti` (for example `device:/dev/tpmrm0`, or
    /// `swtpm:port=2321` for tests) and create the SRK and EK.
    ///
    /// # Errors
    /// [`Error::Connect`], [`Error::Tpm`].
    pub fn open(tcti: &str) -> Result<Self> {
        let conf = TctiNameConf::from_str(tcti).map_err(|_| Error::Connect)?;
        let mut ctx = Context::new(conf).map_err(|_| Error::Connect)?;
        let srk_t = srk_template()?;
        let srk = tpm(ctx.execute_with_nullauth_session(|c| {
            c.create_primary(Hierarchy::Owner, srk_t, None, None, None, None)
        }))?;
        let srk = park(&mut ctx, srk.key_handle)?;
        // Prefer the RSA EK (every PC-client TPM has one); fall back to ECC.
        let mut ek_alg = AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048);
        let ek = if let Ok(h) = ek::create_ek_object_2(&mut ctx, ek_alg, None) {
            h
        } else {
            ek_alg = AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256);
            tpm(ek::create_ek_object_2(&mut ctx, ek_alg, None))?
        };
        let Ok((ek_public, _, _)) = ctx.read_public(ek) else {
            let _ = ctx.flush_context(ObjectHandle::from(ek));
            return Err(Error::Tpm);
        };
        let ek = park(&mut ctx, ek)?;
        Ok(Self {
            ctx,
            srk,
            ek,
            ek_alg,
            ek_public,
            loaded: None,
        })
    }

    /// Create a fresh identity key and AK, seal `kem_seed`, load them, and
    /// return what must be stored.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for an empty or oversize seed; [`Error::Tpm`].
    pub fn provision(&mut self, kem_seed: &[u8]) -> Result<Blobs> {
        if kem_seed.is_empty() || kem_seed.len() > 128 {
            return Err(Error::InvalidInput);
        }
        let data = SensitiveData::try_from(kem_seed.to_vec()).map_err(|_| Error::InvalidInput)?;
        let (ident_t, seal_t) = (ident_template()?, seal_template()?);
        let (ident, seed) = with1(&mut self.ctx, &self.srk, |c, srk| {
            let ident = tpm(c.execute_with_nullauth_session(|c| {
                c.create(srk, ident_t, None, None, None, None)
            }))?;
            let seed = tpm(c.execute_with_nullauth_session(|c| {
                c.create(srk, seal_t, None, Some(data), None, None)
            }))?;
            Ok((ident, seed))
        })?;
        let ak = with1(&mut self.ctx, &self.ek, |c, ek| {
            tpm(ak::create_ak_2(
                c,
                ek,
                HashingAlgorithm::Sha256,
                AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256),
                SignatureSchemeAlgorithm::EcDsa,
                None,
                None,
            ))
        })?;
        let blobs = Blobs {
            ident: blob(&ident.out_public, &ident.out_private)?,
            ak: blob(&ak.out_public, &ak.out_private)?,
            seed: blob(&seed.out_public, &seed.out_private)?,
        };
        self.load(&blobs)?;
        Ok(blobs)
    }

    /// Load stored objects. A blob made by another TPM fails here.
    ///
    /// # Errors
    /// [`Error::Format`], [`Error::Tpm`].
    pub fn load(&mut self, b: &Blobs) -> Result<()> {
        self.loaded = None;
        let (ip, ipriv) = unblob(&b.ident)?;
        let (sp, spriv) = unblob(&b.seed)?;
        let (ap, apriv) = unblob(&b.ak)?;
        let (ident_public, ak_public) = (ip.clone(), ap.clone());
        let (ident, seed) = with1(&mut self.ctx, &self.srk, |c, srk| {
            let ident = tpm(c.execute_with_nullauth_session(|c| c.load(srk, ipriv, ip)))?;
            let ident = park(c, ident)?;
            let seed = tpm(c.execute_with_nullauth_session(|c| c.load(srk, spriv, sp)))?;
            Ok((ident, park(c, seed)?))
        })?;
        let ak = with1(&mut self.ctx, &self.ek, |c, ek| {
            let h = tpm(ak::load_ak(c, ek, None, apriv, ap))?;
            park(c, h)
        })?;
        self.loaded = Some(Loaded {
            ident,
            ak,
            seed,
            ident_public,
            ak_public,
        });
        Ok(())
    }

    fn objects(&self) -> Result<&Loaded> {
        self.loaded.as_ref().ok_or(Error::InvalidInput)
    }

    /// The identity key's 65-byte uncompressed public point.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] before [`Tpm::load`]; [`Error::Format`].
    pub fn ident_point(&self) -> Result<[u8; 65]> {
        ecc_point(&self.objects()?.ident_public)
    }

    /// Public areas (`TPMT_PUBLIC`) of the EK, the AK and the identity key.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] before [`Tpm::load`]; [`Error::Tpm`].
    pub fn publics(&self) -> Result<[Vec<u8>; 3]> {
        let o = self.objects()?;
        Ok([
            tpm(self.ek_public.marshall())?,
            tpm(o.ak_public.marshall())?,
            tpm(o.ident_public.marshall())?,
        ])
    }

    /// The EK certificate from the TPM's NV storage, if it has one.
    #[must_use]
    pub fn ek_certificate(&mut self) -> Option<Vec<u8>> {
        ek::retrieve_ek_pubcert(&mut self.ctx, self.ek_alg).ok()
    }

    /// Sign a SHA-256 digest with the identity key; returns `(r, s)`.
    ///
    /// # Errors
    /// [`Error::Tpm`], [`Error::Format`].
    pub fn sign_digest(&mut self, digest: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
        let d = Digest::try_from(digest.to_vec()).map_err(|_| Error::InvalidInput)?;
        // A NULL ticket: allowed because the identity key is unrestricted.
        let ticket = HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
            tag: tss_esapi::constants::tss::TPM2_ST_HASHCHECK,
            hierarchy: tss_esapi::constants::tss::TPM2_RH_NULL,
            digest: tss_esapi::tss2_esys::TPM2B_DIGEST::default(),
        })
        .map_err(|_| Error::Format)?;
        let saved = self.objects()?.ident.clone();
        let sig = with1(&mut self.ctx, &saved, |c, h| {
            tpm(c.execute_with_nullauth_session(|c| c.sign(h, d, SignatureScheme::Null, ticket)))
        })?;
        ecdsa_rs(&sig)
    }

    /// Unseal the KEM seed.
    ///
    /// # Errors
    /// [`Error::Tpm`].
    pub fn unseal_seed(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let saved = self.objects()?.seed.clone();
        with1(&mut self.ctx, &saved, |c, h| {
            let data = tpm(c.execute_with_nullauth_session(|c| c.unseal(ObjectHandle::from(h))))?;
            Ok(Zeroizing::new(data.value().to_vec()))
        })
    }

    /// Quote the SHA-256 PCRs in `pcrs` (indices 0–23) with the AK, bound
    /// to `nonce`.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for a bad PCR index or nonce; [`Error::Tpm`].
    pub fn quote(&mut self, nonce: &[u8], pcrs: &[u8]) -> Result<Signed> {
        let slots = pcrs
            .iter()
            .map(|&i| {
                if i > 23 {
                    return Err(Error::InvalidInput);
                }
                PcrSlot::try_from(1u32 << i).map_err(|_| Error::InvalidInput)
            })
            .collect::<Result<Vec<_>>>()?;
        let sel = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(|_| Error::InvalidInput)?;
        let q = Data::try_from(nonce.to_vec()).map_err(|_| Error::InvalidInput)?;
        let saved = self.objects()?.ak.clone();
        let (attest, sig) = with1(&mut self.ctx, &saved, |c, ak| {
            tpm(c.execute_with_nullauth_session(|c| c.quote(ak, q, SignatureScheme::Null, sel)))
        })?;
        Ok(Signed {
            attest: tpm(attest.marshall())?,
            signature: tpm(sig.marshall())?,
        })
    }

    /// Certify the identity key with the AK (`TPM2_Certify`), bound to
    /// `nonce`: proof that the identity key lives in the same TPM as the AK.
    ///
    /// # Errors
    /// [`Error::Tpm`].
    pub fn certify_ident(&mut self, nonce: &[u8]) -> Result<Signed> {
        let q = Data::try_from(nonce.to_vec()).map_err(|_| Error::InvalidInput)?;
        let o = self.objects()?;
        let (ident, ak) = (o.ident.clone(), o.ak.clone());
        let (attest, sig) = with2(&mut self.ctx, &ident, &ak, |c, ident, ak| {
            c.set_sessions((
                Some(AuthSession::Password),
                Some(AuthSession::Password),
                None,
            ));
            let r = c.certify(ObjectHandle::from(ident), ak, q, SignatureScheme::Null);
            c.clear_sessions();
            tpm(r)
        })?;
        Ok(Signed {
            attest: tpm(attest.marshall())?,
            signature: tpm(sig.marshall())?,
        })
    }

    /// `TPM2_ActivateCredential` with the AK and EK: recovers the secret
    /// the vault wrapped with `crypto::tpm::make_credential`.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for malformed parts; [`Error::Tpm`] if the
    /// blob was not made for this TPM and AK.
    pub fn activate(&mut self, id_object: &[u8], secret: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let id = IdObject::try_from(id_object.to_vec()).map_err(|_| Error::InvalidInput)?;
        let es = EncryptedSecret::try_from(secret.to_vec()).map_err(|_| Error::InvalidInput)?;
        let ak = self.objects()?.ak.clone();
        let ek = self.ek.clone();
        with2(&mut self.ctx, &ak, &ek, |c, ak, ek| {
            // The EK's policy is PolicySecret(endorsement): satisfy it in a
            // policy session; the AK takes a password session.
            let (attrs, mask) = SessionAttributesBuilder::new().build();
            let policy = tpm(c.start_auth_session(
                None,
                None,
                None,
                SessionType::Policy,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            ))?
            .ok_or(Error::Tpm)?;
            let r = c
                .tr_sess_set_attributes(policy, attrs, mask)
                .and_then(|()| {
                    let ps = PolicySession::try_from(policy)?;
                    c.execute_with_nullauth_session(|c| {
                        c.policy_secret(
                            ps,
                            AuthHandle::Endorsement,
                            Nonce::default(),
                            Digest::default(),
                            Nonce::default(),
                            None,
                        )
                    })
                })
                .and_then(|_| {
                    c.set_sessions((Some(AuthSession::Password), Some(policy), None));
                    let r = c.activate_credential(ak, ek, id, es);
                    c.clear_sessions();
                    r
                });
            let _ = c.flush_context(ObjectHandle::from(SessionHandle::from(policy)));
            Ok(Zeroizing::new(tpm(r)?.value().to_vec()))
        })
    }
}
