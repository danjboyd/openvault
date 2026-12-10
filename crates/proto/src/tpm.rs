//! TPM 2.0 structures the vault parses (TPM 2.0 Library, Part 2).
//!
//! The vault never talks to a TPM. It receives these structures from an
//! agent and checks them (spec § Identity, enrollment and trust tiers). The
//! attest process is the only caller (docs/m3-plan.md, step 3).
//!
//! These decoders are as strict as the rest of `proto`, and stricter than
//! the TPM specification: they accept only the shapes vault-agent creates.
//!
//! * Name algorithm SHA-256 everywhere.
//! * Identity keys and AKs: ECC NIST P-256, ECDSA with SHA-256.
//! * EKs: the TCG low-range templates only, RSA 2048 (exponent 0 meaning
//!   65537) or ECC P-256, each with AES-128-CFB. The high-range templates
//!   (P-384 with SHA-384, RSA 3072) are refused for now.
//! * Attestations: `TPM_ST_ATTEST_QUOTE` over SHA-256 PCRs, or
//!   `TPM_ST_ATTEST_CERTIFY`.
//!
//! TPM structures are not re-encoded: signatures cover the exact bytes the
//! TPM produced, so callers keep the input and verify over it.

use crate::{ProtoError, Reader};

/// `TPM_GENERATED_VALUE`: the first field of every TPM-made attestation.
pub const TPM_GENERATED: u32 = 0xff54_4347;

/// `TPM_ALG_RSA`.
pub const ALG_RSA: u16 = 0x0001;
/// `TPM_ALG_AES`.
pub const ALG_AES: u16 = 0x0006;
/// `TPM_ALG_SHA256`.
pub const ALG_SHA256: u16 = 0x000b;
/// `TPM_ALG_NULL`.
pub const ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_RSASSA` (PKCS#1 v1.5).
pub const ALG_RSASSA: u16 = 0x0014;
/// `TPM_ALG_ECDSA`.
pub const ALG_ECDSA: u16 = 0x0018;
/// `TPM_ALG_ECC`.
pub const ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_CFB`.
pub const ALG_CFB: u16 = 0x0043;

/// `TPM_ECC_NIST_P256`.
pub const ECC_P256: u16 = 0x0003;

/// `TPM_ST_ATTEST_CERTIFY`.
pub const ST_ATTEST_CERTIFY: u16 = 0x8017;
/// `TPM_ST_ATTEST_QUOTE`.
pub const ST_ATTEST_QUOTE: u16 = 0x8018;

/// Object attribute `fixedTPM`.
pub const ATTR_FIXED_TPM: u32 = 1 << 1;
/// Object attribute `fixedParent`.
pub const ATTR_FIXED_PARENT: u32 = 1 << 4;
/// Object attribute `sensitiveDataOrigin`.
pub const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
/// Object attribute `restricted`.
pub const ATTR_RESTRICTED: u32 = 1 << 16;
/// Object attribute `decrypt`.
pub const ATTR_DECRYPT: u32 = 1 << 17;
/// Object attribute `sign`.
pub const ATTR_SIGN: u32 = 1 << 18;

/// Largest TPM2B field accepted (an RSA-2048 modulus is 256 bytes; digests
/// and names are smaller).
const MAX_TPM2B: usize = 512;

/// Number of PCRs in a SHA-256 bank selection (`sizeofSelect` 3 = 24 PCRs).
pub const PCR_COUNT: usize = 24;

/// Reads a `TPM2B_*`: a `u16` size, then that many bytes.
fn tpm2b<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], ProtoError> {
    let len = usize::from(r.u16()?);
    if len > MAX_TPM2B {
        return Err(ProtoError::TooLarge);
    }
    r.take(len)
}

/// Reads a `TPM2B_*` that must be exactly `N` bytes.
fn tpm2b_exact<const N: usize>(r: &mut Reader<'_>) -> Result<[u8; N], ProtoError> {
    let b = tpm2b(r)?;
    <[u8; N]>::try_from(b).map_err(|_| ProtoError::BadValue)
}

fn expect_u16(r: &mut Reader<'_>, v: u16) -> Result<(), ProtoError> {
    if r.u16()? == v {
        Ok(())
    } else {
        Err(ProtoError::BadValue)
    }
}

/// An EK's public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EkKey {
    /// RSA 2048, exponent 65537; the modulus, big-endian.
    Rsa2048 {
        /// 256-byte modulus.
        modulus: Vec<u8>,
    },
    /// ECC point on P-256.
    EccP256 {
        /// X coordinate, 32 bytes.
        x: [u8; 32],
        /// Y coordinate, 32 bytes.
        y: [u8; 32],
    },
}

/// The kinds of key a [`Public`] may hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// An ECDSA P-256 signing key (identity key or AK).
    SigningP256 {
        /// X coordinate, 32 bytes.
        x: [u8; 32],
        /// Y coordinate, 32 bytes.
        y: [u8; 32],
    },
    /// A restricted RSA 2048 signing key with an RSASSA-SHA256 scheme: an
    /// AK made by the Windows Platform Crypto Provider (N42).
    SigningRsa2048 {
        /// Modulus, 256 bytes big-endian (the exponent is 65537).
        modulus: Vec<u8>,
    },
    /// A restricted decryption key with an AES-128-CFB symmetric
    /// definition (an EK).
    Ek(EkKey),
}

/// A parsed `TPMT_PUBLIC`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    /// `objectAttributes`.
    pub attributes: u32,
    /// `authPolicy` (empty, or a SHA-256 policy digest).
    pub auth_policy: Vec<u8>,
    /// The key.
    pub key: PublicKey,
    /// Length of the decoded `TPMT_PUBLIC`. The object's name is
    /// `0x000b || SHA-256(TPMT_PUBLIC)`; callers hash the bytes that
    /// [`Public::decode_tpm2b`] returns, since `proto` has no hashes.
    raw_len: usize,
}

impl Public {
    /// Decodes a `TPM2B_PUBLIC` (size-prefixed) and returns it with the
    /// `TPMT_PUBLIC` bytes the object's name is computed over.
    ///
    /// # Errors
    ///
    /// [`ProtoError`] if the bytes are not one of the accepted shapes.
    pub fn decode_tpm2b(buf: &[u8]) -> Result<(Self, &[u8]), ProtoError> {
        let mut r = Reader::new(buf);
        let inner = tpm2b(&mut r)?;
        r.finish()?;
        Ok((Self::decode(inner)?, inner))
    }

    /// Decodes a bare `TPMT_PUBLIC`.
    ///
    /// # Errors
    ///
    /// [`ProtoError`] if the bytes are not one of the accepted shapes.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(buf);
        let ty = r.u16()?;
        expect_u16(&mut r, ALG_SHA256)?;
        let attributes = r.u32()?;
        let auth_policy = tpm2b(&mut r)?;
        if !(auth_policy.is_empty() || auth_policy.len() == 32) {
            return Err(ProtoError::BadValue);
        }
        let key = match ty {
            ALG_ECC => decode_ecc(&mut r, attributes)?,
            ALG_RSA => decode_rsa(&mut r, attributes)?,
            _ => return Err(ProtoError::BadValue),
        };
        r.finish()?;
        Ok(Self {
            attributes,
            auth_policy: auth_policy.to_vec(),
            key,
            raw_len: buf.len(),
        })
    }

    /// Whether the key is bound to its TPM: `fixedTPM`, `fixedParent` and
    /// `sensitiveDataOrigin` (created inside the TPM, never imported).
    #[must_use]
    pub fn is_tpm_resident(&self) -> bool {
        let need = ATTR_FIXED_TPM | ATTR_FIXED_PARENT | ATTR_SENSITIVE_DATA_ORIGIN;
        self.attributes & need == need
    }

    /// Length of the `TPMT_PUBLIC` that was decoded.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.raw_len
    }
}

/// Reads the symmetric definition: NULL for signing keys, AES-128-CFB for
/// restricted decryption keys (EKs).
fn symmetric(r: &mut Reader<'_>) -> Result<bool, ProtoError> {
    match r.u16()? {
        ALG_NULL => Ok(false),
        ALG_AES => {
            expect_u16(r, 128)?;
            expect_u16(r, ALG_CFB)?;
            Ok(true)
        }
        _ => Err(ProtoError::BadValue),
    }
}

fn decode_ecc(r: &mut Reader<'_>, attributes: u32) -> Result<PublicKey, ProtoError> {
    let aes = symmetric(r)?;
    let scheme = r.u16()?;
    if scheme == ALG_ECDSA {
        expect_u16(r, ALG_SHA256)?;
    } else if scheme != ALG_NULL {
        return Err(ProtoError::BadValue);
    }
    let curve = r.u16()?;
    expect_u16(r, ALG_NULL)?; // kdf
    if aes {
        // An EK: restricted decryption, no signing scheme.
        if scheme != ALG_NULL
            || attributes & (ATTR_RESTRICTED | ATTR_DECRYPT) != ATTR_RESTRICTED | ATTR_DECRYPT
            || attributes & ATTR_SIGN != 0
        {
            return Err(ProtoError::BadValue);
        }
        if curve != ECC_P256 {
            return Err(ProtoError::BadValue);
        }
        return Ok(PublicKey::Ek(EkKey::EccP256 {
            x: tpm2b_exact(r)?,
            y: tpm2b_exact(r)?,
        }));
    }
    // A signing key on P-256, sign set, decrypt clear. ECDSA-SHA256, or
    // NULL on an unrestricted key (the scheme is then chosen per
    // signature: how the Windows PCP makes identity keys, N42). A
    // restricted key (an AK) needs the fixed scheme.
    let restricted = attributes & ATTR_RESTRICTED != 0;
    if !(scheme == ALG_ECDSA || (scheme == ALG_NULL && !restricted))
        || curve != ECC_P256
        || attributes & ATTR_SIGN == 0
        || attributes & ATTR_DECRYPT != 0
    {
        return Err(ProtoError::BadValue);
    }
    Ok(PublicKey::SigningP256 {
        x: tpm2b_exact(r)?,
        y: tpm2b_exact(r)?,
    })
}

fn decode_rsa(r: &mut Reader<'_>, attributes: u32) -> Result<PublicKey, ProtoError> {
    // An EK (AES symmetric definition), or a Windows AK (N42).
    if !symmetric(r)? {
        return decode_rsa_ak(r, attributes);
    }
    expect_u16(r, ALG_NULL)?; // scheme
    expect_u16(r, 2048)?;
    let exponent = r.u32()?;
    if !(exponent == 0 || exponent == 65_537) {
        return Err(ProtoError::BadValue);
    }
    if attributes & (ATTR_RESTRICTED | ATTR_DECRYPT) != ATTR_RESTRICTED | ATTR_DECRYPT
        || attributes & ATTR_SIGN != 0
    {
        return Err(ProtoError::BadValue);
    }
    let modulus = tpm2b(r)?;
    if modulus.len() != 256 || modulus.first().is_none_or(|b| b & 0x80 == 0) {
        return Err(ProtoError::BadValue);
    }
    Ok(PublicKey::Ek(EkKey::Rsa2048 {
        modulus: modulus.to_vec(),
    }))
}

/// An RSA AK: restricted signing, RSASSA with SHA-256, 2048 bits,
/// exponent 65537, decrypt clear.
fn decode_rsa_ak(r: &mut Reader<'_>, attributes: u32) -> Result<PublicKey, ProtoError> {
    expect_u16(r, ALG_RSASSA)?;
    expect_u16(r, ALG_SHA256)?;
    expect_u16(r, 2048)?;
    let exponent = r.u32()?;
    if !(exponent == 0 || exponent == 65_537) {
        return Err(ProtoError::BadValue);
    }
    if attributes & (ATTR_RESTRICTED | ATTR_SIGN) != ATTR_RESTRICTED | ATTR_SIGN
        || attributes & ATTR_DECRYPT != 0
    {
        return Err(ProtoError::BadValue);
    }
    let modulus = tpm2b(r)?;
    if modulus.len() != 256 || modulus.first().is_none_or(|b| b & 0x80 == 0) {
        return Err(ProtoError::BadValue);
    }
    Ok(PublicKey::SigningRsa2048 {
        modulus: modulus.to_vec(),
    })
}

/// What an attestation attests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attested {
    /// `TPMS_QUOTE_INFO` over a SHA-256 PCR bank.
    Quote {
        /// Bit `i` set means PCR `i` is included.
        pcrs: u32,
        /// SHA-256 over the selected PCR values in index order.
        digest: [u8; 32],
    },
    /// `TPMS_CERTIFY_INFO`: the certified object's name.
    Certify {
        /// Name of the certified object (`0x000b || SHA-256(public)`).
        name: Vec<u8>,
        /// Its qualified name.
        qualified_name: Vec<u8>,
    },
}

/// A parsed `TPMS_ATTEST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attest {
    /// Qualified name of the signing key.
    pub qualified_signer: Vec<u8>,
    /// `extraData`: the vault's challenge nonce.
    pub extra_data: Vec<u8>,
    /// `clockInfo.clock` (ms since the TPM's clock was last cleared).
    pub clock: u64,
    /// `clockInfo.resetCount`: TPM resets since the last clear.
    pub reset_count: u32,
    /// `clockInfo.restartCount`.
    pub restart_count: u32,
    /// `clockInfo.safe`.
    pub safe: bool,
    /// `firmwareVersion`.
    pub firmware_version: u64,
    /// What is attested.
    pub attested: Attested,
}

impl Attest {
    /// Decodes a `TPMS_ATTEST` (the bytes the TPM signs).
    ///
    /// # Errors
    ///
    /// [`ProtoError`] if the bytes are not a TPM-generated quote or
    /// certification in an accepted shape.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(buf);
        if r.u32()? != TPM_GENERATED {
            return Err(ProtoError::BadValue);
        }
        let ty = r.u16()?;
        let qualified_signer = tpm2b(&mut r)?.to_vec();
        let extra_data = tpm2b(&mut r)?.to_vec();
        let clock = r.u64()?;
        let reset_count = r.u32()?;
        let restart_count = r.u32()?;
        let safe = r.bool()?;
        let firmware_version = r.u64()?;
        let attested = match ty {
            ST_ATTEST_QUOTE => {
                // TPML_PCR_SELECTION with exactly one SHA-256 bank.
                if r.u32()? != 1 {
                    return Err(ProtoError::BadValue);
                }
                expect_u16(&mut r, ALG_SHA256)?;
                if r.u8()? != 3 {
                    return Err(ProtoError::BadValue);
                }
                let [a, b, c] = r.array::<3>()?;
                let pcrs = u32::from(a) | u32::from(b) << 8 | u32::from(c) << 16;
                if pcrs == 0 {
                    return Err(ProtoError::BadValue);
                }
                Attested::Quote {
                    pcrs,
                    digest: tpm2b_exact(&mut r)?,
                }
            }
            ST_ATTEST_CERTIFY => Attested::Certify {
                name: tpm2b(&mut r)?.to_vec(),
                qualified_name: tpm2b(&mut r)?.to_vec(),
            },
            _ => return Err(ProtoError::BadValue),
        };
        r.finish()?;
        Ok(Self {
            qualified_signer,
            extra_data,
            clock,
            reset_count,
            restart_count,
            safe,
            firmware_version,
            attested,
        })
    }
}

/// A parsed `TPMT_SIGNATURE`: ECDSA with SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdsaSignature {
    /// `r`, left-padded to 32 bytes.
    pub r: [u8; 32],
    /// `s`, left-padded to 32 bytes.
    pub s: [u8; 32],
}

impl EcdsaSignature {
    /// Decodes a `TPMT_SIGNATURE` that must be ECDSA-SHA256 on P-256.
    ///
    /// # Errors
    ///
    /// [`ProtoError`] for any other algorithm or a malformed value.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut rd = Reader::new(buf);
        expect_u16(&mut rd, ALG_ECDSA)?;
        expect_u16(&mut rd, ALG_SHA256)?;
        let r = pad32(tpm2b(&mut rd)?)?;
        let s = pad32(tpm2b(&mut rd)?)?;
        rd.finish()?;
        Ok(Self { r, s })
    }
}

/// A parsed `TPMT_SIGNATURE` from an AK: ECDSA-SHA256 on P-256, or
/// RSASSA-SHA256 with a 2048-bit key (N42).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmSignature {
    /// ECDSA.
    Ecdsa(EcdsaSignature),
    /// RSASSA-PKCS1-v1.5: the 256-byte signature.
    RsaSsa(Vec<u8>),
}

impl TpmSignature {
    /// Decodes a `TPMT_SIGNATURE` of either accepted kind.
    ///
    /// # Errors
    ///
    /// [`ProtoError`] for any other algorithm or a malformed value.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut rd = Reader::new(buf);
        if rd.u16()? != ALG_RSASSA {
            return EcdsaSignature::decode(buf).map(Self::Ecdsa);
        }
        expect_u16(&mut rd, ALG_SHA256)?;
        let sig = tpm2b(&mut rd)?;
        rd.finish()?;
        if sig.len() != 256 {
            return Err(ProtoError::BadValue);
        }
        Ok(Self::RsaSsa(sig.to_vec()))
    }
}

/// Left-pads a big-endian integer of at most 32 bytes (TPMs may drop
/// leading zeros) and rejects zero.
fn pad32(b: &[u8]) -> Result<[u8; 32], ProtoError> {
    if b.is_empty() || b.len() > 32 || b.iter().all(|&x| x == 0) {
        return Err(ProtoError::BadValue);
    }
    let mut out = [0u8; 32];
    let start = 32usize.checked_sub(b.len()).ok_or(ProtoError::BadValue)?;
    out.get_mut(start..)
        .ok_or(ProtoError::BadValue)?
        .copy_from_slice(b);
    Ok(out)
}

/// A credential blob for `TPM2_ActivateCredential`, as the vault sends it:
/// `TPM2B_ID_OBJECT` (integrity HMAC and encrypted credential) followed by
/// `TPM2B_ENCRYPTED_SECRET` (the seed, encrypted to the EK).
///
/// Encodes to exactly the layout `tpm2_makecredential` writes after its
/// 8-byte file header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialBlob {
    /// `TPM2B_ID_OBJECT` contents: `TPM2B_DIGEST integrityHMAC ||
    /// encIdentity`.
    pub id_object: Vec<u8>,
    /// `TPM2B_ENCRYPTED_SECRET` contents.
    pub secret: Vec<u8>,
}

impl CredentialBlob {
    /// Appends `TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a part exceeds a TPM2B's limit.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        for part in [&self.id_object, &self.secret] {
            if part.len() > MAX_TPM2B {
                return Err(ProtoError::TooLarge);
            }
            let len = u16::try_from(part.len()).map_err(|_| ProtoError::TooLarge)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(part);
        }
        Ok(())
    }

    /// Decodes `TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET`.
    ///
    /// # Errors
    ///
    /// [`ProtoError`] if truncated, oversize or followed by trailing bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(buf);
        let id_object = tpm2b(&mut r)?.to_vec();
        let secret = tpm2b(&mut r)?.to_vec();
        r.finish()?;
        Ok(Self { id_object, secret })
    }
}

/// The two credentials of a TPM enrollment (N43): one made for the AK's
/// name and one for the identity key's, both under the EK. Recovering both
/// proves the two keys live in the TPM holding that EK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialPair {
    /// For the AK.
    pub ak: CredentialBlob,
    /// For the identity key.
    pub ident: CredentialBlob,
}

impl CredentialPair {
    /// Appends the AK's blob, then the identity key's.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`].
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.ak.encode(out)?;
        self.ident.encode(out)
    }

    /// Decodes two blobs; strict.
    ///
    /// # Errors
    ///
    /// [`ProtoError`].
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(buf);
        let mut blob = || -> Result<CredentialBlob, ProtoError> {
            Ok(CredentialBlob {
                id_object: tpm2b(&mut r)?.to_vec(),
                secret: tpm2b(&mut r)?.to_vec(),
            })
        };
        let (ak, ident) = (blob()?, blob()?);
        r.finish()?;
        Ok(Self { ak, ident })
    }
}

/// Reads `u16`-length-prefixed fields with per-field limits.
fn read_fields<const N: usize>(buf: &[u8], max: [usize; N]) -> Result<[Vec<u8>; N], ProtoError> {
    let mut r = Reader::new(buf);
    let mut out: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
    for (slot, m) in out.iter_mut().zip(max) {
        let len = usize::from(r.u16()?);
        if len > m {
            return Err(ProtoError::TooLarge);
        }
        *slot = r.take(len)?.to_vec();
    }
    r.finish()?;
    Ok(out)
}

fn write_fields(out: &mut Vec<u8>, fields: &[(&[u8], usize)]) -> Result<(), ProtoError> {
    for (f, m) in fields {
        if f.len() > *m {
            return Err(ProtoError::TooLarge);
        }
        let len = u16::try_from(f.len()).map_err(|_| ProtoError::TooLarge)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
    Ok(())
}

/// Largest DER ECDSA signature by the identity key.
const MAX_IDENT_SIG: usize = 72;
/// Largest `TPMS_ATTEST` or `TPMT_PUBLIC` accepted.
const MAX_STRUCT: usize = 1024;
/// Largest `TPMT_SIGNATURE` accepted: RSASSA with a 2048-bit key is 262
/// bytes (N42), ECDSA P-256 at most 72.
const MAX_SIG: usize = 262;
/// Largest EK certificate accepted.
pub const MAX_EK_CERT: usize = 4096;

/// The `quote` field of a TPM `ATTEST_RESPONSE` (docs/m3-plan.md, "Evidence
/// on the wire").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TpmEvidence {
    /// The identity key's DER signature over the attestation transcript.
    pub ident_sig: Vec<u8>,
    /// The quote's `TPMS_ATTEST`.
    pub quote_attest: Vec<u8>,
    /// The quote's `TPMT_SIGNATURE` by the AK.
    pub quote_sig: Vec<u8>,
}

impl TpmEvidence {
    /// Encodes the three fields.
    ///
    /// # Errors
    /// [`ProtoError::TooLarge`].
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::new();
        write_fields(
            &mut out,
            &[
                (&self.ident_sig, MAX_IDENT_SIG),
                (&self.quote_attest, MAX_STRUCT),
                (&self.quote_sig, MAX_SIG),
            ],
        )?;
        Ok(out)
    }

    /// Decodes; strict.
    ///
    /// # Errors
    /// [`ProtoError`].
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let [ident_sig, quote_attest, quote_sig] =
            read_fields(buf, [MAX_IDENT_SIG, MAX_STRUCT, MAX_SIG])?;
        Ok(Self {
            ident_sig,
            quote_attest,
            quote_sig,
        })
    }
}

/// What a TPM host appends to its first-enrollment evidence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TpmEnrollment {
    /// EK `TPMT_PUBLIC`.
    pub ek_public: Vec<u8>,
    /// AK `TPMT_PUBLIC`.
    pub ak_public: Vec<u8>,
    /// Identity key `TPMT_PUBLIC`.
    pub ident_public: Vec<u8>,
    /// EK certificate (DER), or empty.
    pub ek_cert: Vec<u8>,
}

impl TpmEnrollment {
    /// Encodes the four fields.
    ///
    /// # Errors
    /// [`ProtoError::TooLarge`].
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::new();
        write_fields(
            &mut out,
            &[
                (&self.ek_public, MAX_STRUCT),
                (&self.ak_public, MAX_STRUCT),
                (&self.ident_public, MAX_STRUCT),
                (&self.ek_cert, MAX_EK_CERT),
            ],
        )?;
        Ok(out)
    }

    /// Decodes; strict.
    ///
    /// # Errors
    /// [`ProtoError`].
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let [ek_public, ak_public, ident_public, ek_cert] =
            read_fields(buf, [MAX_STRUCT, MAX_STRUCT, MAX_STRUCT, MAX_EK_CERT])?;
        Ok(Self {
            ek_public,
            ak_public,
            ident_public,
            ek_cert,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Recorded from swtpm 0.7.1 on 2026-12-09 (tpm2-tools 5.7):
    // tpm2_createak -G ecc -g sha256 -s ecdsa, then
    // tpm2_quote -l sha256:0,2,4,7,8,9 -q "0123456789abcdef" x2.
    const AK_PUB: &[u8] = include_bytes!("../tests/fixtures/tpm/ak.pub");
    const AK_NAME: &[u8] = include_bytes!("../tests/fixtures/tpm/ak.name");
    const QUOTE_MSG: &[u8] = include_bytes!("../tests/fixtures/tpm/quote.msg");
    const QUOTE_SIG: &[u8] = include_bytes!("../tests/fixtures/tpm/quote.sig");
    const EK_RSA_PUB: &[u8] = include_bytes!("../tests/fixtures/tpm/ek_rsa_pub.tss");
    const NONCE: &[u8] = include_bytes!("../tests/fixtures/tpm/nonce.bin");

    #[test]
    fn ak_public_parses() {
        let (p, inner) = Public::decode_tpm2b(AK_PUB).unwrap();
        assert!(p.is_tpm_resident());
        assert_ne!(p.attributes & ATTR_RESTRICTED, 0);
        assert!(matches!(p.key, PublicKey::SigningP256 { .. }));
        assert_eq!(inner.len() + 2, AK_PUB.len());
        assert_eq!(&AK_NAME[..2], &ALG_SHA256.to_be_bytes());
    }

    #[test]
    fn rsa_ek_parses() {
        let (p, _) = Public::decode_tpm2b(EK_RSA_PUB).unwrap();
        assert!(p.is_tpm_resident());
        assert_eq!(p.auth_policy.len(), 32);
        assert!(matches!(p.key, PublicKey::Ek(EkKey::Rsa2048 { .. })));
    }

    #[test]
    fn quote_parses() {
        let a = Attest::decode(QUOTE_MSG).unwrap();
        assert_eq!(a.extra_data, NONCE);
        let want = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 7) | (1 << 8) | (1 << 9);
        match a.attested {
            Attested::Quote { pcrs, .. } => assert_eq!(pcrs, want),
            Attested::Certify { .. } => panic!("not a quote"),
        }
        EcdsaSignature::decode(QUOTE_SIG).unwrap();
    }

    #[test]
    fn truncation_and_trailing_bytes_refused() {
        for n in 0..QUOTE_MSG.len() {
            assert!(Attest::decode(&QUOTE_MSG[..n]).is_err(), "prefix {n}");
        }
        let mut long = QUOTE_MSG.to_vec();
        long.push(0);
        assert_eq!(Attest::decode(&long), Err(ProtoError::TrailingBytes));
        for n in 0..AK_PUB.len() {
            assert!(Public::decode_tpm2b(&AK_PUB[..n]).is_err(), "prefix {n}");
        }
    }

    #[test]
    fn wrong_magic_and_type_refused() {
        let mut m = QUOTE_MSG.to_vec();
        m[0] ^= 1;
        assert!(Attest::decode(&m).is_err());
        let mut m = QUOTE_MSG.to_vec();
        m[5] = 0x14; // TPM_ST_ATTEST_TIME
        assert!(Attest::decode(&m).is_err());
    }

    #[test]
    fn signing_key_without_sign_attribute_refused() {
        let mut m = AK_PUB.to_vec();
        // objectAttributes is at offset 2 (size) + 2 (type) + 2 (nameAlg).
        m[7] &= !0x04; // clear bit 18 (sign)
        assert!(Public::decode_tpm2b(&m).is_err());
    }

    /// Public areas the Windows PCP made on the host (2026-12-10, public
    /// data): a P-256 identity key with a NULL scheme, and the start of an
    /// RSA AK with RSASSA/SHA-256 (N42).
    const PCP_IDENT: &str = concat!(
        "0023000b0004047200209dffcbf36c383ae699fb9868dc6dcb89d7153884be2803922c124158bfad22ae0",
        "0100010000300100020b091463b94d4d7b758b22bf62f3db44a4e0c56d789546e0055762ab0338a6aa700",
        "208f26bcf1c961b2a03a510d08a60aea29470bbc7044d06543c63efe1949e6f5a5",
    );
    const PCP_RSA_AK_HEAD: &str = concat!(
        "0001000b0005047200209dffcbf36c383ae699fb9868dc6dcb89d7153884be2803922c124158bfad22ae",
        "00100014000b080000000000",
    );

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn pcp_identity_key_with_null_scheme_parses() {
        let p = Public::decode(&unhex(PCP_IDENT)).unwrap();
        assert!(p.is_tpm_resident());
        assert_eq!(p.attributes & ATTR_RESTRICTED, 0);
        assert!(matches!(p.key, PublicKey::SigningP256 { .. }));
        // Restricted with a NULL scheme: refused.
        let mut m = unhex(PCP_IDENT);
        m[5] |= 0x01; // bit 16 (restricted)
        assert!(Public::decode(&m).is_err());
    }

    #[test]
    fn pcp_rsa_ak_parses() {
        let mut m = unhex(PCP_RSA_AK_HEAD);
        m.extend([0x01, 0x00, 0xc5]);
        m.extend([0x11; 255]);
        let p = Public::decode(&m).unwrap();
        assert!(p.is_tpm_resident());
        match &p.key {
            PublicKey::SigningRsa2048 { modulus } => assert_eq!(modulus.len(), 256),
            k => panic!("{k:?}"),
        }
        // Not restricted, or SHA-1: refused.
        let mut u = m.clone();
        u[5] &= !0x01;
        assert!(Public::decode(&u).is_err());
        let mut sha1 = m.clone();
        sha1[47] = 0x04; // scheme hash: SHA-1
        assert!(Public::decode(&sha1).is_err());
        // An RSASSA signature of the right length decodes; short does not.
        let mut s = vec![0x00, 0x14, 0x00, 0x0b, 0x01, 0x00];
        s.extend([7u8; 256]);
        assert!(matches!(
            TpmSignature::decode(&s),
            Ok(TpmSignature::RsaSsa(_))
        ));
        s.pop();
        assert!(TpmSignature::decode(&s).is_err());
        assert!(matches!(
            TpmSignature::decode(QUOTE_SIG),
            Ok(TpmSignature::Ecdsa(_))
        ));
    }

    #[test]
    fn zero_signature_refused() {
        let mut s = vec![0x00, 0x18, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x01];
        assert!(EcdsaSignature::decode(&s).is_err());
        s[6] = 1;
        assert!(EcdsaSignature::decode(&s).is_ok());
    }

    #[test]
    fn evidence_containers_round_trip() {
        let e = TpmEvidence {
            ident_sig: vec![1; 70],
            quote_attest: QUOTE_MSG.to_vec(),
            quote_sig: QUOTE_SIG.to_vec(),
        };
        let enc = e.encode().unwrap();
        assert_eq!(TpmEvidence::decode(&enc).unwrap(), e);
        for n in 0..enc.len() {
            assert!(TpmEvidence::decode(&enc[..n]).is_err(), "prefix {n}");
        }
        let t = TpmEnrollment {
            ek_public: EK_RSA_PUB[2..].to_vec(),
            ak_public: AK_PUB[2..].to_vec(),
            ident_public: AK_PUB[2..].to_vec(),
            ek_cert: vec![],
        };
        let enc = t.encode().unwrap();
        assert_eq!(TpmEnrollment::decode(&enc).unwrap(), t);
        let mut long = enc;
        long.push(0);
        assert!(TpmEnrollment::decode(&long).is_err());
        let too_big = TpmEvidence {
            ident_sig: vec![0; 73],
            ..TpmEvidence::default()
        };
        assert!(too_big.encode().is_err());
    }

    #[test]
    fn credential_blob_round_trips() {
        let b = CredentialBlob {
            id_object: vec![1; 50],
            secret: vec![2; 256],
        };
        let mut out = Vec::new();
        b.encode(&mut out).unwrap();
        assert_eq!(CredentialBlob::decode(&out).unwrap(), b);
    }

    #[test]
    fn credential_pair_round_trips_strictly() {
        let blob = |f: u8| CredentialBlob {
            id_object: vec![f; 70],
            secret: vec![f; 256],
        };
        let p = CredentialPair {
            ak: blob(1),
            ident: blob(2),
        };
        let mut out = Vec::new();
        p.encode(&mut out).unwrap();
        assert!(out.len() <= crate::vault::MAX_CREDENTIAL_BLOB);
        assert_eq!(CredentialPair::decode(&out).unwrap(), p);
        for n in 0..out.len() {
            assert!(CredentialPair::decode(&out[..n]).is_err(), "prefix {n}");
        }
        out.push(0);
        assert!(CredentialPair::decode(&out).is_err());
    }
}
