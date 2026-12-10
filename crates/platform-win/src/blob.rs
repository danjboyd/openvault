//! Byte layouts the Platform Crypto Provider hands back, parsed without
//! any Windows API so they are unit-tested on every platform.
//!
//! Two kinds, kept apart on purpose:
//!
//! * **Documented in the Windows SDK** (`bcrypt.h`): `BCRYPT_RSAKEY_BLOB`,
//!   `BCRYPT_ECCKEY_BLOB` and the IEEE P1363 `r || s` signature form. These
//!   are certain.
//! * **Documented only in Microsoft's PCP toolkit** (`TpmAtt.h`, `Tpm20.h`
//!   in the "TPM Platform Crypto-Provider Toolkit"): the opaque key blob,
//!   the platform and key attestation claims, and the activation blob.
//!   Written from that documentation and **not yet checked against a real
//!   Windows host** (docs/m5-plan.md, W2). Each parser checks lengths and
//!   magic numbers and fails with [`Error::Format`] on anything else, so a
//!   wrong guess is a refused enrollment, never a weaker check: the vault
//!   verifies every signature and structure itself.

use platform_tpm::{Error, Result, Signed};

/// Read a little-endian `u32` at `off`.
fn le32(b: &[u8], off: usize) -> Result<u32> {
    let end = off.checked_add(4).ok_or(Error::Format)?;
    let s = b.get(off..end).ok_or(Error::Format)?;
    let mut a = [0u8; 4];
    a.copy_from_slice(s);
    Ok(u32::from_le_bytes(a))
}

fn usize32(v: u32) -> Result<usize> {
    usize::try_from(v).map_err(|_| Error::Format)
}

/// Split `b` after a header of `header` bytes into consecutive parts of the
/// given sizes; the parts must use up `b` exactly.
fn split_parts<const N: usize>(b: &[u8], header: usize, sizes: [u32; N]) -> Result<[&[u8]; N]> {
    let mut rest = b.get(header..).ok_or(Error::Format)?;
    let mut out: [&[u8]; N] = [&[]; N];
    for (slot, size) in out.iter_mut().zip(sizes) {
        let (part, tail) = rest.split_at_checked(usize32(size)?).ok_or(Error::Format)?;
        *slot = part;
        rest = tail;
    }
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(Error::Format)
    }
}

// ---------------------------------------------------------------- bcrypt.h

/// `BCRYPT_RSAPUBLIC_MAGIC` ("RSA1").
pub const RSAPUBLIC_MAGIC: u32 = 0x3141_5352;
/// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` ("ECS1").
pub const ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;

/// An RSA public key from a `BCRYPT_RSAPUBLIC_BLOB`: header (magic,
/// `BitLength`, `cbPublicExp`, `cbModulus`, `cbPrime1`, `cbPrime2`), then
/// the exponent and the modulus, both big-endian.
///
/// Returns `(exponent, modulus)`.
///
/// # Errors
/// [`Error::Format`].
pub fn rsa_public(b: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if le32(b, 0)? != RSAPUBLIC_MAGIC {
        return Err(Error::Format);
    }
    let bits = le32(b, 4)?;
    let (cb_exp, cb_mod) = (le32(b, 8)?, le32(b, 12)?);
    // A public blob carries no primes.
    if le32(b, 16)? != 0 || le32(b, 20)? != 0 {
        return Err(Error::Format);
    }
    if cb_exp == 0 || cb_exp > 8 || u64::from(cb_mod) * 8 != u64::from(bits) {
        return Err(Error::Format);
    }
    let [exp, modulus] = split_parts(b, 24, [cb_exp, cb_mod])?;
    Ok((exp.to_vec(), modulus.to_vec()))
}

/// The SEC1 uncompressed point (`04 || X || Y`) from a P-256
/// `BCRYPT_ECCPUBLIC_BLOB`: magic, `cbKey` (32), then X and Y.
///
/// # Errors
/// [`Error::Format`].
pub fn ecc_p256_public(b: &[u8]) -> Result<[u8; 65]> {
    if le32(b, 0)? != ECDSA_PUBLIC_P256_MAGIC || le32(b, 4)? != 32 {
        return Err(Error::Format);
    }
    let [x, y] = split_parts(b, 8, [32, 32])?;
    let mut out = [0u8; 65];
    out[0] = 4;
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    Ok(out)
}

/// Split a P-256 signature in IEEE P1363 form (`r || s`, 32 bytes each,
/// what `NCryptSignHash` returns for ECDSA) into `(r, s)`.
///
/// # Errors
/// [`Error::Format`] unless it is exactly 64 bytes.
pub fn p1363_p256(sig: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    let (r, s) = sig.split_first_chunk::<32>().ok_or(Error::Format)?;
    let s: &[u8; 32] = s.try_into().map_err(|_| Error::Format)?;
    Ok((*r, *s))
}

// -------------------------------------------------- TCG EK profile template

/// The TCG default EK template L-1 policy: `PolicySecret(TPM_RH_ENDORSEMENT)`.
const EK_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];
/// fixedTPM | fixedParent | sensitiveDataOrigin | adminWithPolicy |
/// restricted | decrypt.
const EK_ATTRIBUTES: u32 = 0x0003_00b2;

/// The `TPMT_PUBLIC` of the TCG default RSA 2048 EK (EK Credential Profile,
/// template L-1) with `modulus` as its unique field. The PCP gives the EK
/// only as a `BCRYPT_RSAPUBLIC_BLOB`; the vault needs the public area to
/// compute the EK's name for credential activation. If this TPM's EK was
/// not made from the default template, activation fails: closed, and
/// visible on the Windows host (W2).
///
/// # Errors
/// [`Error::Format`] unless the modulus is 256 bytes with the top bit set
/// and the exponent is 65537.
pub fn ek_rsa_template(exponent: &[u8], modulus: &[u8]) -> Result<Vec<u8>> {
    let e = exponent
        .iter()
        .skip_while(|&&b| b == 0)
        .copied()
        .collect::<Vec<_>>();
    if e != [1, 0, 1] || modulus.len() != 256 || modulus.first().is_none_or(|b| b & 0x80 == 0) {
        return Err(Error::Format);
    }
    let mut t = Vec::with_capacity(320);
    t.extend_from_slice(&0x0001u16.to_be_bytes()); // TPM_ALG_RSA
    t.extend_from_slice(&0x000bu16.to_be_bytes()); // nameAlg SHA-256
    t.extend_from_slice(&EK_ATTRIBUTES.to_be_bytes());
    t.extend_from_slice(&32u16.to_be_bytes());
    t.extend_from_slice(&EK_POLICY);
    t.extend_from_slice(&0x0006u16.to_be_bytes()); // AES
    t.extend_from_slice(&128u16.to_be_bytes());
    t.extend_from_slice(&0x0043u16.to_be_bytes()); // CFB
    t.extend_from_slice(&0x0010u16.to_be_bytes()); // scheme NULL
    t.extend_from_slice(&2048u16.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes()); // exponent: default (65537)
    t.extend_from_slice(&256u16.to_be_bytes());
    t.extend_from_slice(modulus);
    Ok(t)
}

// --------------------------------------------------------- PCP toolkit (unverified)

/// `BCRYPT_PCP_KEY_MAGIC`: the toolkit's character constant 'MPCP', so
/// the bytes `PCPM` little-endian (checked against the PCP on the Windows
/// host; the first draft had it byte-swapped).
pub const PCP_KEY_MAGIC: u32 = 0x4d50_4350;
/// `PCPTYPE_TPM20` / `TPM_VERSION_20`, PCP toolkit.
pub const PCP_TPM20: u32 = 2;
/// The platform claim's magic: the bytes `ALPT` (seen on the Windows
/// host; the PCP toolkit's 'SDAP' blob is a different, toolkit-made one).
pub const PLATFORM_CLAIM_MAGIC: u32 = 0x5450_4c41;
/// `TPM_ALG_SHA256`: the PCR bank the platform claim reports.
const ALG_SHA256: u32 = 0x000b;
/// A SHA-256 PCR bank: 24 values of 32 bytes.
const PCR_BANK_LEN: u32 = 24 * 32;
/// `PCP_KEY_ATTESTATION_MAGIC` ('SDAK'), PCP toolkit.
pub const KEY_ATTESTATION_MAGIC: u32 = 0x5344_414b;

/// Strip a `TPM2B` size prefix if `b` is exactly one `TPM2B`.
fn strip_tpm2b(b: &[u8]) -> &[u8] {
    match b.split_first_chunk::<2>() {
        Some((len, rest)) if usize::from(u16::from_be_bytes(*len)) == rest.len() => rest,
        _ => b,
    }
}

/// The `TPMT_PUBLIC` inside a PCP opaque key blob (`BCRYPT_OPAQUE_KEY_BLOB`
/// export of a PCP key; `PCP_KEY_BLOB_WIN8`): magic, `cbHeader`, `pcpType`,
/// `flags`, `cbPublic`, `cbPrivate`, …, then the parts after `cbHeader`
/// bytes, the public area first.
///
/// # Errors
/// [`Error::Format`].
pub fn pcp_key_public(b: &[u8]) -> Result<Vec<u8>> {
    if le32(b, 0)? != PCP_KEY_MAGIC || le32(b, 8)? != PCP_TPM20 {
        return Err(Error::Format);
    }
    let header = usize32(le32(b, 4)?)?;
    if header < 24 {
        return Err(Error::Format);
    }
    let (cb_public, cb_private) = (usize32(le32(b, 16)?)?, usize32(le32(b, 20)?)?);
    let start = header;
    let end = start.checked_add(cb_public).ok_or(Error::Format)?;
    if end.checked_add(cb_private).is_none_or(|e| e > b.len()) || cb_public < 2 {
        return Err(Error::Format);
    }
    Ok(strip_tpm2b(b.get(start..end).ok_or(Error::Format)?).to_vec())
}

/// What `NCryptCreateClaim(NCRYPT_CLAIM_PLATFORM)` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformClaim {
    /// The quote: `TPMS_ATTEST` and the AK's `TPMT_SIGNATURE`.
    pub quote: Signed,
    /// The PCR values the PCP read alongside (informational: the vault
    /// trusts only the quoted digest).
    pub pcr_values: Vec<u8>,
    /// The current boot's TCG event log (from TBS: the claim has none).
    pub log: Vec<u8>,
}

/// Parse `NCryptCreateClaim(NCRYPT_CLAIM_PLATFORM)`'s output, as the PCP
/// returns it (checked on the Windows host, 2026-12-10): a 24-byte header
/// of little-endian u32s (magic `ALPT`, a field seen as 0 and not relied
/// on, the PCR bank's hash algorithm, `cbSignature`, `cbQuote`,
/// `cbPcrValues`), then the AK's `TPMT_SIGNATURE`, the bare `TPMS_ATTEST`
/// and the bank's PCR values. Only a SHA-256 bank is accepted. The claim
/// carries no event log: `log` is left empty for the caller to fill.
///
/// # Errors
/// [`Error::Format`].
pub fn platform_claim(b: &[u8]) -> Result<PlatformClaim> {
    if le32(b, 0)? != PLATFORM_CLAIM_MAGIC || le32(b, 8)? != ALG_SHA256 {
        return Err(Error::Format);
    }
    let sizes = [le32(b, 12)?, le32(b, 16)?, le32(b, 20)?];
    if sizes[2] != PCR_BANK_LEN {
        return Err(Error::Format);
    }
    let [sig, quote, pcrs] = split_parts(b, 24, sizes)?;
    if quote.is_empty() || sig.is_empty() {
        return Err(Error::Format);
    }
    Ok(PlatformClaim {
        quote: Signed {
            attest: quote.to_vec(),
            signature: sig.to_vec(),
        },
        pcr_values: pcrs.to_vec(),
        log: Vec::new(),
    })
}

/// Parse a key attestation claim (`PCP_KEY_ATTESTATION_BLOB`, from
/// `NCryptCreateClaim(NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT)`): magic,
/// platform, `HeaderSize`, `cbKeyAttest`, `cbSignature`, `cbKeyBlob`, then
/// the parts. Returns the certify `TPMS_ATTEST` and the AK's signature.
///
/// # Errors
/// [`Error::Format`].
pub fn key_claim(b: &[u8]) -> Result<Signed> {
    if le32(b, 0)? != KEY_ATTESTATION_MAGIC || le32(b, 4)? != PCP_TPM20 {
        return Err(Error::Format);
    }
    let header = usize32(le32(b, 8)?)?;
    if header < 24 {
        return Err(Error::Format);
    }
    let sizes = [le32(b, 12)?, le32(b, 16)?, le32(b, 20)?];
    let [attest, sig, _key] = split_parts(b, header, sizes)?;
    if attest.is_empty() || sig.is_empty() {
        return Err(Error::Format);
    }
    Ok(Signed {
        attest: strip_tpm2b(attest).to_vec(),
        signature: sig.to_vec(),
    })
}

/// The activation blob the PCP takes in `NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY`
/// on a TPM 2.0: `TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET`, from the
/// buffer contents [`crypto::tpm::make_credential`] produces.
///
/// # Errors
/// [`Error::InvalidInput`] if a part is over 64 KiB or empty.
pub fn activation_blob(id_object: &[u8], secret: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(
        id_object
            .len()
            .saturating_add(secret.len())
            .saturating_add(4),
    );
    for part in [id_object, secret] {
        let len = u16::try_from(part.len()).map_err(|_| Error::InvalidInput)?;
        if len == 0 {
            return Err(Error::InvalidInput);
        }
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    #[test]
    fn rsa_public_blob() {
        let mut modulus = vec![0x55u8; 256];
        modulus[0] = 0xc1;
        let mut b = le(&[RSAPUBLIC_MAGIC, 2048, 3, 256, 0, 0]);
        b.extend_from_slice(&[1, 0, 1]);
        b.extend_from_slice(&modulus);
        let (e, m) = rsa_public(&b).unwrap();
        assert_eq!(e, [1, 0, 1]);
        assert_eq!(m, modulus);
        for n in 0..b.len() {
            assert_eq!(rsa_public(&b[..n]), Err(Error::Format), "prefix {n}");
        }
        let mut long = b.clone();
        long.push(0);
        assert_eq!(rsa_public(&long), Err(Error::Format));
        let mut primes = b.clone();
        primes[16] = 1;
        assert_eq!(rsa_public(&primes), Err(Error::Format));
        let mut bits = b;
        bits[4] = 1;
        assert_eq!(rsa_public(&bits), Err(Error::Format));
    }

    #[test]
    fn ecc_public_blob() {
        let mut b = le(&[ECDSA_PUBLIC_P256_MAGIC, 32]);
        b.extend((0u8..64).collect::<Vec<_>>());
        let p = ecc_p256_public(&b).unwrap();
        assert_eq!(p[0], 4);
        assert_eq!(&p[1..], &b[8..]);
        assert_eq!(ecc_p256_public(&b[..71]), Err(Error::Format));
        let mut wrong = b.clone();
        wrong[0] ^= 1;
        assert_eq!(ecc_p256_public(&wrong), Err(Error::Format));
        let mut extra = b;
        extra.push(0);
        assert_eq!(ecc_p256_public(&extra), Err(Error::Format));
    }

    #[test]
    fn p1363_split() {
        let sig: Vec<u8> = (0u8..64).collect();
        let (r, s) = p1363_p256(&sig).unwrap();
        assert_eq!(&r[..], &sig[..32]);
        assert_eq!(&s[..], &sig[32..]);
        assert_eq!(p1363_p256(&sig[..63]), Err(Error::Format));
        assert_eq!(
            p1363_p256(&[sig.clone(), vec![0]].concat()),
            Err(Error::Format)
        );
        // A DER signature is not P1363.
        assert_eq!(p1363_p256(&[0x30; 70]), Err(Error::Format));
    }

    #[test]
    fn ek_template_is_the_tcg_default_and_decodes() {
        let mut m = vec![0x11u8; 256];
        m[0] = 0x80;
        let t = ek_rsa_template(&[1, 0, 1], &m).unwrap();
        let p = proto::tpm::Public::decode(&t).unwrap();
        assert!(p.is_tpm_resident());
        assert_eq!(t.len(), 2 + 2 + 4 + 2 + 32 + 6 + 2 + 2 + 4 + 2 + 256);
        // Leading zeros in the exponent are fine; other exponents are not.
        assert!(ek_rsa_template(&[0, 0, 1, 0, 1], &m).is_ok());
        assert_eq!(ek_rsa_template(&[3], &m), Err(Error::Format));
        assert_eq!(ek_rsa_template(&[1, 0, 1], &m[1..]), Err(Error::Format));
        m[0] = 0x7f;
        assert_eq!(ek_rsa_template(&[1, 0, 1], &m), Err(Error::Format));
    }

    #[test]
    fn opaque_key_blob() {
        let public = [0x00u8, 0x23, 0x00, 0x0b, 9, 9];
        let wrapped: Vec<u8> = [&[0u8, 6][..], &public].concat();
        let private = [7u8; 10];
        let mut b = le(&[PCP_KEY_MAGIC, 32, PCP_TPM20, 0, 8, 10, 0, 0]);
        b.extend_from_slice(&wrapped);
        b.extend_from_slice(&private);
        assert_eq!(pcp_key_public(&b).unwrap(), public);
        // A longer header from a newer PCP is skipped by cbHeader.
        let mut v2 = le(&[PCP_KEY_MAGIC, 40, PCP_TPM20, 0, 8, 10, 0, 0, 0, 0]);
        v2.extend_from_slice(&wrapped);
        v2.extend_from_slice(&private);
        assert_eq!(pcp_key_public(&v2).unwrap(), public);
        assert_eq!(pcp_key_public(&b[..b.len() - 1]), Err(Error::Format));
        let mut tpm12 = b.clone();
        tpm12[8] = 1;
        assert_eq!(pcp_key_public(&tpm12), Err(Error::Format));
        let mut magic = b;
        magic[0] ^= 1;
        assert_eq!(pcp_key_public(&magic), Err(Error::Format));
    }

    #[test]
    fn platform_claim_blob() {
        // The header the host's PCP returned, with its real sizes.
        let (sig, quote, pcrs) = (vec![3u8; 262], vec![2u8; 145], vec![1u8; 768]);
        let mut b = le(&[PLATFORM_CLAIM_MAGIC, 0, 0x0b, 262, 145, 768]);
        assert_eq!(
            &b[..24],
            &[
                0x41, 0x4c, 0x50, 0x54, 0, 0, 0, 0, 0x0b, 0, 0, 0, 0x06, 0x01, 0, 0, 0x91, 0, 0, 0,
                0, 0x03, 0, 0
            ]
        );
        for p in [&sig, &quote, &pcrs] {
            b.extend_from_slice(p);
        }
        let c = platform_claim(&b).unwrap();
        assert_eq!(c.quote.attest, quote);
        assert_eq!(c.quote.signature, sig);
        assert_eq!(c.pcr_values, pcrs);
        assert!(c.log.is_empty());
        for n in 0..b.len() {
            assert_eq!(platform_claim(&b[..n]), Err(Error::Format), "prefix {n}");
        }
        let mut extended = b.clone();
        extended.push(0);
        assert_eq!(platform_claim(&extended), Err(Error::Format));
        let mut sha1_bank = b;
        sha1_bank[8] = 0x04;
        assert_eq!(platform_claim(&sha1_bank), Err(Error::Format));
    }

    #[test]
    fn key_claim_blob() {
        let mut b = le(&[KEY_ATTESTATION_MAGIC, PCP_TPM20, 24, 4, 3, 2]);
        b.extend_from_slice(&[0, 2, 0xaa, 0xbb, 5, 5, 5, 6, 6]);
        let s = key_claim(&b).unwrap();
        assert_eq!(s.attest, [0xaa, 0xbb]);
        assert_eq!(s.signature, [5, 5, 5]);
        for n in 0..b.len() {
            assert_eq!(key_claim(&b[..n]), Err(Error::Format), "prefix {n}");
        }
        let mut empty_sig = le(&[KEY_ATTESTATION_MAGIC, PCP_TPM20, 24, 1, 0, 0]);
        empty_sig.push(1);
        assert_eq!(key_claim(&empty_sig), Err(Error::Format));
    }

    #[test]
    fn activation_blob_layout() {
        let b = activation_blob(&[1, 2, 3], &[9; 4]).unwrap();
        assert_eq!(b, [0, 3, 1, 2, 3, 0, 4, 9, 9, 9, 9]);
        assert_eq!(activation_blob(&[], &[1]), Err(Error::InvalidInput));
        assert_eq!(
            activation_blob(&vec![0; 65_536], &[1]),
            Err(Error::InvalidInput)
        );
    }

    /// The first 64 bytes of a P-256 key's opaque export, from the PCP on
    /// the Windows host (public header; the private part follows later).
    #[test]
    fn real_pcp_key_header_parses() {
        let h = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let header = h(concat!(
            "5043504d380000000200000002000000780000008000000000000000",
            "00000000b00000000000000000000000000000000000000000000000",
        ));
        assert_eq!(le32(&header, 0).unwrap(), PCP_KEY_MAGIC);
        assert_eq!(le32(&header, 8).unwrap(), PCP_TPM20);
        // Header, then a public area of 0x78 bytes and a private of 0x80.
        let mut b = header;
        let mut public = vec![0x00, 0x76];
        public.extend(std::iter::repeat_n(0xab, 0x76));
        b.extend(&public);
        b.extend(std::iter::repeat_n(0xcd, 0x80));
        assert_eq!(pcp_key_public(&b).unwrap(), vec![0xab; 0x76]);
    }
}
