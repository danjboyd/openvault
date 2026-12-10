//! TPM credential activation, the vault's half (spec § Enrollment flow,
//! step 4: "the vault runs credential activation (`MakeCredential` /
//! `ActivateCredential`) to prove the AK and identity key live in the TPM
//! holding that EK").
//!
//! [`make_credential`] is `TPM2_MakeCredential` done in software, as the
//! TPM 2.0 Library specification defines it (Part 1 § 24, "Credential
//! Protection"; Part 1 § 11.4.9 `KDFa` and § 11.4.10.3 `KDFe`; Part 4
//! `CryptSecretEncrypt`). Nothing here is a new construction: it is the
//! published one, for the two EK templates the vault accepts (TCG EK
//! Credential Profile, low range):
//!
//! * RSA 2048: the seed is encrypted with RSA-OAEP-SHA256, label
//!   `"IDENTITY\0"`.
//! * ECC P-256: an ephemeral ECDH key; the seed is
//!   `KDFe(SHA-256, Z, "IDENTITY", ephemeral.x, ek.x, 256)`.
//!
//! Then, for both: `symKey = KDFa(SHA-256, seed, "STORAGE", name(AK),
//! empty, 128)`, `encIdentity = AES-128-CFB(symKey, IV = 0,
//! TPM2B(credential))`, `hmacKey = KDFa(SHA-256, seed, "INTEGRITY", empty,
//! empty, 256)` and `outerHMAC = HMAC-SHA256(hmacKey, encIdentity ||
//! name(AK))`.
//!
//! Only the TPM that holds the EK's private key can recover the seed, and
//! it releases the credential only for the object whose name was bound in
//! (the AK), so a correct answer proves both. `tpm2_makecredential
//! --tcti=none` computes the same thing, and the round-trip test against
//! swtpm is `tools/tpm-check/run.sh`.

use crate::{Error, Result, rng};
use aws_lc_rs::agreement::{self, ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey};
use aws_lc_rs::cipher::{AES_128, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey};
use zeroize::Zeroizing;

/// Largest credential: a `TPM2B_DIGEST` holding a SHA-256-sized value.
pub const MAX_CREDENTIAL: usize = 32;

/// An EK public key in one of the two accepted templates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EkPublic {
    /// RSA 2048, exponent 65537. Modulus big-endian, 256 bytes, top bit set.
    Rsa2048(Vec<u8>),
    /// ECC P-256 point, big-endian coordinates.
    EccP256 {
        /// X coordinate.
        x: [u8; 32],
        /// Y coordinate.
        y: [u8; 32],
    },
}

/// The vault's `MakeCredential` output, in the TPM's own encodings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    /// `TPM2B_ID_OBJECT` contents: `TPM2B_DIGEST(outerHMAC) ||
    /// encIdentity`.
    pub id_object: Vec<u8>,
    /// `TPM2B_ENCRYPTED_SECRET` contents: the OAEP ciphertext (RSA) or a
    /// `TPMS_ECC_POINT` (ECC).
    pub encrypted_secret: Vec<u8>,
}

/// `TPM2_MakeCredential` in software: wraps `credential` so that only the
/// TPM holding `ek` can recover it, and only for the object named `name`.
///
/// `name` is the AK's TPM name (`0x000b || SHA-256(TPMT_PUBLIC)`).
///
/// # Errors
/// [`Error::InvalidInput`] for an empty or oversize credential or name;
/// [`Error::InvalidKey`] if the EK is not a usable key; [`Error::Library`]
/// on a library failure.
pub fn make_credential(ek: &EkPublic, name: &[u8], credential: &[u8]) -> Result<Credential> {
    if credential.is_empty() || credential.len() > MAX_CREDENTIAL {
        return Err(Error::InvalidInput);
    }
    if name.len() != 34 || !name.starts_with(&[0x00, 0x0b]) {
        return Err(Error::InvalidInput);
    }
    let (seed, encrypted_secret) = match ek {
        EkPublic::Rsa2048(modulus) => rsa_seed(modulus)?,
        EkPublic::EccP256 { x, y } => ecc_seed(x, y)?,
    };
    let (id_object, _) = wrap(&seed, name, credential)?;
    Ok(Credential {
        id_object,
        encrypted_secret,
    })
}

/// The steps after the seed, split out for tests. Returns the ID object and
/// the symmetric key (for the known-answer check).
fn wrap(seed: &[u8; 32], name: &[u8], credential: &[u8]) -> Result<(Vec<u8>, [u8; 16])> {
    let sym = kdfa(seed, b"STORAGE", name, &[], 128)?;
    let sym_key: [u8; 16] = sym
        .get(..16)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Library)?;

    // encIdentity = CFB(TPM2B_DIGEST(credential)), IV all zero: the key is
    // single-use, derived from a fresh seed (Part 1 § 24.4).
    let len = u16::try_from(credential.len()).map_err(|_| Error::InvalidInput)?;
    let mut enc = Vec::with_capacity(credential.len().saturating_add(2));
    enc.extend_from_slice(&len.to_be_bytes());
    enc.extend_from_slice(credential);
    let key = UnboundCipherKey::new(&AES_128, &sym_key).map_err(|_| Error::Library)?;
    let cfb = EncryptingKey::cfb128(key).map_err(|_| Error::Library)?;
    cfb.less_safe_encrypt(&mut enc, EncryptionContext::Iv128([0u8; 16].into()))
        .map_err(|_| Error::Library)?;

    let hk = kdfa(seed, b"INTEGRITY", &[], &[], 256)?;
    let hkey = hmac::Key::new(hmac::HMAC_SHA256, &hk);
    let mut ctx = hmac::Context::with_key(&hkey);
    ctx.update(&enc);
    ctx.update(name);
    let tag = ctx.sign();

    let mut id = Vec::with_capacity(enc.len().saturating_add(34));
    id.extend_from_slice(&32u16.to_be_bytes());
    id.extend_from_slice(tag.as_ref());
    id.extend_from_slice(&enc);
    Ok((id, sym_key))
}

/// The X.509 `SubjectPublicKeyInfo` DER of an EK, for comparing with the
/// key in its EK certificate.
///
/// # Errors
/// [`Error::InvalidKey`] for an RSA modulus that is not 2048 bits with the
/// top bit set.
pub fn ek_spki(ek: &EkPublic) -> Result<Vec<u8>> {
    match ek {
        EkPublic::Rsa2048(m) => rsa2048_spki(m),
        EkPublic::EccP256 { x, y } => {
            // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 },
            //            BIT STRING 04 || x || y }
            const HEAD: [u8; 27] = [
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
            ];
            let mut der = Vec::with_capacity(91);
            der.extend_from_slice(&HEAD);
            der.extend_from_slice(x);
            der.extend_from_slice(y);
            Ok(der)
        }
    }
}

/// A TPM object's name: `0x000b || SHA-256(TPMT_PUBLIC)` (SHA-256 name
/// algorithm, the only one the vault accepts).
#[must_use]
pub fn object_name(tpmt_public: &[u8]) -> [u8; 34] {
    let d = digest::digest(&SHA256, tpmt_public);
    let mut out = [0u8; 34];
    out[1] = 0x0b;
    if let Some(tail) = out.get_mut(2..) {
        tail.copy_from_slice(d.as_ref());
    }
    out
}

/// Verify a TPM-made ECDSA-P256-SHA256 signature (`r`, `s`) over the exact
/// `TPMS_ATTEST` bytes, under the AK's 65-byte uncompressed point.
///
/// # Errors
/// [`Error::InvalidKey`] for a malformed point; [`Error::Verify`].
pub fn verify_attest(ak_point: &[u8], attest: &[u8], r: &[u8; 32], s: &[u8; 32]) -> Result<()> {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey as Pk};
    if ak_point.len() != 65 || ak_point.first() != Some(&0x04) {
        return Err(Error::InvalidKey);
    }
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(r);
    sig[32..].copy_from_slice(s);
    Pk::new(&ECDSA_P256_SHA256_FIXED, ak_point)
        .verify(attest, &sig)
        .map_err(|_| Error::Verify)
}

/// Verify a TPM-made RSASSA-PKCS1-v1.5 SHA-256 signature over the exact
/// `TPMS_ATTEST` bytes, under an RSA 2048 AK's modulus (exponent 65537):
/// how the Windows PCP's AKs sign (N42).
///
/// # Errors
/// [`Error::InvalidKey`] for a modulus that isn't 2048 bits;
/// [`Error::Verify`].
pub fn verify_attest_rsa(modulus: &[u8], attest: &[u8], sig: &[u8]) -> Result<()> {
    use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
    if modulus.len() != 256 || modulus.first().is_none_or(|b| b & 0x80 == 0) {
        return Err(Error::InvalidKey);
    }
    RsaPublicKeyComponents {
        n: modulus,
        e: &[0x01, 0x00, 0x01][..],
    }
    .verify(&RSA_PKCS1_2048_8192_SHA256, attest, sig)
    .map_err(|_| Error::Verify)
}

/// `KDFa` with SHA-256 (Part 1 § 11.4.9.2): SP 800-108 counter-mode HMAC,
/// `HMAC(key, u32(i) || label || 0x00 || context_u || context_v ||
/// u32(bits))`.
fn kdfa(
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let want = usize::try_from(bits / 8).map_err(|_| Error::InvalidInput)?;
    if !bits.is_multiple_of(8) || want == 0 || want > 64 {
        return Err(Error::InvalidInput);
    }
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut out = Zeroizing::new(Vec::with_capacity(want.saturating_add(32)));
    let mut i: u32 = 1;
    while out.len() < want {
        let mut ctx = hmac::Context::with_key(&k);
        ctx.update(&i.to_be_bytes());
        ctx.update(label);
        ctx.update(&[0]);
        ctx.update(context_u);
        ctx.update(context_v);
        ctx.update(&bits.to_be_bytes());
        out.extend_from_slice(ctx.sign().as_ref());
        i = i.checked_add(1).ok_or(Error::Library)?;
    }
    out.truncate(want);
    Ok(out)
}

/// `KDFe` with SHA-256 for a 256-bit output (Part 1 § 11.4.10.3): one block,
/// `SHA-256(u32(1) || Z || label || 0x00 || party_u || party_v)`.
fn kdfe(z: &[u8], label: &[u8], party_u: &[u8], party_v: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut ctx = digest::Context::new(&SHA256);
    ctx.update(&1u32.to_be_bytes());
    ctx.update(z);
    ctx.update(label);
    ctx.update(&[0]);
    ctx.update(party_u);
    ctx.update(party_v);
    let d = ctx.finish();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(d.as_ref());
    out
}

/// `SubjectPublicKeyInfo` DER for RSA 2048 with exponent 65537, so the
/// library can load the EK. The modulus has its top bit set (checked), so
/// its INTEGER needs one leading zero and every length below is fixed.
fn rsa2048_spki(modulus: &[u8]) -> Result<Vec<u8>> {
    const HEAD: [u8; 33] = [
        0x30, 0x82, 0x01, 0x22, // SEQUENCE, 290 bytes
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
        0x00, // rsaEncryption, NULL
        0x03, 0x82, 0x01, 0x0f, 0x00, // BIT STRING, 271 bytes, 0 unused bits
        0x30, 0x82, 0x01, 0x0a, // SEQUENCE, 266 bytes
        0x02, 0x82, 0x01, 0x01, 0x00, // INTEGER, 257 bytes, leading zero
    ];
    const TAIL: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01]; // INTEGER 65537
    if modulus.len() != 256 || modulus.first().is_none_or(|b| b & 0x80 == 0) {
        return Err(Error::InvalidKey);
    }
    let mut der = Vec::with_capacity(HEAD.len().saturating_add(261));
    der.extend_from_slice(&HEAD);
    der.extend_from_slice(modulus);
    der.extend_from_slice(&TAIL);
    Ok(der)
}

fn rsa_seed(modulus: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    let der = rsa2048_spki(modulus)?;
    let pk = PublicEncryptingKey::from_der(&der).map_err(|_| Error::InvalidKey)?;
    let oaep = OaepPublicEncryptingKey::new(pk).map_err(|_| Error::InvalidKey)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    rng::fill(seed.as_mut());
    let mut out = vec![0u8; oaep.ciphertext_size()];
    let n = oaep
        .encrypt(
            &OAEP_SHA256_MGF1SHA256,
            seed.as_ref(),
            &mut out,
            Some(b"IDENTITY\0"),
        )
        .map_err(|_| Error::Library)?
        .len();
    out.truncate(n);
    Ok((seed, out))
}

fn ecc_seed(x: &[u8; 32], y: &[u8; 32]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    let mut ek = Vec::with_capacity(65);
    ek.push(0x04);
    ek.extend_from_slice(x);
    ek.extend_from_slice(y);
    let eph = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new())
        .map_err(|_| Error::Library)?;
    let q = eph.compute_public_key().map_err(|_| Error::Library)?;
    let (qx, qy) = match q.as_ref().split_first() {
        Some((0x04, xy)) if xy.len() == 64 => xy.split_at(32),
        _ => return Err(Error::Library),
    };
    // The library rejects points not on the curve.
    let seed = agreement::agree_ephemeral(
        eph,
        UnparsedPublicKey::new(&ECDH_P256, &ek),
        Error::InvalidKey,
        |z| Ok(kdfe(z, b"IDENTITY", qx, x)),
    )?;
    // TPMS_ECC_POINT: TPM2B x || TPM2B y.
    let mut point = Vec::with_capacity(68);
    for c in [qx, qy] {
        point.extend_from_slice(&32u16.to_be_bytes());
        point.extend_from_slice(c);
    }
    Ok((seed, point))
}

/// PCRs in a bank.
pub const PCR_COUNT: usize = 24;

/// The SHA-256 PCR bank a measured boot log describes: every PCR starts
/// at zero (PCR 0's last byte at `startup_locality`) and each event
/// `(pcr, digest)` extends `PCR = SHA-256(PCR || digest)` (Part 1 § 17.2).
/// Events naming a PCR of 24 or more are ignored (the log parser already
/// refuses them).
pub fn replay<'a>(
    startup_locality: u8,
    events: impl IntoIterator<Item = (u8, &'a [u8; 32])>,
) -> [[u8; 32]; PCR_COUNT] {
    let mut pcrs = [[0u8; 32]; PCR_COUNT];
    pcrs[0][31] = startup_locality;
    for (i, d) in events {
        let Some(pcr) = pcrs.get_mut(usize::from(i)) else {
            continue;
        };
        let mut ctx = digest::Context::new(&SHA256);
        ctx.update(pcr.as_slice());
        ctx.update(d);
        pcr.copy_from_slice(ctx.finish().as_ref());
    }
    pcrs
}

/// The quote's `pcrDigest` for the PCRs in `mask` (bit `i` = PCR `i`):
/// SHA-256 over their values in index order.
#[must_use]
pub fn pcr_digest(pcrs: &[[u8; 32]; PCR_COUNT], mask: u32) -> [u8; 32] {
    let mut ctx = digest::Context::new(&SHA256);
    for (i, v) in pcrs.iter().enumerate() {
        if u32::try_from(i).is_ok_and(|i| mask.checked_shr(i).is_some_and(|m| m & 1 == 1)) {
            ctx.update(v);
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn replay_and_digest() {
        let pcrs = replay(3, [(0, &[1; 32]), (7, &[2; 32]), (30, &[9; 32])]);
        let mut start0 = [0u8; 32];
        start0[31] = 3;
        let ext = |pcr: &[u8; 32], d: &[u8; 32]| {
            let mut c = digest::Context::new(&SHA256);
            c.update(pcr);
            c.update(d);
            <[u8; 32]>::try_from(c.finish().as_ref()).unwrap()
        };
        assert_eq!(pcrs[0], ext(&start0, &[1; 32]));
        assert_eq!(pcrs[7], ext(&[0; 32], &[2; 32]));
        assert_eq!(pcrs[4], [0; 32]);
        // PCRs 0 and 7, in index order.
        let mut c = digest::Context::new(&SHA256);
        c.update(&pcrs[0]);
        c.update(&pcrs[7]);
        let want = <[u8; 32]>::try_from(c.finish().as_ref()).unwrap();
        assert_eq!(pcr_digest(&pcrs, 1 | 1 << 7), want);
        assert_ne!(pcr_digest(&pcrs, 1 | 1 << 4 | 1 << 7), want);
    }

    use super::*;

    const NAME: [u8; 34] = {
        let mut n = [0x11u8; 34];
        n[0] = 0x00;
        n[1] = 0x0b;
        n
    };

    #[test]
    fn rsa_attest_signature_verifies() {
        use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
        use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair};
        let kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let pk: PublicKeyComponents<Vec<u8>> = kp.public_key().into();
        assert_eq!(pk.e, [1, 0, 1]);
        let msg = b"\xffTCG attest";
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), msg, &mut sig)
            .unwrap();
        verify_attest_rsa(&pk.n, msg, &sig).unwrap();
        assert_eq!(verify_attest_rsa(&pk.n, b"other", &sig), Err(Error::Verify));
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert_eq!(verify_attest_rsa(&pk.n, msg, &bad), Err(Error::Verify));
        assert_eq!(
            verify_attest_rsa(&pk.n[1..], msg, &sig),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn kdfa_matches_sp800_108_shape() {
        // Two blocks for 512 bits; the first 32 bytes equal the 256-bit
        // output only if bits were not mixed in, so they must differ.
        let a = kdfa(b"k", b"L", b"u", b"v", 256).unwrap();
        let b = kdfa(b"k", b"L", b"u", b"v", 512).unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 64);
        assert_ne!(&a[..], &b[..32]);
        // Same inputs, same output.
        assert_eq!(&a[..], &kdfa(b"k", b"L", b"u", b"v", 256).unwrap()[..]);
    }

    #[test]
    fn wrap_layout() {
        let seed = [7u8; 32];
        let (id, _) = wrap(&seed, &NAME, b"0123456789abcdef").unwrap();
        // TPM2B_DIGEST(32-byte HMAC) || encIdentity (2 + 16 bytes).
        assert_eq!(id.len(), 2 + 32 + 2 + 16);
        assert_eq!(&id[..2], &[0, 32]);
        // A different name changes the HMAC.
        let mut other = NAME;
        other[5] ^= 1;
        let (id2, _) = wrap(&seed, &other, b"0123456789abcdef").unwrap();
        assert_ne!(id[2..34], id2[2..34]);
    }

    #[test]
    fn inputs_checked() {
        let ek = EkPublic::Rsa2048(vec![0x80; 256]);
        assert_eq!(make_credential(&ek, &NAME, &[]), Err(Error::InvalidInput));
        assert_eq!(
            make_credential(&ek, &NAME, &[1; 33]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            make_credential(&ek, &NAME[..33], &[1; 16]),
            Err(Error::InvalidInput)
        );
        let small = EkPublic::Rsa2048(vec![0x7f; 256]);
        assert_eq!(
            make_credential(&small, &NAME, &[1; 16]),
            Err(Error::InvalidKey)
        );
    }

    /// Writes a credential file in tpm2-tools' format for the swtpm
    /// round trip (`tools/tpm-check/run.sh`). Inputs come from the
    /// environment: `TPM_EK_MODULUS` (raw 256 bytes) or `TPM_EK_XY` (raw
    /// 64 bytes), `TPM_AK_NAME`,
    /// `TPM_SECRET`, `TPM_OUT`.
    #[test]
    #[ignore = "run by tools/tpm-check/run.sh against swtpm"]
    fn write_credential_for_swtpm() {
        let read = |k: &str| std::fs::read(std::env::var(k).unwrap()).unwrap();
        let ek = if let Ok(p) = std::env::var("TPM_EK_XY") {
            let xy = std::fs::read(p).unwrap();
            EkPublic::EccP256 {
                x: xy[..32].try_into().unwrap(),
                y: xy[32..].try_into().unwrap(),
            }
        } else {
            EkPublic::Rsa2048(read("TPM_EK_MODULUS"))
        };
        let c = make_credential(&ek, &read("TPM_AK_NAME"), &read("TPM_SECRET")).unwrap();
        let mut out = vec![0xba, 0xdc, 0xc0, 0xde, 0, 0, 0, 1];
        for part in [&c.id_object, &c.encrypted_secret] {
            out.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            out.extend_from_slice(part);
        }
        std::fs::write(std::env::var("TPM_OUT").unwrap(), out).unwrap();
    }

    #[test]
    fn ecc_off_curve_refused() {
        let ek = EkPublic::EccP256 {
            x: [1; 32],
            y: [2; 32],
        };
        assert_eq!(
            make_credential(&ek, &NAME, &[1; 16]),
            Err(Error::InvalidKey)
        );
    }
}
