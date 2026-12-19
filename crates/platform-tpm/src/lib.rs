//! vault-agent's TPM 2.0 key back end for Linux (spec § Platform key back
//! ends: "Linux: TPM 2.0 via `tss-esapi`; KEM private key sealed to the
//! TPM"). docs/m3-plan.md, step 1.
//!
//! Objects, all with SHA-256 names:
//!
//! * **SRK**: an ECC P-256 storage primary in the owner hierarchy,
//!   re-created from its template at each start (primaries are
//!   deterministic, so nothing about it is stored).
//! * **EK**: the TCG default EK (RSA 2048, or ECC P-256 if the TPM has no
//!   RSA EK certificate), re-created the same way.
//! * **Identity key**: an unrestricted ECDSA P-256 signing key under the
//!   SRK, created inside the TPM (`fixedTPM`, `sensitiveDataOrigin`). It
//!   signs attestation responses and TLS handshakes.
//! * **AK**: a restricted ECDSA P-256 signing key under the EK. It signs
//!   quotes and certifies the identity key, and is the object that
//!   credential activation proves lives in the EK's TPM.
//! * **Sealed seed**: the X-Wing KEM seed as a keyed-hash data object under
//!   the SRK; only this TPM can unseal it.
//!
//! The non-primary objects are stored as [`Blobs`]: their public areas and
//! their private areas, which the TPM encrypts under the parent. A blob
//! file is useless on any other TPM.
//!
//! This crate is the only place in the agent that talks to the TPM. The
//! context is not thread-safe, so the agent owns one [`Tpm`] on a single
//! worker thread.

#![cfg_attr(not(target_os = "linux"), allow(unused))]

use core::fmt;

/// Errors carry no detail on purpose, like the rest of the agent's
/// crypto: the TPM's response code is logged by the caller where useful.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No TPM back end on this operating system.
    Unsupported,
    /// The TCTI configuration string was refused, or the TPM is unreachable.
    Connect,
    /// A TPM command failed.
    Tpm,
    /// A stored blob is malformed, or the TPM returned something unexpected.
    Format,
    /// An argument was out of range.
    InvalidInput,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "no TPM back end on this system",
            Self::Connect => "cannot open the TPM",
            Self::Tpm => "TPM command failed",
            Self::Format => "malformed TPM data",
            Self::InvalidInput => "invalid input",
        })
    }
}

impl std::error::Error for Error {}

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;

/// A stored object: marshalled `TPMT_PUBLIC` and the TPM-encrypted
/// `TPM2B_PRIVATE` contents.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyBlob {
    /// `TPMT_PUBLIC`.
    pub public: Vec<u8>,
    /// Private area, encrypted by the TPM under the parent.
    pub private: Vec<u8>,
}

impl fmt::Debug for KeyBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBlob")
            .field("public_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

/// Everything the agent stores for its TPM identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blobs {
    /// The identity key (under the SRK).
    pub ident: KeyBlob,
    /// The AK (under the EK).
    pub ak: KeyBlob,
    /// The sealed KEM seed (under the SRK).
    pub seed: KeyBlob,
}

const BLOBS_MAGIC: &[u8; 8] = b"OVTPMv1\0";
const MAX_PART: usize = 4096;

impl Blobs {
    /// Serialise: magic, then six `u16`-length-prefixed parts.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] if a part is oversize.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = BLOBS_MAGIC.to_vec();
        for part in self.parts() {
            if part.len() > MAX_PART {
                return Err(Error::InvalidInput);
            }
            let len = u16::try_from(part.len()).map_err(|_| Error::InvalidInput)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(part);
        }
        Ok(out)
    }

    /// Parse what [`Blobs::encode`] wrote.
    ///
    /// # Errors
    /// [`Error::Format`].
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut rest = buf.strip_prefix(BLOBS_MAGIC).ok_or(Error::Format)?;
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(6);
        for _ in 0..6 {
            let (len, tail) = rest.split_first_chunk::<2>().ok_or(Error::Format)?;
            let len = usize::from(u16::from_be_bytes(*len));
            if len > MAX_PART {
                return Err(Error::Format);
            }
            let (part, tail) = tail.split_at_checked(len).ok_or(Error::Format)?;
            parts.push(part.to_vec());
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(Error::Format);
        }
        let mut it = parts.into_iter();
        let mut next = || it.next().ok_or(Error::Format);
        Ok(Self {
            ident: KeyBlob {
                public: next()?,
                private: next()?,
            },
            ak: KeyBlob {
                public: next()?,
                private: next()?,
            },
            seed: KeyBlob {
                public: next()?,
                private: next()?,
            },
        })
    }

    fn parts(&self) -> [&[u8]; 6] {
        [
            &self.ident.public,
            &self.ident.private,
            &self.ak.public,
            &self.ak.private,
            &self.seed.public,
            &self.seed.private,
        ]
    }
}

/// The evidence a TPM produces for one challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// `TPMS_ATTEST`, exactly as the TPM signed it.
    pub attest: Vec<u8>,
    /// `TPMT_SIGNATURE` by the AK.
    pub signature: Vec<u8>,
}

/// ASN.1 DER `ECDSA-Sig-Value` for `(r, s)`, the form TLS, X.509 and
/// `crypto::ident::verify` use. Inputs are big-endian, 32 bytes each.
#[must_use]
pub fn ecdsa_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    fn int(v: &[u8; 32], out: &mut Vec<u8>) {
        let start = v.iter().position(|&b| b != 0).unwrap_or(31);
        let body = v.get(start..).unwrap_or(&[0]);
        let pad = body.first().is_some_and(|b| b & 0x80 != 0);
        out.push(0x02);
        // At most 33 bytes: always a one-byte length.
        out.push(u8::try_from(body.len().saturating_add(usize::from(pad))).unwrap_or(33));
        if pad {
            out.push(0);
        }
        out.extend_from_slice(body);
    }
    let mut seq = Vec::with_capacity(72);
    int(r, &mut seq);
    int(s, &mut seq);
    let mut out = Vec::with_capacity(seq.len().saturating_add(2));
    out.push(0x30);
    out.push(u8::try_from(seq.len()).unwrap_or(70));
    out.extend_from_slice(&seq);
    out
}

#[cfg(all(target_os = "linux", feature = "tss"))]
mod linux;
#[cfg(all(target_os = "linux", feature = "tss"))]
pub use linux::Tpm;

/// Stand-in so the agent builds where there is no TPM back end. It can't
/// be constructed ([`Tpm::open`] always fails), so its other methods are
/// unreachable.
#[cfg(not(all(target_os = "linux", feature = "tss")))]
#[derive(Debug)]
pub struct Tpm(Never);

#[cfg(not(all(target_os = "linux", feature = "tss")))]
#[derive(Debug)]
enum Never {}

#[cfg(not(all(target_os = "linux", feature = "tss")))]
#[allow(clippy::missing_errors_doc, clippy::unused_self, reason = "stub")]
impl Tpm {
    /// Always [`Error::Unsupported`].
    ///
    /// # Errors
    /// [`Error::Unsupported`].
    pub fn open(_tcti: &str) -> Result<Self> {
        Err(Error::Unsupported)
    }
    pub fn provision(&mut self, _kem_seed: &[u8]) -> Result<Blobs> {
        match self.0 {}
    }
    pub fn load(&mut self, _b: &Blobs) -> Result<()> {
        match self.0 {}
    }
    pub fn ident_point(&self) -> Result<[u8; 65]> {
        match self.0 {}
    }
    pub fn publics(&self) -> Result<[Vec<u8>; 3]> {
        match self.0 {}
    }
    #[must_use]
    pub fn ek_certificate(&mut self) -> Option<Vec<u8>> {
        match self.0 {}
    }
    pub fn sign_digest(&mut self, _digest: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
        match self.0 {}
    }
    pub fn unseal_seed(&mut self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        match self.0 {}
    }
    pub fn quote(&mut self, _nonce: &[u8], _pcrs: &[u8]) -> Result<Signed> {
        match self.0 {}
    }
    pub fn activate(
        &mut self,
        _id_object: &[u8],
        _secret: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        match self.0 {}
    }
    pub fn activate_ident(
        &mut self,
        _id_object: &[u8],
        _secret: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        match self.0 {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blobs_round_trip_and_strictness() {
        let k = |a: u8| KeyBlob {
            public: vec![a; 10],
            private: vec![a.wrapping_add(1); 20],
        };
        let b = Blobs {
            ident: k(1),
            ak: k(3),
            seed: k(5),
        };
        let enc = b.encode().unwrap();
        assert_eq!(Blobs::decode(&enc).unwrap(), b);
        for n in 0..enc.len() {
            assert_eq!(Blobs::decode(&enc[..n]), Err(Error::Format), "prefix {n}");
        }
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(Blobs::decode(&long), Err(Error::Format));
    }

    #[test]
    fn ecdsa_der_shapes() {
        let mut r = [0u8; 32];
        r[31] = 1;
        let mut s = [0xffu8; 32];
        s[0] = 0x80;
        let d = ecdsa_der(&r, &s);
        assert_eq!(&d[..5], &[0x30, 3 + 2 + 33, 0x02, 0x01, 0x01]);
        assert_eq!(&d[5..8], &[0x02, 33, 0x00]);
        assert_eq!(d.len(), 2 + 3 + 2 + 33);
    }
}
