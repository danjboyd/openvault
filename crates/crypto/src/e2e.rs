//! End-to-end encryption of a secret from the keeper to one agent (spec
//! § Algorithms "End-to-end to agent", § Vault protocol binding rule).
//!
//! Construction (see DECISIONS.md, F1):
//!
//! 1. X-Wing (draft-connolly-cfrg-xwing-kem: X25519 + ML-KEM-768 with its
//!    SHA3-256 combiner) encapsulates to the agent's 1216-byte public key,
//!    giving a 1120-byte ciphertext and a 32-byte shared secret.
//! 2. `key = HKDF-SHA-512(salt = "", ikm = shared_secret, info = context)`.
//! 3. The secret is sealed with XChaCha20-Poly1305 under `key`, a random
//!    nonce, and AAD = context.
//!
//! The context binds request ID, enrollment ID, secret name and version, so a
//! `SECRET` response cannot be replayed to another request or another agent
//! (spec MUST).
//!
//! Blob layout: `version(1) = 1 || xwing_ct(1120) || nonce(24) || sealed`.
//!
//! The agent's decapsulation key is X-Wing's 32-byte seed. We use the
//! variant that rejects non-contributory X25519 shares.

use crate::aead::{self, NONCE_LEN, TAG_LEN};
use crate::keys::Key32;
use crate::{Error, Result, kdf, rng};
use memlock::LockedBuf;
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport,
    TryDecapsulate,
};
use zeroize::{Zeroize, Zeroizing};

/// Agent public (encapsulation) key length.
pub const PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// X-Wing ciphertext length.
pub const KEM_CT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
/// Blob format version.
pub const BLOB_VERSION: u8 = 1;
/// Fixed overhead of a blob beyond the plaintext.
pub const OVERHEAD: usize = 1 + KEM_CT_LEN + NONCE_LEN + TAG_LEN;

const INFO_DOMAIN: &[u8] = b"openvault/e2e/v1";

/// What a `SECRET` response is bound to.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// The 128-bit request ID of the `FETCH`.
    pub request_id: &'a [u8; 16],
    /// The requesting agent's enrollment ID.
    pub enrollment_id: &'a [u8],
    /// Secret name.
    pub name: &'a str,
    /// Secret version being delivered.
    pub version: u64,
}

impl Context<'_> {
    /// `"openvault/e2e/v1" || request_id(16) || u16be(len) || enrollment_id ||
    /// u16be(len) || name || u64be(version)`.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] if a field is empty or longer than 65535 bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let eid = self.enrollment_id;
        let name = self.name.as_bytes();
        if eid.is_empty() || name.is_empty() {
            return Err(Error::InvalidInput);
        }
        let eid_len = u16::try_from(eid.len()).map_err(|_| Error::InvalidInput)?;
        let name_len = u16::try_from(name.len()).map_err(|_| Error::InvalidInput)?;
        let mut out = Vec::new();
        out.extend_from_slice(INFO_DOMAIN);
        out.extend_from_slice(self.request_id);
        out.extend_from_slice(&eid_len.to_be_bytes());
        out.extend_from_slice(eid);
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&self.version.to_be_bytes());
        Ok(out)
    }
}

/// A KEM private key (an agent's, or one of the keeper's sealing keys):
/// the 32-byte X-Wing seed, in locked memory.
#[derive(Debug)]
pub struct AgentKemSecret {
    seed: Key32,
}

impl AgentKemSecret {
    /// Generate a fresh KEM key pair from the OS CSPRNG.
    ///
    /// # Errors
    /// [`Error::Memory`].
    pub fn generate() -> Result<Self> {
        Ok(Self {
            seed: Key32::generate()?,
        })
    }

    /// Rebuild from a stored seed (unsealed by the hardware key).
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if not 32 bytes; [`Error::Memory`].
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        Ok(Self {
            seed: Key32::from_slice(seed)?,
        })
    }

    /// The seed, for sealing under the hardware key. Keep the borrow short.
    #[must_use]
    pub fn expose_seed(&self) -> &[u8] {
        self.seed.expose()
    }

    fn decap_key(&self) -> Result<DecapsulationKeyRejectNonContrib> {
        let mut arr = Zeroizing::new([0u8; 32]);
        if self.seed.expose().len() != arr.len() {
            return Err(Error::InvalidKey);
        }
        arr.copy_from_slice(self.seed.expose());
        Ok(DecapsulationKeyRejectNonContrib::from(*arr))
    }

    /// The 1216-byte public key to register at enrollment.
    ///
    /// # Errors
    /// [`Error::InvalidKey`].
    pub fn public_key(&self) -> Result<Vec<u8>> {
        let dk = self.decap_key()?;
        Ok(dk.encapsulation_key().to_bytes().to_vec())
    }
}

fn derive_key(shared: &[u8], info: &[u8]) -> Result<LockedBuf> {
    kdf::hkdf_sha512(b"", shared, &[info], 32)
}

/// Keeper side: seal `plaintext` to the agent holding `agent_public_key`.
///
/// # Errors
/// [`Error::InvalidKey`] for a malformed public key; [`Error::InvalidInput`]
/// for an empty plaintext or bad context; [`Error::Memory`].
pub fn seal_to_agent(
    agent_public_key: &[u8],
    ctx: &Context<'_>,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut eseed = Zeroizing::new([0u8; ENCAPSULATION_RANDOMNESS_LEN]);
    rng::fill(eseed.as_mut_slice());
    seal_with(agent_public_key, ctx, plaintext, &eseed, &rng::array())
}

/// Encapsulation randomness length (X-Wing: 32 bytes ML-KEM, 32 bytes X25519).
const ENCAPSULATION_RANDOMNESS_LEN: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE;

/// [`seal_to_agent`] with caller-chosen randomness: the single code path
/// behind it, exposed to the crate so known-answer tests exercise it exactly.
pub(crate) fn seal_with(
    agent_public_key: &[u8],
    ctx: &Context<'_>,
    plaintext: &[u8],
    eseed: &[u8; ENCAPSULATION_RANDOMNESS_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    seal_info(agent_public_key, &ctx.encode()?, plaintext, eseed, nonce)
}

/// The construction with a caller-built context (`info`), shared by
/// [`seal_to_agent`] and [`seal_to`].
fn seal_info(
    agent_public_key: &[u8],
    info: &[u8],
    plaintext: &[u8],
    eseed: &[u8; ENCAPSULATION_RANDOMNESS_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    if plaintext.is_empty() || info.is_empty() {
        return Err(Error::InvalidInput);
    }
    let ek = EncapsulationKey::try_from(agent_public_key).map_err(|_| Error::InvalidKey)?;
    let (kem_ct, mut shared) = ek.encapsulate_deterministic(&(*eseed).into());
    let key = derive_key(shared.as_slice(), info);
    shared.zeroize();
    let key = key?;
    let sealed = aead::seal(key.as_slice(), nonce, info, plaintext)?;

    let mut out = Vec::with_capacity(OVERHEAD.saturating_add(plaintext.len()));
    out.push(BLOB_VERSION);
    out.extend_from_slice(kem_ct.as_slice());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Agent side: open a blob from the keeper into locked memory.
///
/// # Errors
/// [`Error::Decrypt`] for any malformed, altered, misdirected or replayed
/// blob; [`Error::InvalidInput`] for a bad context; [`Error::Memory`].
pub fn open_from_vault(
    secret: &AgentKemSecret,
    ctx: &Context<'_>,
    blob: &[u8],
) -> Result<LockedBuf> {
    open_info(secret, &ctx.encode()?, blob)
}

/// Seal `plaintext` to `public_key` under a context the caller builds,
/// which must start with its own domain label (for example
/// `"openvault/admin-seal/v1"`) so blobs for one purpose never open as
/// another. The same construction as [`seal_to_agent`].
///
/// # Errors
/// As [`seal_to_agent`].
pub fn seal_to(public_key: &[u8], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut eseed = Zeroizing::new([0u8; ENCAPSULATION_RANDOMNESS_LEN]);
    rng::fill(eseed.as_mut_slice());
    seal_info(public_key, info, plaintext, &eseed, &rng::array())
}

/// Check that `public_key` is an X-Wing public key [`seal_to`] accepts.
///
/// # Errors
/// [`Error::InvalidKey`].
pub fn check_public_key(public_key: &[u8]) -> Result<()> {
    EncapsulationKey::try_from(public_key)
        .map(|_| ())
        .map_err(|_| Error::InvalidKey)
}

/// Open a [`seal_to`] blob made with the same `info`.
///
/// # Errors
/// As [`open_from_vault`].
pub fn open_with(secret: &AgentKemSecret, info: &[u8], blob: &[u8]) -> Result<LockedBuf> {
    open_info(secret, info, blob)
}

fn open_info(secret: &AgentKemSecret, info: &[u8], blob: &[u8]) -> Result<LockedBuf> {
    if info.is_empty() {
        return Err(Error::InvalidInput);
    }
    let (ver, rest) = blob.split_first().ok_or(Error::Decrypt)?;
    if *ver != BLOB_VERSION || rest.len() < KEM_CT_LEN + NONCE_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let (kem_ct, rest) = rest.split_at(KEM_CT_LEN);
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    let kem_ct = Ciphertext::try_from(kem_ct).map_err(|_| Error::Decrypt)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;

    let dk = secret.decap_key()?;
    let mut shared = dk.try_decapsulate(&kem_ct).map_err(|_| Error::Decrypt)?;
    let key = derive_key(shared.as_slice(), info);
    shared.zeroize();
    aead::open_locked(key?.as_slice(), &nonce, info, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RID: [u8; 16] = [1u8; 16];

    fn ctx<'a>(rid: &'a [u8; 16], eid: &'a [u8], name: &'a str, version: u64) -> Context<'a> {
        Context {
            request_id: rid,
            enrollment_id: eid,
            name,
            version,
        }
    }

    #[test]
    fn round_trip() {
        let agent = AgentKemSecret::generate().unwrap();
        let pk = agent.public_key().unwrap();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let c = ctx(&RID, b"enr-1", "db/prod/password", 7);
        let blob = seal_to_agent(&pk, &c, b"s3cret").unwrap();
        assert_eq!(blob.len(), OVERHEAD + 6);
        let pt = open_from_vault(&agent, &c, &blob).unwrap();
        assert_eq!(pt.as_slice(), b"s3cret");
    }

    #[test]
    fn replay_to_other_request_agent_name_or_version_fails() {
        let agent = AgentKemSecret::generate().unwrap();
        let pk = agent.public_key().unwrap();
        let blob = seal_to_agent(&pk, &ctx(&RID, b"enr-1", "a", 1), b"s").unwrap();
        let other_rid = [2u8; 16];
        for bad in [
            ctx(&other_rid, b"enr-1", "a", 1),
            ctx(&RID, b"enr-2", "a", 1),
            ctx(&RID, b"enr-1", "b", 1),
            ctx(&RID, b"enr-1", "a", 2),
        ] {
            assert_eq!(
                open_from_vault(&agent, &bad, &blob).unwrap_err(),
                Error::Decrypt
            );
        }
    }

    #[test]
    fn other_agent_cannot_open() {
        let a = AgentKemSecret::generate().unwrap();
        let b = AgentKemSecret::generate().unwrap();
        let c = ctx(&RID, b"e", "a", 1);
        let blob = seal_to_agent(&a.public_key().unwrap(), &c, b"s").unwrap();
        assert_eq!(open_from_vault(&b, &c, &blob).unwrap_err(), Error::Decrypt);
    }

    #[test]
    fn seed_round_trip() {
        let a = AgentKemSecret::generate().unwrap();
        let a2 = AgentKemSecret::from_seed(a.expose_seed()).unwrap();
        assert_eq!(a.public_key().unwrap(), a2.public_key().unwrap());
    }

    #[test]
    fn truncation_and_version_byte() {
        let a = AgentKemSecret::generate().unwrap();
        let c = ctx(&RID, b"e", "a", 1);
        let blob = seal_to_agent(&a.public_key().unwrap(), &c, b"s").unwrap();
        for len in 0..blob.len() {
            assert!(open_from_vault(&a, &c, &blob[..len]).is_err());
        }
        let mut v2 = blob.clone();
        v2[0] = 2;
        assert_eq!(open_from_vault(&a, &c, &v2).unwrap_err(), Error::Decrypt);
    }

    #[test]
    fn sampled_bit_flips_detected() {
        let a = AgentKemSecret::generate().unwrap();
        let c = ctx(&RID, b"e", "a", 1);
        let blob = seal_to_agent(&a.public_key().unwrap(), &c, b"secret").unwrap();
        // Every bit of the nonce and sealed part; every 13th bit of the KEM ct.
        let kem_bits = (1 + KEM_CT_LEN) * 8;
        let bits = (0..kem_bits).step_by(13).chain(kem_bits..blob.len() * 8);
        for i in bits {
            let mut b = blob.clone();
            b[i / 8] ^= 1 << (i % 8);
            assert!(open_from_vault(&a, &c, &b).is_err(), "bit {i}");
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// All three X-Wing vectors from draft-connolly-cfrg-xwing-kem: key
    /// generation from seed, deterministic encapsulation, decapsulation.
    #[test]
    fn xwing_draft_vectors() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/xwing_test_vectors.json")).unwrap();
        let vs = all.as_array().unwrap();
        assert_eq!(vs.len(), 3);
        for v in vs {
            let h = |k: &str| hex(v[k].as_str().unwrap());
            let agent = AgentKemSecret::from_seed(&h("seed")).unwrap();
            assert_eq!(agent.expose_seed(), h("sk").as_slice());
            assert_eq!(agent.public_key().unwrap(), h("pk"));
            let ek = EncapsulationKey::try_from(h("pk").as_slice()).unwrap();
            let eseed: [u8; ENCAPSULATION_RANDOMNESS_LEN] = h("eseed").try_into().unwrap();
            let (ct, ss) = ek.encapsulate_deterministic(&eseed.into());
            assert_eq!(ct.as_slice(), h("ct").as_slice());
            assert_eq!(ss.as_slice(), h("ss").as_slice());
            let dk = agent.decap_key().unwrap();
            assert_eq!(
                dk.try_decapsulate(&ct).unwrap().as_slice(),
                h("ss").as_slice()
            );
        }
    }

    /// Full blob vector: X-Wing from the draft's first vector, then HKDF and
    /// XChaCha20-Poly1305 recomputed independently by
    /// `tests/vectors/gen_independent.py` (libsodium).
    #[test]
    fn independent_known_answer() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/independent_vectors.json"))
                .unwrap();
        let v = &all["e2e"];
        let h = |k: &str| hex(v[k].as_str().unwrap());
        let rid: [u8; 16] = h("request_id").try_into().unwrap();
        let eid = h("enrollment_id");
        let c = ctx(
            &rid,
            &eid,
            v["name"].as_str().unwrap(),
            v["version"].as_u64().unwrap(),
        );
        let eseed: [u8; ENCAPSULATION_RANDOMNESS_LEN] = h("xwing_eseed").try_into().unwrap();
        let nonce: [u8; NONCE_LEN] = h("nonce").try_into().unwrap();
        let blob = seal_with(&h("xwing_pk"), &c, &h("plaintext"), &eseed, &nonce).unwrap();
        assert_eq!(blob, h("blob"));
        let agent = AgentKemSecret::from_seed(&h("xwing_seed")).unwrap();
        assert_eq!(
            open_from_vault(&agent, &c, &blob).unwrap().as_slice(),
            h("plaintext").as_slice()
        );
    }

    #[test]
    fn bad_public_key() {
        let c = ctx(&RID, b"e", "a", 1);
        assert_eq!(
            seal_to_agent(&[0u8; 10], &c, b"s").unwrap_err(),
            Error::InvalidKey
        );
    }

    #[test]
    fn seal_to_binds_its_context() {
        let k = AgentKemSecret::generate().unwrap();
        let pk = k.public_key().unwrap();
        let blob = seal_to(&pk, b"openvault/test/v1|a", b"value").unwrap();
        assert_eq!(
            open_with(&k, b"openvault/test/v1|a", &blob)
                .unwrap()
                .as_slice(),
            b"value"
        );
        assert!(open_with(&k, b"openvault/test/v1|b", &blob).is_err());
        let other = AgentKemSecret::generate().unwrap();
        assert!(open_with(&other, b"openvault/test/v1|a", &blob).is_err());
        assert!(seal_to(&pk, b"", b"value").is_err());
    }
}
