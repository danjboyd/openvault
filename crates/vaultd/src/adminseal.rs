//! Admin traffic sealed end to end to the keeper (ask #11617, DECISIONS N26).
//!
//! The frontend terminates TLS, so without this it would see `put` and
//! `rotate` values, unseal shares and break-glass replies in plaintext.
//! vaultctl pins the keeper's public keys from `keeper.pub` (written by
//! `vaultd init -o`, next to `ca.crt`) and seals those values with
//! [`crypto::e2e::seal_to`]: the same X-Wing, HKDF-SHA-512 and
//! XChaCha20-Poly1305 construction as secrets to agents, under its own
//! context:
//!
//! `"openvault/admin-seal/v1" | u8 len | purpose | request_id(16) |
//! (u32be len | field)*`
//!
//! Keys:
//! - the *unseal key* opens unseal shares. Shares arrive while the keeper
//!   is sealed, so its seed can't sit under RK: it is `unseal.key` (0600),
//!   read only by the store and the keeper. Shares are sealed to it with
//!   the keeper's per-start *unseal nonce*, so shares kept from one start
//!   don't open at the next;
//! - the *admin seal key* opens `put` and `rotate` values. Its seed is in
//!   the keys blob under RK, with the signing seeds.

use crypto::e2e::{self, PUBLIC_KEY_LEN};
use crypto::sign::{self as dsign, DUAL_PUBLIC_LEN, DualPublicKey, DualSignature};
use proto::vault::{AdminOk, AdminPut, AdminUnseal, UnsealKind, VaultMsg};
use proto::{SecretBytes, SecretName};

/// The pinned public keys, in the data directory and `init -o`'s output.
pub const KEEPER_PUB: &str = "keeper.pub";
/// The unseal key's seed (32 bytes) in the data directory.
pub const UNSEAL_KEY: &str = "unseal.key";

const PUB_VERSION: u8 = 1;
const DOMAIN: &[u8] = b"openvault/admin-seal/v1";

/// `keeper.pub`: version 1, unseal key, admin seal key, root signing key.
pub const PUB_LEN: usize = 1 + 2 * PUBLIC_KEY_LEN + DUAL_PUBLIC_LEN;

/// The keeper's public keys as vaultctl pins them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeeperPub {
    /// X-Wing key that opens unseal shares.
    pub unseal: Vec<u8>,
    /// X-Wing key that opens `put` and `rotate` values.
    pub admin: Vec<u8>,
    /// The root signing key, which also signs receipts.
    pub root: DualPublicKey,
}

impl KeeperPub {
    /// The file's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUB_LEN);
        out.push(PUB_VERSION);
        out.extend_from_slice(&self.unseal);
        out.extend_from_slice(&self.admin);
        out.extend_from_slice(&self.root.encode());
        out
    }

    /// Parse `keeper.pub`.
    ///
    /// # Errors
    /// [`crypto::Error::InvalidKey`] for anything but a version-1 file of
    /// exactly [`PUB_LEN`] bytes.
    /// Read `keeper.pub` from a data or output directory.
    ///
    /// # Errors
    /// Missing or malformed file, as `InvalidKey`.
    pub fn load(dir: &std::path::Path) -> Result<Self, crypto::Error> {
        let b = std::fs::read(dir.join(KEEPER_PUB)).map_err(|_| crypto::Error::InvalidKey)?;
        Self::decode(&b)
    }

    /// Parse `keeper.pub`.
    ///
    /// # Errors
    /// [`crypto::Error::InvalidKey`] for anything but a version-1 file of
    /// exactly [`PUB_LEN`] bytes.
    pub fn decode(b: &[u8]) -> Result<Self, crypto::Error> {
        let bad = crypto::Error::InvalidKey;
        if b.len() != PUB_LEN || b.first() != Some(&PUB_VERSION) {
            return Err(bad);
        }
        let (unseal, rest) = b.get(1..).ok_or(bad)?.split_at(PUBLIC_KEY_LEN);
        let (admin, root) = rest.split_at(PUBLIC_KEY_LEN);
        Ok(Self {
            unseal: unseal.to_vec(),
            admin: admin.to_vec(),
            root: DualPublicKey::decode(root)?,
        })
    }
}

fn info(purpose: &[u8], rid: &[u8; 16], fields: &[&[u8]]) -> Result<Vec<u8>, crypto::Error> {
    let mut out = DOMAIN.to_vec();
    out.push(u8::try_from(purpose.len()).map_err(|_| crypto::Error::InvalidInput)?);
    out.extend_from_slice(purpose);
    out.extend_from_slice(rid);
    for f in fields {
        let n = u32::try_from(f.len()).map_err(|_| crypto::Error::InvalidInput)?;
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(f);
    }
    Ok(out)
}

/// Context for a `put` or `rotate` value.
///
/// # Errors
/// Never for valid names.
pub fn put_info(rid: &[u8; 16], name: &SecretName) -> Result<Vec<u8>, crypto::Error> {
    info(b"put", rid, &[name.as_str().as_bytes()])
}

/// Context for an unseal share, bound to the keeper's current unseal nonce.
///
/// # Errors
/// Never.
pub fn unseal_info(rid: &[u8; 16], nonce: &[u8; 16]) -> Result<Vec<u8>, crypto::Error> {
    info(b"unseal", rid, &[nonce])
}

/// Context for a break-glass value sealed to the collect request's one-time
/// reply key.
///
/// # Errors
/// Never for valid names.
pub fn get_info(
    rid: &[u8; 16],
    op_id: &[u8; 16],
    name: &SecretName,
    version: u64,
) -> Result<Vec<u8>, crypto::Error> {
    info(
        b"get",
        rid,
        &[op_id, name.as_str().as_bytes(), &version.to_be_bytes()],
    )
}

/// An `ADMIN_PUT` (or `ADMIN_ROTATE`) body with `value` sealed to `k`.
///
/// # Errors
/// As [`seal`].
pub fn put_message(
    k: &KeeperPub,
    request_id: [u8; 16],
    name: SecretName,
    value: &[u8],
) -> Result<AdminPut, crypto::Error> {
    let sealed = seal(&k.admin, &put_info(&request_id, &name)?, value)?;
    Ok(AdminPut {
        request_id,
        name,
        value: SecretBytes::from_slice(&sealed),
    })
}

/// An `ADMIN_UNSEAL` with `share` sealed to `k` and the keeper's `nonce`
/// (from `ADMIN_STATUS_INFO`).
///
/// # Errors
/// As [`seal`].
pub fn unseal_message(
    k: &KeeperPub,
    request_id: [u8; 16],
    nonce: &[u8; 16],
    share: &[u8],
) -> Result<AdminUnseal, crypto::Error> {
    let sealed = seal(&k.unseal, &unseal_info(&request_id, nonce)?, share)?;
    Ok(AdminUnseal {
        request_id,
        kind: UnsealKind::Share,
        material: SecretBytes::from_slice(&sealed),
    })
}

/// Label for keeper receipts, signed with the root signing key.
pub const RECEIPT_LABEL: &str = "admin-receipt";

/// What a receipt signs: the SHA-512/256 of the request frame exactly as
/// the keeper decoded it (the encoding is canonical), so vaultctl, which
/// knows what it sent, learns that the keeper itself carried out *that*
/// request. A frontend that drops, changes or fakes the request can't
/// produce one.
///
/// # Errors
/// A request that doesn't encode (never for one that was decoded).
pub fn receipt_message(request: &VaultMsg) -> Result<Vec<u8>, crypto::Error> {
    let frame = request
        .encode_frame()
        .map_err(|_| crypto::Error::InvalidInput)?;
    let mut m = b"openvault/receipt/v1".to_vec();
    m.extend_from_slice(&crypto::hash::sha512_256(&[&frame]));
    Ok(m)
}

/// Whether `ok` carries the keeper's receipt for `request`.
#[must_use]
pub fn receipt_valid(root: &DualPublicKey, request: &VaultMsg, ok: &AdminOk) -> bool {
    let (Ok(msg), Ok(sig)) = (receipt_message(request), DualSignature::decode(&ok.receipt)) else {
        return false;
    };
    ok.request_id == *request.request_id() && dsign::verify(root, RECEIPT_LABEL, &msg, &sig).is_ok()
}

/// Seal `plaintext` to one of the pinned keys under `info`.
///
/// # Errors
/// [`crypto::Error::InvalidKey`] for a bad key; `InvalidInput` for an empty
/// value.
pub fn seal(public_key: &[u8], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, crypto::Error> {
    e2e::seal_to(public_key, info, plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::e2e::AgentKemSecret;
    use crypto::sign::DualSigningKey;

    #[test]
    fn keeper_pub_round_trips_and_is_strict() {
        let k = KeeperPub {
            unseal: AgentKemSecret::generate().unwrap().public_key().unwrap(),
            admin: AgentKemSecret::generate().unwrap().public_key().unwrap(),
            root: DualSigningKey::generate().unwrap().public().clone(),
        };
        let b = k.encode();
        assert_eq!(b.len(), PUB_LEN);
        assert_eq!(KeeperPub::decode(&b).unwrap(), k);
        assert!(KeeperPub::decode(&b[..PUB_LEN - 1]).is_err());
        let mut v2 = b.clone();
        v2[0] = 2;
        assert!(KeeperPub::decode(&v2).is_err());
    }

    #[test]
    fn the_seal_overhead_matches_the_wire_limits() {
        assert_eq!(e2e::OVERHEAD, proto::SEAL_OVERHEAD);
        assert_eq!(e2e::PUBLIC_KEY_LEN, proto::KEM_PUBLIC_LEN);
        assert_eq!(dsign::DUAL_SIG_LEN, proto::RECEIPT_LEN);
    }

    #[test]
    fn contexts_differ_by_purpose_request_and_field() {
        let n = SecretName::new("a").unwrap();
        let a = put_info(&[1; 16], &n).unwrap();
        assert_ne!(a, put_info(&[2; 16], &n).unwrap());
        assert_ne!(
            a,
            put_info(&[1; 16], &SecretName::new("b").unwrap()).unwrap()
        );
        assert_ne!(a, unseal_info(&[1; 16], &[0; 16]).unwrap());
    }
}
