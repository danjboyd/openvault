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
use proto::vault::{AdminAuth, AdminPut, AdminUnseal, UnsealKind, VaultMsg};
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

/// Context for a `put` or `rotate` value. The two differ, so the frontend
/// can't turn a rotate (which pushes `INVALIDATE`) into a put.
///
/// # Errors
/// Never for valid names.
pub fn put_info(rid: &[u8; 16], name: &SecretName, rotate: bool) -> Result<Vec<u8>, crypto::Error> {
    let purpose: &[u8] = if rotate { b"rotate" } else { b"put" };
    info(purpose, rid, &[name.as_str().as_bytes()])
}

/// Context for an unseal share, bound to the keeper's current unseal nonce.
///
/// # Errors
/// Never.
pub fn unseal_info(rid: &[u8; 16], nonce: &[u8; 16]) -> Result<Vec<u8>, crypto::Error> {
    info(b"unseal", rid, &[nonce])
}

/// Context for an HSM PIN sealed to the unseal key (M8): not a share's, so
/// neither can be sent as the other.
///
/// # Errors
/// Never.
pub fn unseal_pin_info(rid: &[u8; 16], nonce: &[u8; 16]) -> Result<Vec<u8>, crypto::Error> {
    info(b"unseal-hsm-pin", rid, &[nonce])
}

/// An `ADMIN_UNSEAL` of kind `HsmPin` with `pin` sealed to `k`.
///
/// # Errors
/// As [`seal`].
pub fn unseal_pin_message(
    k: &KeeperPub,
    request_id: [u8; 16],
    nonce: &[u8; 16],
    pin: &[u8],
) -> Result<AdminUnseal, crypto::Error> {
    let sealed = seal(&k.unseal, &unseal_pin_info(&request_id, nonce)?, pin)?;
    Ok(AdminUnseal {
        request_id,
        kind: UnsealKind::HsmPin,
        material: SecretBytes::from_slice(&sealed),
    })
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

/// An `ADMIN_PUT` (or, with `rotate`, `ADMIN_ROTATE`) with `value` sealed
/// to `k`, issued at `issued_at`, not yet signed ([`sign_request`]).
///
/// # Errors
/// As [`seal`].
pub fn put_message(
    k: &KeeperPub,
    request_id: [u8; 16],
    name: SecretName,
    value: &[u8],
    issued_at: u64,
    rotate: bool,
) -> Result<VaultMsg, crypto::Error> {
    let sealed = seal(&k.admin, &put_info(&request_id, &name, rotate)?, value)?;
    let m = AdminPut {
        request_id,
        name,
        value: SecretBytes::from_slice(&sealed),
        issued_at,
        auth: unsigned(),
    };
    Ok(if rotate {
        VaultMsg::AdminRotate(m)
    } else {
        VaultMsg::AdminPut(m)
    })
}

/// An empty [`AdminAuth`], filled in by [`sign_request`].
#[must_use]
pub fn unsigned() -> AdminAuth {
    AdminAuth {
        cert_der: Vec::new(),
        signature: Vec::new(),
    }
}

/// Label for an admin's signature over a request ([`request_message`]).
pub const REQUEST_LABEL: &str = "admin-request";

/// The admin signature of requests that act at once with one admin: `put`,
/// `rotate`, `revoke` and `enroll`. Without it, a compromised frontend could
/// make such requests itself (`keeper.pub` is public, so it can seal).
#[must_use]
pub fn auth_mut(req: &mut VaultMsg) -> Option<(&mut AdminAuth, u64)> {
    match req {
        VaultMsg::AdminPut(m) | VaultMsg::AdminRotate(m) => Some((&mut m.auth, m.issued_at)),
        VaultMsg::AdminEnrollBegin(m) => Some((&mut m.auth, m.issued_at)),
        VaultMsg::AdminEnrollRevoke(m) | VaultMsg::AdminPromote(m) => {
            Some((&mut m.auth, m.issued_at))
        }
        VaultMsg::AdminUnsealWithout(m) => Some((&mut m.auth, m.issued_at)),
        _ => None,
    }
}

/// What the admin signs: `"openvault/admin-request/v1" | SHA-512/256(the
/// request frame with an empty signature)`. It covers the type, request ID,
/// time and every field, sealed value included.
///
/// # Errors
/// A request of another type, or one that doesn't encode.
pub fn request_message(req: &VaultMsg) -> Result<Vec<u8>, crypto::Error> {
    let mut bare = req.clone();
    *auth_mut(&mut bare).ok_or(crypto::Error::InvalidInput)?.0 = unsigned();
    let frame = bare
        .encode_frame()
        .map_err(|_| crypto::Error::InvalidInput)?;
    let mut m = b"openvault/admin-request/v1".to_vec();
    m.extend_from_slice(&crypto::hash::sha512_256(&[&frame]));
    Ok(m)
}

/// Sign `req` in place with `sign(label, message)`.
///
/// # Errors
/// A request of another type, or `sign`'s error.
pub fn sign_request<E: From<crypto::Error>>(
    req: &mut VaultMsg,
    sign: impl FnOnce(&str, &[u8]) -> Result<AdminAuth, E>,
) -> Result<(), E> {
    let msg = request_message(req)?;
    let auth = sign(REQUEST_LABEL, &msg)?;
    *auth_mut(req).ok_or(crypto::Error::InvalidInput)?.0 = auth;
    Ok(())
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

/// [`sign_request`] with a software admin key (PKCS#8) and its
/// certificate: tests, and callers without an `AdminSigner`.
///
/// # Errors
/// A request of another type, or a bad key.
pub fn signed_with(
    key_pkcs8: &[u8],
    cert_der: &[u8],
    mut req: VaultMsg,
) -> Result<VaultMsg, crypto::Error> {
    sign_request(&mut req, |label, msg| {
        crate::adminsig::sign(key_pkcs8, cert_der, label, msg)
    })?;
    Ok(req)
}

/// The receipt field of the replies that carry one: `ADMIN_OK`,
/// `ADMIN_PENDING_OP`, `ADMIN_STATUS_INFO` and `ADMIN_SECRET_VALUE`.
/// Lists and errors carry none.
#[must_use]
pub fn receipt_mut(reply: &mut VaultMsg) -> Option<&mut Vec<u8>> {
    match reply {
        VaultMsg::AdminOk(m) => Some(&mut m.receipt),
        VaultMsg::AdminPendingOp(m) => Some(&mut m.receipt),
        VaultMsg::AdminStatusInfo(m) => Some(&mut m.receipt),
        VaultMsg::AdminSecretValue(m) => Some(&mut m.receipt),
        _ => None,
    }
}

/// What a receipt signs: `"openvault/receipt/v2" | SHA-512/256(request
/// frame) | SHA-512/256(reply frame with an empty receipt)`. Encodings are
/// canonical, so vaultctl, which knows what it sent, learns that the keeper
/// itself carried out *that* request and gave *this* answer (a pending
/// operation's ID, the unseal outcome, a sealed break-glass value). A
/// frontend that drops, changes or fakes either can't produce one.
///
/// # Errors
/// A reply without a receipt field, or a frame that doesn't encode.
pub fn receipt_message(request: &VaultMsg, reply: &VaultMsg) -> Result<Vec<u8>, crypto::Error> {
    let bad = |_| crypto::Error::InvalidInput;
    let mut bare = reply.clone();
    receipt_mut(&mut bare)
        .ok_or(crypto::Error::InvalidInput)?
        .clear();
    let mut m = b"openvault/receipt/v2".to_vec();
    m.extend_from_slice(&crypto::hash::sha512_256(&[&request
        .encode_frame()
        .map_err(bad)?]));
    m.extend_from_slice(&crypto::hash::sha512_256(&[&bare
        .encode_frame()
        .map_err(bad)?]));
    Ok(m)
}

/// Whether `reply` carries the keeper's receipt for `request`.
#[must_use]
pub fn receipt_valid(root: &DualPublicKey, request: &VaultMsg, reply: &VaultMsg) -> bool {
    let mut r = reply.clone();
    let Some(sig) = receipt_mut(&mut r).map(|s| DualSignature::decode(s)) else {
        return false;
    };
    let (Ok(msg), Ok(sig)) = (receipt_message(request, reply), sig) else {
        return false;
    };
    reply.request_id() == request.request_id()
        && dsign::verify(root, RECEIPT_LABEL, &msg, &sig).is_ok()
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
        let a = put_info(&[1; 16], &n, false).unwrap();
        assert_ne!(a, put_info(&[2; 16], &n, false).unwrap());
        assert_ne!(a, put_info(&[1; 16], &n, true).unwrap());
        assert_ne!(
            a,
            put_info(&[1; 16], &SecretName::new("b").unwrap(), false).unwrap()
        );
        assert_ne!(a, unseal_info(&[1; 16], &[0; 16]).unwrap());
    }
}
