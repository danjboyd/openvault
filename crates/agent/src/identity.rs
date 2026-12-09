//! The host's identity: enrollment ID, signing key and X-Wing key.
//!
//! Interim back end (DECISIONS N11, docs/m2-plan.md): software keys in a
//! root-only directory, 0600 files. The TPM back end replaces this in M3;
//! the rest of the agent sees only [`Identity`].

use crate::AgentError;
use crypto::e2e::AgentKemSecret;
use crypto::ident::IdentityKey;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

const ID_FILE: &str = "enrollment";
const IDENT_FILE: &str = "identity.key";
const KEM_FILE: &str = "kem.seed";

/// The enrolled host's keys.
pub struct Identity {
    /// Enrollment ID the vault assigned.
    pub id: [u8; 16],
    /// Signs attestation responses; also the TLS client key.
    pub ident: IdentityKey,
    /// Opens secrets the vault seals to this host.
    pub kem: AgentKemSecret,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &vaultd::pki::hex16(&self.id))
            .finish_non_exhaustive()
    }
}

fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), AgentError> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = dir.join(format!("{name}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| AgentError::State(format!("{}: {e}", tmp.display())))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| AgentError::State(e.to_string()))?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|e| AgentError::State(e.to_string()))
}

impl Identity {
    /// Fresh keys for enrollment `id`.
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn generate(id: [u8; 16]) -> Result<Self, AgentError> {
        Ok(Self {
            id,
            ident: IdentityKey::generate().map_err(|_| AgentError::Crypto)?,
            kem: AgentKemSecret::generate().map_err(|_| AgentError::Crypto)?,
        })
    }

    /// Save to `dir` (created 0700 if missing). Refuses to overwrite an
    /// existing identity.
    ///
    /// # Errors
    /// [`AgentError::State`].
    pub fn save(&self, dir: &Path) -> Result<(), AgentError> {
        use std::os::unix::fs::DirBuilderExt;
        if dir.join(ID_FILE).exists() {
            return Err(AgentError::State(format!(
                "{} already holds an enrollment",
                dir.display()
            )));
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| AgentError::State(e.to_string()))?;
        write_private(dir, IDENT_FILE, self.ident.expose_pkcs8())?;
        write_private(dir, KEM_FILE, self.kem.expose_seed())?;
        // Written last: its presence marks a complete identity.
        write_private(dir, ID_FILE, vaultd::pki::hex16(&self.id).as_bytes())
    }

    /// Load from `dir`.
    ///
    /// # Errors
    /// [`AgentError::State`], [`AgentError::Crypto`].
    pub fn load(dir: &Path) -> Result<Self, AgentError> {
        let read = |f: &str| {
            std::fs::read(dir.join(f))
                .map(Zeroizing::new)
                .map_err(|e| AgentError::State(format!("{}: {e}", dir.join(f).display())))
        };
        let id_text = read(ID_FILE)?;
        let id = core::str::from_utf8(&id_text)
            .ok()
            .and_then(|s| vaultd::pki::parse_hex16(s.trim()))
            .ok_or_else(|| AgentError::State("bad enrollment file".into()))?;
        Ok(Self {
            id,
            ident: IdentityKey::from_pkcs8(&read(IDENT_FILE)?).map_err(|_| AgentError::Crypto)?,
            kem: AgentKemSecret::from_seed(&read(KEM_FILE)?).map_err(|_| AgentError::Crypto)?,
        })
    }

    /// The first-enrollment evidence: `code | identity point | KEM key`.
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn evidence(&self, code: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut ev = code.to_vec();
        ev.extend_from_slice(&self.ident.public_key());
        ev.extend_from_slice(&self.kem.public_key().map_err(|_| AgentError::Crypto)?);
        Ok(ev)
    }

    /// Sign an attestation response: `id | nonce | SHA-512/256(evidence)`.
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn sign_attest(&self, nonce: &[u8; 32], evidence: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut t = self.id.to_vec();
        t.extend_from_slice(nonce);
        t.extend_from_slice(&crypto::hash::sha512_256(&[evidence]));
        self.ident
            .sign(vaultd::agents::ATTEST_LABEL, &t)
            .map_err(|_| AgentError::Crypto)
    }
}
