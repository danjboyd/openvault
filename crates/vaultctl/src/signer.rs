//! Where an admin's key lives (M3 step 7, DECISIONS N27).
//!
//! vaultctl uses the admin key twice: for the TLS client certificate, and
//! to sign operations the keeper checks itself (N13). Both go through
//! [`AdminSigner`], so a hardware back end (YubiKey PIV over PC/SC: slot 9a
//! for TLS, 9c for signatures) changes only this module. The software key
//! file from M1 is the only back end until that hardware is in hand; a
//! `piv:` key path is reserved for it and refused for now.

use proto::vault::AdminAuth;
use std::net::TcpStream;
use vaultd::tls::Client;
use zeroize::Zeroizing;

/// An admin's key and certificate.
pub trait AdminSigner {
    /// Sign an admin message under `label` (the keeper verifies it).
    ///
    /// # Errors
    /// The back end failed to sign.
    fn sign(&self, label: &str, msg: &[u8]) -> Result<AdminAuth, String>;

    /// Open a hybrid-TLS connection authenticated as this admin.
    ///
    /// # Errors
    /// Configuration or handshake failure.
    fn connect(&self, ca_der: &[u8], tcp: TcpStream, server_name: &str) -> Result<Client, String>;
}

/// The M1 software key: a PKCS#8 P-256 key file (mode 0600) and the
/// certificate `vaultd init` issued for it.
pub struct SoftwareKey {
    key: Zeroizing<Vec<u8>>,
    cert: Vec<u8>,
}

impl AdminSigner for SoftwareKey {
    fn sign(&self, label: &str, msg: &[u8]) -> Result<AdminAuth, String> {
        vaultd::adminsig::sign(&self.key, &self.cert, label, msg).map_err(|e| e.to_string())
    }

    fn connect(&self, ca_der: &[u8], tcp: TcpStream, server_name: &str) -> Result<Client, String> {
        let cfg =
            vaultd::tls::client_config(ca_der, &self.cert, &self.key).map_err(|e| e.to_string())?;
        Client::connect(tcp, cfg, server_name).map_err(|e| format!("handshake: {e}"))
    }
}

/// The signer for a key path (`-K`) and certificate path (`-C`).
///
/// # Errors
/// Unreadable files, or a back end that isn't built.
pub fn open(key_path: &str, cert_path: &str) -> Result<Box<dyn AdminSigner>, String> {
    if key_path.starts_with("piv:") {
        return Err(format!(
            "{key_path}: the YubiKey PIV back end is not built yet (it needs hardware to test)"
        ));
    }
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    Ok(Box::new(SoftwareKey {
        key: Zeroizing::new(read(key_path)?),
        cert: read(cert_path)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_software_key_signs_what_the_keeper_verifies() {
        let ca = vaultd::pki::Ca::generate(1_800_000_000).unwrap();
        let (key, spki) = vaultd::pki::generate_admin_key().unwrap();
        let cert = ca.issue_admin("alice", &spki, 1_800_000_000).unwrap();
        let s = SoftwareKey {
            key: Zeroizing::new(key.to_vec()),
            cert,
        };
        let auth = s.sign("admin-op", b"message").unwrap();
        let who =
            vaultd::adminsig::verify(ca.cert_der(), &auth, "admin-op", b"message", 1_800_000_001);
        assert_eq!(who.as_deref(), Some("alice"));
        assert!(
            vaultd::adminsig::verify(ca.cert_der(), &auth, "admin-op", b"other", 1_800_000_001)
                .is_none()
        );
    }

    #[test]
    fn piv_paths_are_reserved() {
        assert!(open("piv:9c", "x.crt").err().unwrap().contains("not built"));
    }
}
