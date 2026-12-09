//! TLS transport (spec § Algorithms "Transport"): TLS 1.3 only, the hybrid
//! X25519MLKEM768 group only, AES-256-GCM or ChaCha20-Poly1305, and mutual
//! authentication against the internal CA. A classical-only or TLS 1.2 peer
//! fails the handshake (tools/pq-tls-probe checks the same configuration).
//!
//! M1 serves admin connections only: the client certificate must carry CN
//! `admin:<name>`. Agent connections arrive with enrollment (M2/M3).

use crate::admin::State;
use crate::ipc::KeeperClient;
use crate::pki::ADMIN_URI_PREFIX;
use crate::storage::Storage;
use proto::frame::{self, HEADER_LEN};
use proto::vault::{Error as ErrMsg, ErrorCode, VaultMsg};
use rustls::crypto::{CryptoProvider, aws_lc_rs as prov};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

/// Idle limit for one admin connection.
pub const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// Total time a client gets to finish the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// TLS setup failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    /// Certificate or key rejected by rustls.
    Config(String),
}

impl core::fmt::Display for TlsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Config(s) => write!(f, "tls config: {s}"),
        }
    }
}

impl std::error::Error for TlsError {}

/// The only provider vaultd uses: hybrid key exchange, AEAD suites from the spec.
#[must_use]
pub fn pq_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![prov::kx_group::X25519MLKEM768],
        cipher_suites: vec![
            prov::cipher_suite::TLS13_AES_256_GCM_SHA384,
            prov::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..prov::default_provider()
    })
}

fn roots(ca_der: &[u8]) -> Result<Arc<RootCertStore>, TlsError> {
    let mut r = RootCertStore::empty();
    r.add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| TlsError::Config(e.to_string()))?;
    Ok(Arc::new(r))
}

fn key(pkcs8: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()))
}

/// Server configuration: client certificates required, chained to the CA.
///
/// # Errors
/// [`TlsError::Config`].
pub fn server_config(
    ca_der: &[u8],
    cert_der: &[u8],
    key_pkcs8: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = pq_provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(roots(ca_der)?, provider.clone())
        .build()
        .map_err(|e| TlsError::Config(e.to_string()))?;
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            key(key_pkcs8),
        )
        .map_err(|e| TlsError::Config(e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// Client configuration for vaultctl: trusts only the internal CA.
///
/// # Errors
/// [`TlsError::Config`].
pub fn client_config(
    ca_der: &[u8],
    cert_der: &[u8],
    key_pkcs8: &[u8],
) -> Result<Arc<ClientConfig>, TlsError> {
    let cfg = ClientConfig::builder_with_provider(pq_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_root_certificates(roots(ca_der)?)
        .with_client_auth_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            key(key_pkcs8),
        )
        .map_err(|e| TlsError::Config(e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// The admin name from a verified client certificate: exactly one URI SAN
/// `urn:openvault:admin:<name>`.
#[must_use]
pub fn admin_name(cert_der: &[u8]) -> Option<String> {
    let uri = only_uri(cert_der)?;
    let name = uri.strip_prefix(ADMIN_URI_PREFIX)?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// The enrollment ID from an agent client certificate: exactly one URI SAN,
/// `urn:openvault:agent:<32 hex>`.
#[must_use]
pub fn agent_id(cert_der: &[u8]) -> Option<[u8; 16]> {
    let uri = only_uri(cert_der)?;
    crate::pki::parse_hex16(uri.strip_prefix(crate::pki::AGENT_URI_PREFIX)?)
}

/// The certificate's single URI SAN; `None` if it has none or several, so a
/// certificate can never be both an admin's and an agent's.
fn only_uri(cert_der: &[u8]) -> Option<String> {
    let der = CertificateDer::from(cert_der);
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    let mut names = cert.valid_uri_names();
    let first = names.next()?.to_owned();
    names.next().is_none().then_some(first)
}

/// Read one frame (header + payload) into a wiped-on-drop buffer.
///
/// # Errors
/// I/O errors; `InvalidData` for a bad header. `Ok(None)` on clean EOF.
pub fn read_frame(r: &mut impl Read) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut header = [0u8; HEADER_LEN];
    match r.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let (_, _, len) = frame::decode_header(&header)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let mut buf = Zeroizing::new(vec![0u8; HEADER_LEN.saturating_add(len)]);
    let (h, body) = buf.split_at_mut(HEADER_LEN);
    h.copy_from_slice(&header);
    r.read_exact(body)?;
    Ok(Some(buf))
}

fn send(w: &mut impl Write, msg: &VaultMsg) -> std::io::Result<()> {
    let bytes = msg
        .encode_frame()
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    w.write_all(&bytes)?;
    w.flush()
}

/// What the TLS frontend hands each authenticated request to: the keeper,
/// in-process ([`State`]) or over its channel ([`KeeperClient`]).
pub trait AdminHandler {
    /// Handle one request frame from `admin`; return the response frame.
    /// An error stops the frontend (the vault halted or the keeper is gone).
    ///
    /// # Errors
    /// I/O-style errors that end the connection and the frontend.
    fn handle_frame(
        &mut self,
        admin: &str,
        frame: &[u8],
        now: u64,
    ) -> std::io::Result<Zeroizing<Vec<u8>>>;
}

impl<S: Storage> AdminHandler for State<S> {
    fn handle_frame(
        &mut self,
        admin: &str,
        frame: &[u8],
        now: u64,
    ) -> std::io::Result<Zeroizing<Vec<u8>>> {
        if self.is_halted() {
            return Err(std::io::Error::other("vault halted"));
        }
        let reply = match VaultMsg::decode_frame(frame) {
            Ok(req) => self.handle(admin, req, now),
            Err(_) => VaultMsg::Error(ErrMsg {
                request_id: [0; 16],
                code: ErrorCode::BAD_REQUEST,
            }),
        };
        // Too large for one frame: answer with an error, as the keeper does.
        reply
            .encode_frame()
            .or_else(|_| {
                VaultMsg::Error(ErrMsg {
                    request_id: *reply.request_id(),
                    code: ErrorCode::UNAVAILABLE,
                })
                .encode_frame()
            })
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))
    }
}

impl<T: Read + Write> AdminHandler for KeeperClient<T> {
    fn handle_frame(
        &mut self,
        admin: &str,
        frame: &[u8],
        _now: u64,
    ) -> std::io::Result<Zeroizing<Vec<u8>>> {
        self.admin(admin, frame).map_err(std::io::Error::other)
    }
}

/// Serve one admin connection until EOF, error or timeout. The handshake,
/// the certificate check and every request run here; `handler` is shared
/// with other connections, one request at a time.
///
/// # Errors
/// I/O and TLS errors (the connection is dropped).
pub fn serve<H: AdminHandler + ?Sized>(
    tcp: TcpStream,
    cfg: Arc<ServerConfig>,
    handler: &Mutex<H>,
    now: impl Fn() -> u64,
) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    let conn = ServerConnection::new(cfg).map_err(std::io::Error::other)?;
    let mut tls = StreamOwned::new(conn, tcp);
    // An overall deadline, not just a per-read timeout, so slow
    // unauthenticated clients can't hold connection slots indefinitely.
    let start = std::time::Instant::now();
    while tls.conn.is_handshaking() {
        let left = HANDSHAKE_TIMEOUT
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
        tls.sock.set_read_timeout(Some(left))?;
        tls.conn.complete_io(&mut tls.sock)?;
    }
    tls.sock.set_read_timeout(Some(IO_TIMEOUT))?;
    let admin = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| admin_name(c))
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))?;
    while let Some(buf) = read_frame(&mut tls)? {
        let reply = {
            let mut h = handler
                .lock()
                .map_err(|_| std::io::Error::other("handler lock"))?;
            h.handle_frame(&admin, &buf, now())?
        };
        tls.write_all(&reply)?;
        tls.flush()?;
    }
    tls.conn.send_close_notify();
    let _ = tls.conn.complete_io(&mut tls.sock);
    Ok(())
}

/// A connected admin client (vaultctl).
pub struct Client {
    tls: StreamOwned<rustls::ClientConnection, TcpStream>,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Connect and complete the handshake.
    ///
    /// # Errors
    /// I/O, TLS or name errors.
    pub fn connect(
        tcp: TcpStream,
        cfg: Arc<ClientConfig>,
        server_name: &str,
    ) -> std::io::Result<Self> {
        tcp.set_read_timeout(Some(IO_TIMEOUT))?;
        tcp.set_write_timeout(Some(IO_TIMEOUT))?;
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let conn = rustls::ClientConnection::new(cfg, name).map_err(std::io::Error::other)?;
        let mut tls = StreamOwned::new(conn, tcp);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock)?;
        }
        Ok(Self { tls })
    }

    /// The negotiated key-exchange group (for tests and `vaultctl status`).
    #[must_use]
    pub fn kx_group(&self) -> Option<rustls::NamedGroup> {
        self.tls
            .conn
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name)
    }

    /// Send one request and wait for its response.
    ///
    /// # Errors
    /// I/O errors, EOF, or an undecodable response.
    pub fn call(&mut self, req: &VaultMsg) -> std::io::Result<VaultMsg> {
        send(&mut self.tls, req)?;
        let buf = read_frame(&mut self.tls)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        VaultMsg::decode_frame(&buf)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::State;
    use crate::pki::{Ca, generate_admin_key};
    use crate::service;
    use proto::vault::{AdminGet, AdminPut, AdminSimple};
    use proto::{SecretBytes, SecretName};
    use std::net::TcpListener;

    #[test]
    fn admin_over_hybrid_tls_end_to_end() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ca = Ca::generate(now).unwrap();
        let srv = ca.issue_server(&["vault.test".into()], now).unwrap();
        let (akey, spki) = generate_admin_key().unwrap();
        let acert = ca.issue_admin("alice", &spki, now).unwrap();
        assert_eq!(admin_name(&acert).as_deref(), Some("alice"));
        assert_eq!(admin_name(&srv.cert_der), None);

        let r: [u8; 8] = crypto::rng::array();
        let dir = std::env::temp_dir().join(format!("ov-tls-{}", u64::from_be_bytes(r)));
        let (_shares, vault) =
            service::initialise(&dir, 2, 3, now, &["vault.test".to_string()]).unwrap();
        let mut vault = vault;
        vault.set_admin_get(true);
        let state = Arc::new(Mutex::new(State::Unsealed(vault)));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let scfg = server_config(ca.cert_der(), &srv.cert_der, &srv.key_pkcs8).unwrap();
        let st = state.clone();
        let server = std::thread::spawn(move || {
            // Connection 1: admin. Connection 2: server cert used as a client cert.
            for _ in 0..2 {
                let (tcp, _) = listener.accept().unwrap();
                let _ = serve(tcp, scfg.clone(), &st, move || now);
            }
        });

        let ccfg = client_config(ca.cert_der(), &acert, &akey).unwrap();
        let mut c = Client::connect(TcpStream::connect(addr).unwrap(), ccfg, "vault.test").unwrap();
        assert_eq!(c.kx_group(), Some(rustls::NamedGroup::X25519MLKEM768));
        let name = SecretName::new("svc/token").unwrap();
        let put = VaultMsg::AdminPut(AdminPut {
            request_id: [1; 16],
            name: name.clone(),
            value: SecretBytes::from_slice(b"s3cret"),
        });
        assert!(matches!(c.call(&put).unwrap(), VaultMsg::AdminOk(_)));
        let get = VaultMsg::AdminGet(AdminGet {
            request_id: [2; 16],
            name,
            version: None,
        });
        match c.call(&get).unwrap() {
            VaultMsg::AdminSecretValue(v) => assert_eq!(v.value.expose(), b"s3cret"),
            other => panic!("{other:?}"),
        }
        let status = VaultMsg::AdminStatus(AdminSimple {
            request_id: [3; 16],
        });
        assert!(
            matches!(c.call(&status).unwrap(), VaultMsg::AdminStatusInfo(s) if !s.sealed && s.counter == 2)
        );
        drop(c);

        // A CA-signed certificate without an admin CN is refused after the handshake.
        let bad = client_config(ca.cert_der(), &srv.cert_der, &srv.key_pkcs8).unwrap();
        let res = Client::connect(TcpStream::connect(addr).unwrap(), bad, "vault.test")
            .and_then(|mut c| c.call(&status));
        assert!(res.is_err());
        server.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn classical_and_tls12_clients_are_refused() {
        use rustls::crypto::aws_lc_rs as prov;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ca = Ca::generate(now).unwrap();
        let srv = ca.issue_server(&["vault.test".into()], now).unwrap();
        let (akey, spki) = generate_admin_key().unwrap();
        let acert = ca.issue_admin("alice", &spki, now).unwrap();
        let scfg = server_config(ca.cert_der(), &srv.cert_der, &srv.key_pkcs8).unwrap();

        let classical = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![prov::kx_group::X25519, prov::kx_group::SECP256R1],
            ..prov::default_provider()
        });
        let roots = super::roots(ca.cert_der()).unwrap();
        let client_with = |versions: &[&'static rustls::SupportedProtocolVersion]| {
            Arc::new(
                ClientConfig::builder_with_provider(classical.clone())
                    .with_protocol_versions(versions)
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_client_auth_cert(vec![CertificateDer::from(acert.clone())], key(&akey))
                    .unwrap(),
            )
        };
        for cfg in [
            client_with(&[&rustls::version::TLS13]),
            client_with(&[&rustls::version::TLS12]),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let scfg = scfg.clone();
            let server = std::thread::spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let state = Mutex::new(State::Poisoned);
                serve::<State>(tcp, scfg, &state, || 0).is_err()
            });
            let res = Client::connect(TcpStream::connect(addr).unwrap(), cfg, "vault.test");
            assert!(res.is_err(), "non-hybrid client was accepted");
            assert!(
                server.join().unwrap(),
                "server accepted a non-hybrid handshake"
            );
        }
    }
}
