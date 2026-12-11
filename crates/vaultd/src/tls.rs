//! TLS transport (spec § Algorithms "Transport"): TLS 1.3 only, the hybrid
//! X25519MLKEM768 group only, AES-256-GCM or ChaCha20-Poly1305, and mutual
//! authentication against the internal CA. A classical-only or TLS 1.2 peer
//! fails the handshake (tools/pq-tls-probe checks the same configuration).
//!
//! A client certificate, when present, must chain to the CA and carry exactly
//! one URI SAN: an admin's or an agent's. Without one, a connection may only
//! enroll or renew (see `session::Principal`).

use crate::admin::State;
use crate::ipc::KeeperClient;
use crate::pki::ADMIN_URI_PREFIX;
use crate::session::{Principal, Push, Reply, Target};
use crate::storage::Storage;
use proto::frame::{self, HEADER_LEN};
use proto::vault::{Error as ErrMsg, ErrorCode, VaultMsg};
use rustls::crypto::{CryptoProvider, aws_lc_rs as prov};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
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

/// Server configuration: client certificates optional, and chained to the
/// CA when present.
///
/// # Errors
/// [`TlsError::Config`].
pub fn server_config(
    ca_der: &[u8],
    cert_der: &[u8],
    key_pkcs8: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = pq_provider();
    // Client certificates are optional: enrollment and expired-certificate
    // renewal arrive without one (docs/m2-plan.md). What a connection may do
    // depends on the certificate it presents.
    let verifier = WebPkiClientVerifier::builder_with_provider(roots(ca_der)?, provider.clone())
        .allow_unauthenticated()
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

/// The collector's server configuration: a client certificate from the
/// internal CA is required (the caller then checks it is the logger's).
///
/// # Errors
/// [`TlsError::Config`].
pub fn collector_server_config(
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

/// A verified client certificate is the logger's: exactly one URI SAN,
/// [`crate::pki::LOGGER_URI`].
#[must_use]
pub fn is_logger(cert_der: &[u8]) -> bool {
    only_uri(cert_der).is_some_and(|u| u == crate::pki::LOGGER_URI)
}

/// A verified client certificate is a primary's node certificate:
/// exactly one URI SAN, [`crate::pki::NODE_URI`].
#[must_use]
pub fn is_node(cert_der: &[u8]) -> bool {
    only_uri(cert_der).is_some_and(|u| u == crate::pki::NODE_URI)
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

/// Client configuration whose certificate key signs outside rustls (a TPM
/// or Secure Enclave key, through `signer`).
///
/// # Errors
/// [`TlsError::Config`].
pub fn client_config_with_signer(
    ca_der: &[u8],
    cert_der: &[u8],
    signer: Arc<dyn rustls::sign::SigningKey>,
) -> Result<Arc<ClientConfig>, TlsError> {
    #[derive(Debug)]
    struct One(Arc<rustls::sign::CertifiedKey>);
    impl rustls::client::ResolvesClientCert for One {
        fn resolve(
            &self,
            _hints: &[&[u8]],
            _schemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
        fn has_certs(&self) -> bool {
            true
        }
    }
    let ck = rustls::sign::CertifiedKey::new(vec![CertificateDer::from(cert_der.to_vec())], signer);
    let cfg = ClientConfig::builder_with_provider(pq_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_root_certificates(roots(ca_der)?)
        .with_client_cert_resolver(Arc::new(One(Arc::new(ck))));
    Ok(Arc::new(cfg))
}

/// Client configuration without a client certificate: enrollment and
/// renewal of an expired certificate.
///
/// # Errors
/// [`TlsError::Config`].
pub fn anonymous_client_config(ca_der: &[u8]) -> Result<Arc<ClientConfig>, TlsError> {
    let cfg = ClientConfig::builder_with_provider(pq_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_root_certificates(roots(ca_der)?)
        .with_no_client_auth();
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

/// What the TLS frontend hands each request to: the keeper, in-process
/// ([`State`]) or over its channel ([`KeeperClient`]).
pub trait Handler {
    /// Handle one request frame from `who`; return the reply and pushes.
    /// An error stops the frontend (the vault halted or the keeper is gone).
    ///
    /// # Errors
    /// I/O-style errors that end the connection and the frontend.
    fn request(&mut self, who: &Principal, frame: &[u8], now: u64) -> std::io::Result<Reply>;

    /// One enrollment holds sessions from two addresses: revoke it.
    ///
    /// # Errors
    /// As for [`Handler::request`].
    fn clone_detected(&mut self, id: &[u8; 16], now: u64) -> std::io::Result<Vec<Push>>;
}

impl<S: Storage> Handler for State<S> {
    fn request(&mut self, who: &Principal, frame: &[u8], now: u64) -> std::io::Result<Reply> {
        if self.is_halted() {
            return Err(std::io::Error::other("vault halted"));
        }
        let (reply, pushes) = match VaultMsg::decode_frame(frame) {
            Ok(req) => self.dispatch(who, req, now),
            Err(_) => (
                VaultMsg::Error(ErrMsg {
                    request_id: [0; 16],
                    code: ErrorCode::BAD_REQUEST,
                }),
                Vec::new(),
            ),
        };
        // Too large for one frame: answer with an error, as the keeper does.
        let frame = reply
            .encode_frame()
            .or_else(|_| {
                VaultMsg::Error(ErrMsg {
                    request_id: *reply.request_id(),
                    code: ErrorCode::UNAVAILABLE,
                })
                .encode_frame()
            })
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        Ok(Reply { frame, pushes })
    }

    fn clone_detected(&mut self, id: &[u8; 16], now: u64) -> std::io::Result<Vec<Push>> {
        Ok(State::clone_detected(self, id, now))
    }
}

impl<T: Read + Write> Handler for KeeperClient<T> {
    fn request(&mut self, who: &Principal, frame: &[u8], _now: u64) -> std::io::Result<Reply> {
        KeeperClient::request(self, who, frame).map_err(std::io::Error::other)
    }

    fn clone_detected(&mut self, id: &[u8; 16], _now: u64) -> std::io::Result<Vec<Push>> {
        KeeperClient::clone_detected(self, id).map_err(std::io::Error::other)
    }
}

/// How often an agent session checks for pushes while idle.
pub const AGENT_POLL: Duration = Duration::from_millis(50);
/// Longest agent session: its certificate's life plus slack. The agent
/// reconnects with a renewed certificate.
pub const AGENT_SESSION_MAX: Duration = Duration::from_secs(crate::pki::AGENT_CERT_SECS + 300);

struct Session {
    sid: u64,
    peer: IpAddr,
    tx: mpsc::Sender<Vec<u8>>,
}

/// Address changes within [`CLONE_WINDOW`] that mark an enrollment as cloned.
pub const CLONE_MOVES: usize = 4;
/// Window for counting address changes.
pub const CLONE_WINDOW: Duration = Duration::from_secs(600);
/// Most concurrent connections without a client certificate, so enrollment
/// traffic can never take every slot from admins and agents.
pub const MAX_ANONYMOUS: usize = 32;
/// Total life of a connection without a client certificate.
pub const ANON_DEADLINE: Duration = Duration::from_secs(30);
/// Requests one anonymous connection may make (HELLO + ATTEST, twice).
pub const ANON_REQUESTS: usize = 4;

#[derive(Default)]
struct HubState {
    next_sid: u64,
    sessions: HashMap<[u8; 16], Vec<Session>>,
    /// Recent address changes per enrollment.
    moves: HashMap<[u8; 16], Vec<(std::time::Instant, IpAddr)>>,
    anonymous: usize,
}

/// What registering an agent session found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Serve it (older sessions from other addresses were told to close).
    Serve,
    /// The enrollment keeps moving between addresses: two hosts share it.
    Clone,
}

/// Live agent sessions, for pushes and clone detection.
#[derive(Default)]
pub struct Hub {
    inner: Mutex<HubState>,
}

impl core::fmt::Debug for Hub {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Hub")
    }
}

/// A slot for a connection without a client certificate; freed on drop.
struct AnonSlot<'a>(&'a Hub);

impl Drop for AnonSlot<'_> {
    fn drop(&mut self) {
        let mut g = self.0.lock();
        g.anonymous = g.anonymous.saturating_sub(1);
    }
}

impl Hub {
    fn lock(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn anonymous_slot(&self) -> Option<AnonSlot<'_>> {
        let mut g = self.lock();
        if g.anonymous >= MAX_ANONYMOUS {
            return None;
        }
        g.anonymous = g.anonymous.saturating_add(1);
        Some(AnonSlot(self))
    }

    /// Register a session. A host that reconnects from a new address (DHCP,
    /// NAT, a dead old session) replaces its older sessions, which are told
    /// to close. Only an enrollment that keeps moving between addresses —
    /// [`CLONE_MOVES`] changes within [`CLONE_WINDOW`] — is judged cloned.
    fn register(&self, id: [u8; 16], peer: IpAddr) -> (u64, mpsc::Receiver<Vec<u8>>, Verdict) {
        let (tx, rx) = mpsc::channel();
        let mut g = self.lock();
        g.next_sid = g.next_sid.wrapping_add(1);
        let sid = g.next_sid;
        let list = g.sessions.entry(id).or_default();
        let moved = list.iter().any(|s| s.peer != peer);
        for s in list.iter().filter(|s| s.peer != peer) {
            // An empty frame tells the session to close.
            let _ = s.tx.send(Vec::new());
        }
        list.retain(|s| s.peer == peer);
        list.push(Session { sid, peer, tx });
        let mut verdict = Verdict::Serve;
        if moved {
            let now = std::time::Instant::now();
            let m = g.moves.entry(id).or_default();
            m.retain(|(t, _)| now.duration_since(*t) < CLONE_WINDOW);
            m.push((now, peer));
            if m.len() >= CLONE_MOVES {
                verdict = Verdict::Clone;
            }
        }
        (sid, rx, verdict)
    }

    fn unregister(&self, id: &[u8; 16], sid: u64) {
        let mut g = self.lock();
        if let Some(list) = g.sessions.get_mut(id) {
            list.retain(|s| s.sid != sid);
            if list.is_empty() {
                g.sessions.remove(id);
            }
        }
        // Forget old move history so the map can't grow without bound.
        let now = std::time::Instant::now();
        g.moves
            .retain(|_, m| m.iter().any(|(t, _)| now.duration_since(*t) < CLONE_WINDOW));
    }

    /// Queue pushes for their sessions.
    pub fn deliver(&self, pushes: &[Push]) {
        if pushes.is_empty() {
            return;
        }
        let g = self.lock();
        for p in pushes {
            match p.target {
                Target::AllAgents => {
                    for s in g.sessions.values().flatten() {
                        let _ = s.tx.send(p.frame.clone());
                    }
                }
                Target::Agent(id) => {
                    for s in g.sessions.get(&id).into_iter().flatten() {
                        let _ = s.tx.send(p.frame.clone());
                    }
                }
            }
        }
    }

    /// Number of live agent sessions (tests, status).
    #[must_use]
    pub fn sessions(&self) -> usize {
        self.lock().sessions.values().map(Vec::len).sum()
    }
}

fn principal_of(conn: &ServerConnection) -> std::io::Result<Principal> {
    let Some(cert) = conn.peer_certificates().and_then(|c| c.first()) else {
        return Ok(Principal::Anonymous);
    };
    if let Some(name) = admin_name(cert) {
        return Ok(Principal::Admin {
            name,
            cert: crate::admins::fingerprint(cert),
        });
    }
    if let Some(id) = agent_id(cert) {
        return Ok(Principal::Agent(id));
    }
    // The keeper refuses it unless this vault is a standby.
    if is_node(cert) {
        return Ok(Principal::Node);
    }
    // A CA-signed certificate that is neither: refuse.
    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
}

/// Split one complete frame off the front of `buf`, if there is one.
fn take_frame(buf: &mut Zeroizing<Vec<u8>>) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(header) = buf.get(..HEADER_LEN) else {
        return Ok(None);
    };
    let (_, _, len) = frame::decode_header(header)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let total = HEADER_LEN.saturating_add(len);
    if buf.len() < total {
        return Ok(None);
    }
    let out = Zeroizing::new(buf.get(..total).unwrap_or_default().to_vec());
    buf.drain(..total);
    Ok(Some(out))
}

/// Serve one connection until EOF, error or timeout. The handshake, the
/// certificate check and every request run here; `handler` is shared with
/// other connections, one request at a time.
///
/// # Errors
/// I/O and TLS errors (the connection is dropped).
pub fn serve<H: Handler + ?Sized>(
    tcp: TcpStream,
    cfg: Arc<ServerConfig>,
    handler: &Mutex<H>,
    hub: &Hub,
    now: impl Fn() -> u64,
) -> std::io::Result<()> {
    let peer = tcp.peer_addr()?.ip();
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
    let who = principal_of(&tls.conn)?;
    let call = |frame: &[u8]| -> std::io::Result<Reply> {
        let mut h = handler
            .lock()
            .map_err(|_| std::io::Error::other("handler lock"))?;
        h.request(&who, frame, now())
    };
    if let Principal::Agent(id) = who {
        let (sid, rx, verdict) = hub.register(id, peer);
        let res = if verdict == Verdict::Clone {
            let pushes = {
                let mut h = handler
                    .lock()
                    .map_err(|_| std::io::Error::other("handler lock"))?;
                h.clone_detected(&id, now())
            };
            hub.deliver(&pushes.unwrap_or_default());
            // Let the REVOKED push reach this session too, then close.
            while let Ok(f) = rx.try_recv() {
                if !f.is_empty() {
                    let _ = tls.write_all(&f);
                }
            }
            let _ = tls.flush();
            Ok(())
        } else {
            agent_loop(&mut tls, &rx, hub, call)
        };
        hub.unregister(&id, sid);
        res?;
    } else {
        // Without a certificate: a small pool, a total deadline and a few
        // requests (enroll or renew), so these can't hold every slot.
        let anon = matches!(who, Principal::Anonymous);
        let _slot = if anon {
            Some(
                hub.anonymous_slot()
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::ConnectionRefused))?,
            )
        } else {
            None
        };
        let mut served = 0usize;
        loop {
            if anon {
                let left = ANON_DEADLINE
                    .checked_sub(start.elapsed())
                    .filter(|d| !d.is_zero() && served < ANON_REQUESTS)
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
                tls.sock.set_read_timeout(Some(left.min(IO_TIMEOUT)))?;
            }
            let Some(buf) = read_frame(&mut tls)? else {
                break;
            };
            served = served.saturating_add(1);
            let reply = call(&buf)?;
            tls.write_all(&reply.frame)?;
            tls.flush()?;
            hub.deliver(&reply.pushes);
        }
    }
    tls.conn.send_close_notify();
    let _ = tls.conn.complete_io(&mut tls.sock);
    Ok(())
}

/// An agent session: requests from the agent interleaved with pushes.
fn agent_loop(
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
    rx: &mpsc::Receiver<Vec<u8>>,
    hub: &Hub,
    call: impl Fn(&[u8]) -> std::io::Result<Reply>,
) -> std::io::Result<()> {
    tls.sock.set_read_timeout(Some(AGENT_POLL))?;
    let start = std::time::Instant::now();
    let mut buf = Zeroizing::new(Vec::new());
    let mut tmp = Zeroizing::new([0u8; 16 * 1024]);
    while start.elapsed() < AGENT_SESSION_MAX {
        let mut wrote = false;
        while let Ok(f) = rx.try_recv() {
            if f.is_empty() {
                // Replaced by a newer session of the same host.
                tls.flush()?;
                return Ok(());
            }
            tls.write_all(&f)?;
            wrote = true;
        }
        if wrote {
            tls.flush()?;
        }
        match tls.read(tmp.as_mut_slice()) {
            Ok(0) => return Ok(()),
            Ok(n) => buf.extend_from_slice(tmp.get(..n).unwrap_or_default()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
        while let Some(frame) = take_frame(&mut buf)? {
            let reply = call(&frame)?;
            tls.write_all(&reply.frame)?;
            tls.flush()?;
            hub.deliver(&reply.pushes);
        }
    }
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

    /// Wait for one unsolicited frame (a push), up to `timeout`.
    ///
    /// # Errors
    /// I/O errors (including the timeout), EOF, or an undecodable frame.
    pub fn recv(&mut self, timeout: Duration) -> std::io::Result<VaultMsg> {
        self.tls.sock.set_read_timeout(Some(timeout))?;
        let res = read_frame(&mut self.tls)
            .and_then(|b| b.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof)));
        self.tls.sock.set_read_timeout(Some(IO_TIMEOUT))?;
        VaultMsg::decode_frame(&res?)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::State;
    use crate::pki::{Ca, generate_admin_key};
    use crate::service;
    use proto::SecretName;
    use proto::vault::AdminSimple;
    use std::net::TcpListener;

    /// Only the logger's certificate is the logger's: not an admin's, not
    /// a server's, not an agent's (the collector admits it alone).
    #[test]
    fn only_the_logger_certificate_is_the_logger() {
        let ca = Ca::generate(1_800_000_000).unwrap();
        let logger = ca.issue_logger(1_800_000_000).unwrap();
        assert!(is_logger(&logger.cert_der));
        assert_eq!(admin_name(&logger.cert_der), None);
        assert_eq!(agent_id(&logger.cert_der), None);
        let (_k, spki) = generate_admin_key().unwrap();
        let admin = ca.issue_admin("logger", &spki, 1_800_000_000).unwrap();
        assert!(!is_logger(&admin));
        let srv = ca
            .issue_server(&["log.test".into()], 1_800_000_000)
            .unwrap();
        assert!(!is_logger(&srv.cert_der));
        // A P-256 SPKI is a 26-byte prefix and the point.
        let pt = spki[26..].to_vec();
        let agent = ca.issue_agent(&[1; 16], &pt, 1_800_000_000).unwrap();
        assert!(!is_logger(&agent));
        // The node certificate is the node, and nothing else.
        let node = ca.issue_node(1_800_000_000).unwrap();
        assert!(is_node(&node.cert_der));
        assert!(!is_logger(&node.cert_der));
        assert!(!is_node(&logger.cert_der));
        assert_eq!(admin_name(&node.cert_der), None);
        assert_eq!(agent_id(&node.cert_der), None);
        for other in [&admin, &srv.cert_der, &agent] {
            assert!(!is_node(other));
        }
    }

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
        // The TLS certificate comes from a test CA; requests are signed with
        // a certificate from the vault's own CA, which the keeper checks.
        let signer_cert = vault.issue_admin("alice", &spki, now).unwrap();
        let state = Arc::new(Mutex::new(State::Unsealed(
            vault,
            crate::agents::Agents::new(),
        )));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let scfg = server_config(ca.cert_der(), &srv.cert_der, &srv.key_pkcs8).unwrap();
        let st = state.clone();
        let server = std::thread::spawn(move || {
            // Connection 1: admin. Connection 2: server cert used as a client cert.
            for _ in 0..2 {
                let (tcp, _) = listener.accept().unwrap();
                let _ = serve(tcp, scfg.clone(), &st, &Hub::default(), move || now);
            }
        });

        let ccfg = client_config(ca.cert_der(), &acert, &akey).unwrap();
        let mut c = Client::connect(TcpStream::connect(addr).unwrap(), ccfg, "vault.test").unwrap();
        assert_eq!(c.kx_group(), Some(rustls::NamedGroup::X25519MLKEM768));
        let name = SecretName::new("svc/token").unwrap();
        let put = crate::adminseal::signed_with(
            &akey,
            &signer_cert,
            crate::adminseal::put_message(
                &crate::adminseal::KeeperPub::load(&dir).unwrap(),
                [1; 16],
                name.clone(),
                b"s3cret",
                now,
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(c.call(&put).unwrap(), VaultMsg::AdminOk(_)));
        let list = VaultMsg::AdminList(proto::vault::AdminList {
            request_id: [2; 16],
            prefix: "svc/".into(),
            after: None,
        });
        match c.call(&list).unwrap() {
            VaultMsg::AdminListResult(l) => {
                assert_eq!(l.entries.len(), 1);
                assert_eq!(l.entries[0].name, name);
            }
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
                serve::<State>(tcp, scfg, &state, &Hub::default(), || 0).is_err()
            });
            let res = Client::connect(TcpStream::connect(addr).unwrap(), cfg, "vault.test");
            assert!(res.is_err(), "non-hybrid client was accepted");
            assert!(
                server.join().unwrap(),
                "server accepted a non-hybrid handshake"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one end-to-end scenario")]
    fn agent_enrolls_fetches_and_gets_pushes() {
        use crate::agents::ATTEST_LABEL;
        use crypto::e2e::{self, AgentKemSecret};
        use crypto::ident::IdentityKey;
        use proto::vault::{
            AdminApproveOp, AdminById, AdminEnrollApproval, AdminEnrollBegin, AdminPolicyPush,
            AdminSimple, AttestResponse, CallerClaims, EvidenceKind, Fetch, Hello,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let r: [u8; 8] = crypto::rng::array();
        let dir = std::env::temp_dir().join(format!("ov-tls-agent-{}", u64::from_be_bytes(r)));
        let (_shares, mut vault) =
            service::initialise(&dir, 2, 3, now, &["vault.test".to_string()]).unwrap();
        // The vault's own CA signs agent certificates, so serve with its files.
        let read = |f: &str| std::fs::read(dir.join(f)).unwrap();
        let ca_der = read(service::CA_CERT);
        let (akey, spki) = generate_admin_key().unwrap();
        let acert = vault.issue_admin("alice", &spki, now).unwrap();
        let (bkey, bspki) = generate_admin_key().unwrap();
        let bcert = vault.issue_admin("bob", &bspki, now).unwrap();
        let state = Arc::new(Mutex::new(State::Unsealed(
            vault,
            crate::agents::Agents::new(),
        )));
        let hub = Arc::new(Hub::default());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let scfg =
            server_config(&ca_der, &read(service::TLS_CERT), &read(service::TLS_KEY)).unwrap();
        let (st, h2) = (state.clone(), hub.clone());
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let (scfg, st, h2) = (scfg.clone(), st.clone(), h2.clone());
                std::thread::spawn(move || {
                    let _ = serve(tcp.unwrap(), scfg, &st, &h2, move || now);
                });
            }
        });
        let connect = |cfg| Client::connect(TcpStream::connect(addr).unwrap(), cfg, "vault.test");
        let mut admin = connect(client_config(&ca_der, &acert, &akey).unwrap()).unwrap();

        // Admin starts an enrollment and pushes a policy.
        let VaultMsg::AdminEnrollCode(code) = admin
            .call(
                &crate::adminseal::signed_with(
                    &akey,
                    &acert,
                    VaultMsg::AdminEnrollBegin(AdminEnrollBegin {
                        request_id: [1; 16],
                        hostname: "web01".into(),
                        max_tier: proto::vault::Tier::T3,
                        issued_at: now,
                        auth: crate::adminseal::unsigned(),
                    }),
                )
                .unwrap(),
            )
            .unwrap()
        else {
            panic!("no code");
        };
        let id = code.enrollment_id;
        let policy =
            br#"secret "app/key" { allow host web01 account "svc" tier T3 lease soft 5m hard 1h }"#;
        let VaultMsg::AdminPendingOp(op) = admin
            .call(&VaultMsg::AdminPolicyPush(AdminPolicyPush {
                request_id: [2; 16],
                policy: policy.to_vec(),
                issued_at: now,
                auth: crate::adminsig::sign(
                    &akey,
                    &acert,
                    crate::adminsig::POLICY_LABEL,
                    &crate::adminsig::policy_message(now, policy),
                )
                .unwrap(),
            }))
            .unwrap()
        else {
            panic!("policy push is not pending");
        };
        // A second admin reviews and approves it over their own connection.
        let mut bob = connect(client_config(&ca_der, &bcert, &bkey).unwrap()).unwrap();
        let VaultMsg::AdminOpList(list) = bob
            .call(&VaultMsg::AdminOpsPending(AdminSimple {
                request_id: [2; 16],
            }))
            .unwrap()
        else {
            panic!("no op list");
        };
        let review = list.entries.first().unwrap().review;
        assert!(matches!(
            bob.call(&VaultMsg::AdminApprove(AdminApproveOp {
                request_id: [2; 16],
                op_id: op.op_id,
                review,
                auth: crate::adminsig::sign(
                    &bkey,
                    &bcert,
                    crate::ops::APPROVE_OP_LABEL,
                    &crate::ops::approve_op_message(&op.op_id, &review),
                )
                .unwrap(),
            }))
            .unwrap(),
            VaultMsg::AdminOk(_)
        ));
        // sys/ names are the vault's own.
        let sys_put = crate::adminseal::signed_with(
            &akey,
            &acert,
            crate::adminseal::put_message(
                &crate::adminseal::KeeperPub::load(&dir).unwrap(),
                [3; 16],
                SecretName::new("sys/policy").unwrap(),
                b"x",
                now,
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            matches!(admin.call(&sys_put).unwrap(), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );

        // The host enrolls without a client certificate.
        let ident = IdentityKey::generate().unwrap();
        let kem = AgentKemSecret::generate().unwrap();
        let attest = |c: &mut Client, evidence: Vec<u8>| {
            let VaultMsg::AttestChallenge(ch) = c
                .call(&VaultMsg::Hello(Hello {
                    request_id: [4; 16],
                    versions: vec![1],
                    agent_version: "test".into(),
                    enrollment_id: Some(id),
                }))
                .unwrap()
            else {
                panic!("no challenge");
            };
            let mut t = id.to_vec();
            t.extend_from_slice(&ch.nonce);
            t.extend_from_slice(&crypto::hash::sha512_256(&[&evidence]));
            c.call(&VaultMsg::AttestResponse(AttestResponse {
                request_id: [5; 16],
                nonce: ch.nonce,
                kind: EvidenceKind::Possession,
                quote: ident.sign(ATTEST_LABEL, &t).unwrap(),
                event_log: Vec::new(),
                enrollment_evidence: evidence,
                activation: Vec::new(),
            }))
            .unwrap()
        };
        let anon = || connect(anonymous_client_config(&ca_der).unwrap()).unwrap();
        let mut ev = code.code.expose().to_vec();
        ev.extend_from_slice(&ident.public_key());
        ev.extend_from_slice(&kem.public_key().unwrap());
        assert!(
            matches!(attest(&mut anon(), ev), VaultMsg::Error(e) if e.code == ErrorCode::NEEDS_APPROVAL)
        );
        // Anonymous callers can't fetch or administer.
        let fetch = |rid: [u8; 16]| {
            VaultMsg::Fetch(Fetch {
                request_id: rid,
                name: SecretName::new("app/key").unwrap(),
                version: None,
                claims: CallerClaims {
                    account: "svc".into(),
                    app_name: "app".into(),
                    exe_path: "/usr/local/bin/app".into(),
                    exe_hash: Vec::new(),
                },
            })
        };
        assert!(
            matches!(anon().call(&fetch([6; 16])).unwrap(), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        assert!(
            matches!(anon().call(&sys_put).unwrap(), VaultMsg::Error(e) if e.code == ErrorCode::BAD_REQUEST)
        );

        // Admin approves that key; the host renews and receives its certificate.
        let fp = crate::adminsig::key_fingerprint(&ident.public_key());
        let VaultMsg::AdminEnrollList(list) = admin
            .call(&VaultMsg::AdminEnrollPending(proto::vault::AdminSimple {
                request_id: [8; 16],
            }))
            .unwrap()
        else {
            panic!("no pending list");
        };
        let review = list
            .entries
            .iter()
            .find(|e| e.enrollment_id == id)
            .unwrap()
            .review;
        assert!(matches!(
            admin
                .call(&VaultMsg::AdminEnrollApprove(AdminEnrollApproval {
                    request_id: [7; 16],
                    id,
                    key_fingerprint: fp,
                    auth: crate::adminsig::sign(
                        &akey,
                        &acert,
                        crate::adminsig::APPROVE_LABEL,
                        &crate::adminsig::approve_message(
                            &id,
                            &fp,
                            "web01",
                            proto::vault::Tier::T3,
                            &review,
                        ),
                    )
                    .unwrap(),
                }))
                .unwrap(),
            VaultMsg::AdminOk(_)
        ));
        let VaultMsg::CertIssue(cert) = attest(&mut anon(), Vec::new()) else {
            panic!("no certificate");
        };

        // With its certificate the agent fetches, then sees INVALIDATE.
        let agent_cfg = client_config(&ca_der, &cert.cert_der, ident.expose_pkcs8()).unwrap();
        let mut agent = connect(agent_cfg.clone()).unwrap();
        let put = crate::adminseal::signed_with(
            &akey,
            &acert,
            crate::adminseal::put_message(
                &crate::adminseal::KeeperPub::load(&dir).unwrap(),
                [8; 16],
                SecretName::new("app/key").unwrap(),
                b"v1",
                now,
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(admin.call(&put).unwrap(), VaultMsg::AdminOk(_)));
        let rid = [9; 16];
        let VaultMsg::Secret(sec) = agent.call(&fetch(rid)).unwrap() else {
            panic!("no secret");
        };
        let ctx = e2e::Context {
            request_id: &rid,
            enrollment_id: &id,
            name: "app/key",
            version: sec.version,
        };
        assert_eq!(
            e2e::open_from_vault(&kem, &ctx, &sec.wrapped)
                .unwrap()
                .as_slice(),
            b"v1"
        );
        let rotate = crate::adminseal::signed_with(
            &akey,
            &acert,
            crate::adminseal::put_message(
                &crate::adminseal::KeeperPub::load(&dir).unwrap(),
                [10; 16],
                SecretName::new("app/key").unwrap(),
                b"v2",
                now,
                true,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(admin.call(&rotate).unwrap(), VaultMsg::AdminOk(_)));
        match agent.recv(Duration::from_secs(5)).unwrap() {
            VaultMsg::Invalidate(inv) => assert_eq!(inv.entries[0].name.as_str(), "app/key"),
            other => panic!("{other:?}"),
        }

        // Revocation is pushed to the agent's session.
        assert!(matches!(
            admin
                .call(
                    &crate::adminseal::signed_with(
                        &akey,
                        &acert,
                        VaultMsg::AdminEnrollRevoke(AdminById {
                            request_id: [11; 16],
                            id,
                            issued_at: now,
                            auth: crate::adminseal::unsigned(),
                        }),
                    )
                    .unwrap(),
                )
                .unwrap(),
            VaultMsg::AdminOk(_)
        ));
        assert!(matches!(
            agent.recv(Duration::from_secs(5)).unwrap(),
            VaultMsg::Revoked(_)
        ));
        assert!(
            matches!(agent.call(&fetch([12; 16])).unwrap(), VaultMsg::Error(e) if e.code == ErrorCode::REVOKED)
        );
        drop(agent);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while hub.sessions() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(hub.sessions(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hub_replaces_moved_sessions_and_flags_flapping() {
        let hub = Hub::default();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let (_s1, rx1, v1) = hub.register([1; 16], a);
        let (_s2, rx2, v2) = hub.register([1; 16], a);
        assert_eq!(
            (v1, v2),
            (Verdict::Serve, Verdict::Serve),
            "same address: reconnect"
        );
        assert_eq!(hub.sessions(), 2);
        // The host moved: older sessions are told to close, not revoked.
        let (s3, rx3, v3) = hub.register([1; 16], b);
        assert_eq!(v3, Verdict::Serve);
        assert_eq!(rx1.try_recv().unwrap(), Vec::<u8>::new());
        assert_eq!(rx2.try_recv().unwrap(), Vec::<u8>::new());
        assert_eq!(hub.sessions(), 1);
        hub.deliver(&[Push {
            target: Target::Agent([1; 16]),
            frame: vec![1],
        }]);
        assert_eq!(rx3.try_recv().unwrap(), vec![1]);
        hub.unregister(&[1; 16], s3);
        // Two hosts fighting over one identity keep moving it: flagged.
        let mut last = Verdict::Serve;
        for i in 0..CLONE_MOVES {
            let (_, _, v) = hub.register([1; 16], if i % 2 == 0 { a } else { b });
            last = v;
        }
        assert_eq!(last, Verdict::Clone);
        // Anonymous slots are capped and released.
        let slots: Vec<_> = (0..MAX_ANONYMOUS)
            .map(|_| hub.anonymous_slot().unwrap())
            .collect();
        assert!(hub.anonymous_slot().is_none());
        drop(slots);
        assert!(hub.anonymous_slot().is_some());
    }
}
