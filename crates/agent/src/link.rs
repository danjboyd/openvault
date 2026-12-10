//! The agent's connection to vaultd (spec § vault-agent: "keeps one
//! connection to the vault").
//!
//! [`renew`] and [`enroll`] use short anonymous connections. [`Link`] is the
//! long-lived, certificate-authenticated connection: one worker thread owns
//! the TLS stream, sends queued requests, matches replies to waiting callers
//! by request ID, and applies `INVALIDATE` and `REVOKED` pushes to the cache
//! the moment they arrive.

use crate::AgentError;
use crate::cache::Cache;
use crate::identity::Identity;
use proto::frame::{self, HEADER_LEN};
use proto::vault::{AttestResponse, ErrorCode, Hello, VaultMsg};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use vaultd::tls::{self, Client};
use zeroize::Zeroizing;

/// How long a caller waits for the vault's reply.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Worker poll interval while idle.
const POLL: Duration = Duration::from_millis(20);
/// Local protocol version this agent speaks.
const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where the vault is and how to recognise it.
#[derive(Debug, Clone)]
pub struct Server {
    /// `host:port`.
    pub addr: String,
    /// Name in the server's certificate.
    pub name: String,
    /// The internal CA certificate (DER), pinned.
    pub ca_der: Vec<u8>,
}

impl Server {
    fn tcp(&self) -> Result<TcpStream, AgentError> {
        let t =
            TcpStream::connect(&self.addr).map_err(|e| AgentError::Unreachable(e.to_string()))?;
        t.set_nodelay(true)
            .map_err(|e| AgentError::Unreachable(e.to_string()))?;
        Ok(t)
    }

    fn anonymous(&self) -> Result<Client, AgentError> {
        let cfg = tls::anonymous_client_config(&self.ca_der)
            .map_err(|e| AgentError::Tls(e.to_string()))?;
        Client::connect(self.tcp()?, cfg, &self.name)
            .map_err(|e| AgentError::Unreachable(e.to_string()))
    }
}

fn attest(c: &mut Client, ident: &Identity, code: Option<&[u8]>) -> Result<VaultMsg, AgentError> {
    let io = |e: std::io::Error| AgentError::Unreachable(e.to_string());
    let rid = crypto::rng::array();
    let VaultMsg::AttestChallenge(ch) = c
        .call(&VaultMsg::Hello(Hello {
            request_id: rid,
            versions: vec![1],
            agent_version: AGENT_VERSION.into(),
            enrollment_id: Some(ident.id),
        }))
        .map_err(io)?
    else {
        return Err(AgentError::Refused(ErrorCode::BAD_REQUEST));
    };
    let (kind, quote, evidence) = ident.attest_response(&ch.nonce, code)?;
    let mut resp = AttestResponse {
        request_id: crypto::rng::array(),
        nonce: ch.nonce,
        kind,
        quote,
        event_log: Vec::new(),
        enrollment_evidence: evidence.to_vec(),
        activation: Vec::new(),
    };
    let reply = c
        .call(&VaultMsg::AttestResponse(resp.clone()))
        .map_err(io)?;
    // A TPM enrollment: prove the AK is in the TPM holding the EK, then
    // send the same response again with the recovered credential.
    let VaultMsg::AttestCredential(cred) = reply else {
        return Ok(reply);
    };
    if cred.nonce != ch.nonce || code.is_none() {
        return Err(AgentError::Refused(ErrorCode::BAD_REQUEST));
    }
    resp.request_id = crypto::rng::array();
    resp.activation = ident.activate(&cred.blob)?.to_vec();
    let reply = c.call(&VaultMsg::AttestResponse(resp)).map_err(io)?;
    if matches!(reply, VaultMsg::AttestCredential(_)) {
        return Err(AgentError::Refused(ErrorCode::BAD_REQUEST));
    }
    Ok(reply)
}

/// First enrollment with the admin's one-time code. On success the host
/// waits for admin approval (`NEEDS_APPROVAL` is the expected answer).
///
/// # Errors
/// [`AgentError`]; `Refused(NEEDS_APPROVAL)` means "submitted".
pub fn enroll(server: &Server, ident: &Identity, code: &[u8]) -> Result<(), AgentError> {
    match attest(&mut server.anonymous()?, ident, Some(code))? {
        VaultMsg::Error(e) => Err(AgentError::Refused(e.code)),
        _ => Err(AgentError::Refused(ErrorCode::BAD_REQUEST)),
    }
}

/// Prove possession of the enrolled key and receive a 1-hour certificate.
///
/// # Errors
/// [`AgentError`]: `Refused(NEEDS_APPROVAL)` while the admin hasn't
/// approved, `Refused(REVOKED)` after revocation.
pub fn renew(server: &Server, ident: &Identity) -> Result<Vec<u8>, AgentError> {
    match attest(&mut server.anonymous()?, ident, None)? {
        VaultMsg::CertIssue(c) => Ok(c.cert_der),
        VaultMsg::Error(e) => Err(AgentError::Refused(e.code)),
        _ => Err(AgentError::Refused(ErrorCode::BAD_REQUEST)),
    }
}

/// Waiting callers by request ID, with when they started waiting.
type Pending = HashMap<[u8; 16], (std::time::Instant, mpsc::Sender<VaultMsg>)>;
/// A queued request: frame, request ID, where to send the reply.
type Outgoing = (Zeroizing<Vec<u8>>, [u8; 16], mpsc::Sender<VaultMsg>);

struct Shared {
    out: Mutex<Option<mpsc::Sender<Outgoing>>>,
    alive: AtomicBool,
}

/// The long-lived certificate-authenticated connection.
#[derive(Clone)]
pub struct Link {
    shared: Arc<Shared>,
}

impl core::fmt::Debug for Link {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Link")
            .field("alive", &self.is_alive())
            .finish()
    }
}

impl Link {
    /// Connect with the agent certificate and start the worker. Pushes go
    /// to `cache`; `REVOKED` also sets `revoked`.
    ///
    /// # Errors
    /// [`AgentError`].
    pub fn connect(
        server: &Server,
        ident: &Identity,
        cert_der: &[u8],
        cache: Arc<Mutex<Cache>>,
        revoked: Arc<AtomicBool>,
    ) -> Result<Self, AgentError> {
        let cfg =
            tls::client_config_with_signer(&server.ca_der, cert_der, ident.ident.tls_signer()?)
                .map_err(|e| AgentError::Tls(e.to_string()))?;
        let name = ServerName::try_from(server.name.clone())
            .map_err(|e| AgentError::Tls(e.to_string()))?;
        let conn = ClientConnection::new(cfg, name).map_err(|e| AgentError::Tls(e.to_string()))?;
        let tcp = server.tcp()?;
        tcp.set_read_timeout(Some(tls::HANDSHAKE_TIMEOUT))
            .map_err(|e| AgentError::Unreachable(e.to_string()))?;
        let mut s = StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            s.conn
                .complete_io(&mut s.sock)
                .map_err(|e| AgentError::Tls(e.to_string()))?;
        }
        s.sock
            .set_read_timeout(Some(POLL))
            .map_err(|e| AgentError::Unreachable(e.to_string()))?;
        let (tx, rx) = mpsc::channel();
        let shared = Arc::new(Shared {
            out: Mutex::new(Some(tx)),
            alive: AtomicBool::new(true),
        });
        let sh = shared.clone();
        std::thread::Builder::new()
            .name("vault-link".into())
            .spawn(move || {
                let _ = worker(&mut s, &rx, &cache, &revoked);
                sh.alive.store(false, Ordering::SeqCst);
                if let Ok(mut g) = sh.out.lock() {
                    g.take();
                }
                s.conn.send_close_notify();
                let _ = s.conn.complete_io(&mut s.sock);
            })
            .map_err(|e| AgentError::State(e.to_string()))?;
        Ok(Self { shared })
    }

    /// Whether the connection is still up.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.shared.alive.load(Ordering::SeqCst)
    }

    /// Close the connection (the worker notices within one poll).
    pub fn close(&self) {
        if let Ok(mut g) = self.shared.out.lock() {
            g.take();
        }
    }

    /// Send `msg` and wait for the reply with the same request ID.
    ///
    /// # Errors
    /// [`AgentError::Unreachable`] if the link is down or the vault doesn't
    /// answer in time.
    pub fn call(&self, msg: &VaultMsg) -> Result<VaultMsg, AgentError> {
        let frame = msg
            .encode_frame()
            .map_err(|_| AgentError::Refused(ErrorCode::BAD_REQUEST))?;
        let (tx, rx) = mpsc::channel();
        {
            let g = self
                .shared
                .out
                .lock()
                .map_err(|_| AgentError::Unreachable("link lock".into()))?;
            g.as_ref()
                .ok_or_else(|| AgentError::Unreachable("not connected".into()))?
                .send((frame, *msg.request_id(), tx))
                .map_err(|_| AgentError::Unreachable("not connected".into()))?;
        }
        rx.recv_timeout(CALL_TIMEOUT)
            .map_err(|_| AgentError::Unreachable("no reply from the vault".into()))
    }
}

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

fn worker(
    s: &mut StreamOwned<ClientConnection, TcpStream>,
    rx: &mpsc::Receiver<Outgoing>,
    cache: &Mutex<Cache>,
    revoked: &AtomicBool,
) -> std::io::Result<()> {
    let mut pending = Pending::new();
    let mut buf = Zeroizing::new(Vec::new());
    let mut tmp = Zeroizing::new([0u8; 16 * 1024]);
    loop {
        // Queue outgoing requests.
        loop {
            match rx.try_recv() {
                Ok((frame, rid, reply)) => {
                    s.write_all(&frame)?;
                    pending.insert(rid, (std::time::Instant::now(), reply));
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        s.flush()?;
        // Callers give up after CALL_TIMEOUT; forget them so the map stays
        // bounded even if the vault never answers some request.
        pending.retain(|_, (t, _)| t.elapsed() < CALL_TIMEOUT);
        match s.read(tmp.as_mut_slice()) {
            Ok(0) => return Ok(()),
            Ok(n) => buf.extend_from_slice(tmp.get(..n).unwrap_or_default()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e),
        }
        while let Some(f) = take_frame(&mut buf)? {
            let msg = VaultMsg::decode_frame(&f)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
            match msg {
                VaultMsg::Invalidate(inv) => {
                    let mut c = cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for e in &inv.entries {
                        c.invalidate(e.name.as_str());
                    }
                }
                VaultMsg::Revoked(_) => {
                    revoked.store(true, Ordering::SeqCst);
                    cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .purge();
                }
                other => {
                    if let Some((_, tx)) = pending.remove(other.request_id()) {
                        let _ = tx.send(other);
                    }
                }
            }
        }
    }
}
