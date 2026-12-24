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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
///
/// `addr` and `name` are the primary. `alternates` are further nodes (a
/// standby), each with its own address and certificate name, all under the
/// same pinned CA. Enrollment and renewal try the node that last served
/// first, then the others in order, and move on only when a node can't
/// serve: unreachable, a TLS failure, or `UNAVAILABLE` or `SEALED` (an
/// unpromoted standby answers `UNAVAILABLE`). Any other answer, such as
/// `REVOKED` or `NEEDS_APPROVAL`, is the vault's and is final. The
/// long-lived connection goes to the node that just renewed.
#[derive(Debug, Clone, Default)]
pub struct Server {
    /// `host:port`.
    pub addr: String,
    /// Name in the server's certificate.
    pub name: String,
    /// The internal CA certificate (DER), pinned.
    pub ca_der: Vec<u8>,
    /// Further nodes, as (`host:port`, certificate name), in order.
    pub alternates: Vec<(String, String)>,
    /// The node that last served: 0 is `addr`, then `alternates`. Shared by
    /// clones.
    pub current: Arc<AtomicUsize>,
}

/// Whether `e` means "this node can't serve now, try another".
fn try_next(e: &AgentError) -> bool {
    match e {
        AgentError::Unreachable(_) | AgentError::Tls(_) => true,
        AgentError::Refused(c) => *c == ErrorCode::UNAVAILABLE || *c == ErrorCode::SEALED,
        _ => false,
    }
}

impl Server {
    /// How many nodes there are.
    #[must_use]
    pub fn nodes(&self) -> usize {
        self.alternates.len().saturating_add(1)
    }

    /// Node `i`'s address and certificate name.
    fn node(&self, i: usize) -> (&str, &str) {
        match i.checked_sub(1).and_then(|j| self.alternates.get(j)) {
            Some((a, n)) => (a, n),
            None => (&self.addr, &self.name),
        }
    }

    /// The node that last served, as (`host:port`, certificate name).
    #[must_use]
    pub fn serving(&self) -> (&str, &str) {
        self.node(self.current.load(Ordering::SeqCst))
    }

    /// `f` on each node in turn, from the one that last served, until one
    /// gives an answer that isn't [`try_next`]; that node becomes current.
    fn each<T>(&self, mut f: impl FnMut(usize) -> Result<T, AgentError>) -> Result<T, AgentError> {
        let n = self.nodes();
        let start = self
            .current
            .load(Ordering::SeqCst)
            .checked_rem(n)
            .unwrap_or(0);
        let mut last = AgentError::Unreachable("no vault node".into());
        for k in 0..n {
            let i = start.saturating_add(k).checked_rem(n).unwrap_or(0);
            match f(i) {
                Err(e) if try_next(&e) => last = e,
                done => {
                    self.current.store(i, Ordering::SeqCst);
                    return done;
                }
            }
        }
        Err(last)
    }

    fn tcp(addr: &str) -> Result<TcpStream, AgentError> {
        let t = TcpStream::connect(addr).map_err(|e| AgentError::Unreachable(e.to_string()))?;
        t.set_nodelay(true)
            .map_err(|e| AgentError::Unreachable(e.to_string()))?;
        Ok(t)
    }

    fn anonymous(&self, i: usize) -> Result<Client, AgentError> {
        let (addr, name) = self.node(i);
        let cfg = tls::anonymous_client_config(&self.ca_der)
            .map_err(|e| AgentError::Tls(e.to_string()))?;
        Client::connect(Self::tcp(addr)?, cfg, name)
            .map_err(|e| AgentError::Unreachable(e.to_string()))
    }
}

fn attest(c: &mut Client, ident: &Identity, code: Option<&[u8]>) -> Result<VaultMsg, AgentError> {
    let io = |e: std::io::Error| AgentError::Unreachable(e.to_string());
    let rid = crypto::rng::array();
    let ch = match c
        .call(&VaultMsg::Hello(Hello {
            request_id: rid,
            versions: vec![1],
            agent_version: AGENT_VERSION.into(),
            enrollment_id: Some(ident.id),
        }))
        .map_err(io)?
    {
        VaultMsg::AttestChallenge(ch) => ch,
        // A standby says UNAVAILABLE here; pass the vault's code on.
        VaultMsg::Error(e) => return Err(AgentError::Refused(e.code)),
        _ => return Err(AgentError::Refused(ErrorCode::BAD_REQUEST)),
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
    server.each(
        |i| match attest(&mut server.anonymous(i)?, ident, Some(code))? {
            VaultMsg::Error(e) => Err(AgentError::Refused(e.code)),
            _ => Err(AgentError::Refused(ErrorCode::BAD_REQUEST)),
        },
    )
}

/// Prove possession of the enrolled key and receive a 1-hour certificate.
///
/// # Errors
/// [`AgentError`]: `Refused(NEEDS_APPROVAL)` while the admin hasn't
/// approved, `Refused(REVOKED)` after revocation.
pub fn renew(server: &Server, ident: &Identity) -> Result<Vec<u8>, AgentError> {
    server.each(|i| match attest(&mut server.anonymous(i)?, ident, None)? {
        VaultMsg::CertIssue(c) => Ok(c.cert_der),
        VaultMsg::Error(e) => Err(AgentError::Refused(e.code)),
        _ => Err(AgentError::Refused(ErrorCode::BAD_REQUEST)),
    })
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
    /// Connect with the agent certificate to the node that last served
    /// ([`Server::serving`], the one [`renew`] just used) and start the
    /// worker. Pushes go to `cache`; `REVOKED` also sets `revoked`.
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
        let (addr, name) = server.serving();
        let name =
            ServerName::try_from(name.to_owned()).map_err(|e| AgentError::Tls(e.to_string()))?;
        let conn = ClientConnection::new(cfg, name).map_err(|e| AgentError::Tls(e.to_string()))?;
        let tcp = Server::tcp(addr)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn three() -> Server {
        Server {
            addr: "a:1".into(),
            name: "a".into(),
            alternates: vec![("b:1".into(), "b".into()), ("c:1".into(), "c".into())],
            ..Server::default()
        }
    }

    #[test]
    fn nodes_are_tried_in_order_and_the_one_that_serves_is_kept() {
        let s = three();
        assert_eq!((s.nodes(), s.serving()), (3, ("a:1", "a")));
        // a can't serve (down), b is an unpromoted standby, c serves.
        let mut seen = Vec::new();
        let r = s.each(|i| {
            seen.push(i);
            match i {
                0 => Err(AgentError::Unreachable("down".into())),
                1 => Err(AgentError::Refused(ErrorCode::UNAVAILABLE)),
                _ => Ok(i),
            }
        });
        assert_eq!((r, seen), (Ok(2), vec![0, 1, 2]));
        assert_eq!(s.serving(), ("c:1", "c"));
        // A clone shares it, and the next round starts at c.
        let mut seen = Vec::new();
        let _ = s.clone().each(|i| {
            seen.push(i);
            Ok(())
        });
        assert_eq!(seen, [2]);
    }

    #[test]
    fn the_vaults_own_answer_is_final() {
        let s = three();
        // b is up and says the host is revoked: c isn't asked.
        let mut seen = Vec::new();
        let r: Result<(), _> = s.each(|i| {
            seen.push(i);
            match i {
                0 => Err(AgentError::Tls("handshake".into())),
                _ => Err(AgentError::Refused(ErrorCode::REVOKED)),
            }
        });
        assert_eq!(
            (r, seen),
            (Err(AgentError::Refused(ErrorCode::REVOKED)), vec![0, 1])
        );
        assert_eq!(s.serving(), ("b:1", "b"));
        // A sealed node is skipped like an unreachable one.
        let r: Result<(), _> = s.each(|i| match i {
            1 => Err(AgentError::Refused(ErrorCode::SEALED)),
            _ => Err(AgentError::Unreachable("down".into())),
        });
        assert_eq!(r, Err(AgentError::Unreachable("down".into())));
        assert_eq!(
            s.serving(),
            ("b:1", "b"),
            "nothing served: current is unchanged"
        );
    }

    #[test]
    fn one_node_is_the_old_behaviour() {
        let s = Server {
            addr: "a:1".into(),
            name: "a".into(),
            ..Server::default()
        };
        let mut n = 0;
        let r: Result<(), _> = s.each(|_| {
            n += 1;
            Err(AgentError::Unreachable("down".into()))
        });
        assert_eq!((r.is_err(), n), (true, 1));
    }
}
