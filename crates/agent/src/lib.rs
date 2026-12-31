//! vault-agent (spec § vault-agent): enrolls the host, renews its 1-hour
//! certificate, keeps one connection to vaultd, caches secrets under leases
//! and answers local apps over a Unix socket.
//!
//! The vault decides access: the agent forwards each caller's claims with
//! every `FETCH`, and a cache entry is only ever served back to the same
//! caller it was released to.

pub mod broker;
pub mod cache;
#[cfg(any(unix, windows))]
pub mod caller;
pub mod identity;
pub mod link;
/// The local transport: a Unix socket, or the named pipe on Windows.
#[cfg(any(unix, windows))]
pub mod local;
pub mod se;

use cache::{Cache, Caller, Lookup};
use crypto::e2e;
use identity::Identity;
use link::{Link, Server};
use memlock::LockedBuf;
use proto::SecretName;
use proto::vault::{CallerClaims, ErrorCode, Fetch, VaultMsg};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Reconnect with a fresh certificate this often (certificates last 1 hour).
pub const RENEW_EVERY: Duration = Duration::from_mins(45);
/// Longest wait between reconnect attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// How long a cache miss waits for the vault connection to come up. An
/// agent that has just started (a package upgrade) connects within a
/// second or so; a fetch in that moment would otherwise be refused with
/// nothing cached to serve. A vault that stays unreachable still fails
/// the fetch, after this.
pub const CONNECT_GRACE: Duration = Duration::from_secs(3);

/// Agent failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// The vault can't be reached or didn't answer.
    Unreachable(String),
    /// The vault answered with an error.
    Refused(ErrorCode),
    /// TLS configuration.
    Tls(String),
    /// Key generation, signing or decryption failed.
    Crypto,
    /// Identity files.
    State(String),
    /// The local caller couldn't be identified.
    Caller(String),
}

impl core::fmt::Display for AgentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unreachable(s) => write!(f, "vault unreachable: {s}"),
            Self::Refused(c) => write!(f, "vault refused (code {})", c.0),
            Self::Tls(s) => write!(f, "tls: {s}"),
            Self::Crypto => f.write_str("cryptographic failure"),
            Self::State(s) => write!(f, "state: {s}"),
            Self::Caller(s) => write!(f, "caller: {s}"),
        }
    }
}

impl std::error::Error for AgentError {}

impl AgentError {
    /// The local-protocol error code for this failure.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Refused(c) => *c,
            Self::Unreachable(_) | Self::Tls(_) => ErrorCode::UNAVAILABLE,
            Self::Caller(_) => ErrorCode::DENIED,
            Self::Crypto | Self::State(_) => ErrorCode::INTERNAL,
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The running agent.
pub struct Agent {
    server: Server,
    ident: Identity,
    cache: Arc<Mutex<Cache>>,
    link: Mutex<Option<Link>>,
    revoked: Arc<AtomicBool>,
    refreshing: Mutex<HashSet<(String, Caller)>>,
    stop: AtomicBool,
}

impl core::fmt::Debug for Agent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Agent")
            .field("ident", &self.ident)
            .field("revoked", &self.is_revoked())
            .finish_non_exhaustive()
    }
}

impl Agent {
    /// An agent for an enrolled identity; call [`Agent::supervise`] to
    /// connect.
    ///
    /// # Errors
    /// [`AgentError::Crypto`] if the cache key can't be locked in memory.
    pub fn new(server: Server, ident: Identity) -> Result<Arc<Self>, AgentError> {
        Ok(Arc::new(Self {
            server,
            ident,
            cache: Arc::new(Mutex::new(Cache::new().map_err(|_| AgentError::Crypto)?)),
            link: Mutex::new(None),
            revoked: Arc::new(AtomicBool::new(false)),
            refreshing: Mutex::new(HashSet::new()),
            stop: AtomicBool::new(false),
        }))
    }

    /// Whether the vault revoked this host.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    /// Whether the vault connection is up.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.current_link().is_some_and(|l| l.is_alive())
    }

    /// Number of cached entries (tests, status).
    #[must_use]
    pub fn cached(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Ask [`Agent::supervise`] to return and close the connection.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(l) = self.current_link() {
            l.close();
        }
    }

    fn current_link(&self) -> Option<Link> {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Keep a certificate-authenticated connection up: renew, connect, and
    /// reconnect with a fresh certificate every [`RENEW_EVERY`] or when the
    /// connection drops. Returns after [`Agent::stop`].
    pub fn supervise(self: &Arc<Self>) {
        let mut backoff = Duration::from_secs(1);
        let mut since = Instant::now();
        while !self.stop.load(Ordering::SeqCst) {
            let up = self
                .current_link()
                .is_some_and(|l| l.is_alive() && since.elapsed() < RENEW_EVERY);
            if up || self.is_revoked() {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            match self.reconnect() {
                Ok(()) => {
                    since = Instant::now();
                    backoff = Duration::from_secs(1);
                }
                Err(AgentError::Refused(ErrorCode::REVOKED)) => self.revoke(),
                Err(e) => {
                    if e == AgentError::Refused(ErrorCode::ATTESTATION_FAILED) {
                        // The vault no longer trusts this host's state (a
                        // TPM host's boot measurements changed): its tier is
                        // none until an admin re-approves. Stop serving
                        // cached copies; keep retrying.
                        self.suspend();
                    }
                    eprintln!("vault-agent: {e}; retrying in {}s", backoff.as_secs());
                    let start = Instant::now();
                    while start.elapsed() < backoff && !self.stop.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                }
            }
        }
        if let Some(l) = self
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            l.close();
        }
    }

    /// Renew the certificate and swap in a new connection; the old one
    /// closes after the swap so in-flight requests finish.
    fn reconnect(&self) -> Result<(), AgentError> {
        let cert = link::renew(&self.server, &self.ident)?;
        let new = Link::connect(
            &self.server,
            &self.ident,
            &cert,
            self.cache.clone(),
            self.revoked.clone(),
        )?;
        let old = self
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(new);
        if let Some(o) = old {
            if !o.is_alive() {
                // Pushes sent while the link was down were missed: drop the
                // cache rather than serve copies the vault may have
                // invalidated. (A planned renewal keeps the old link up until
                // the new one is connected, so nothing is missed then.)
                self.cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .purge();
            }
            o.close();
        }
        Ok(())
    }

    /// Drop the cache and the current link, but keep trying to renew.
    fn suspend(&self) {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .purge();
        if let Some(l) = self
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            l.close();
        }
    }

    fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .purge();
    }

    /// Fetch `name` for `caller`: from the cache within the lease, otherwise
    /// from the vault. Past soft expiry the cached copy is served and
    /// refreshed in the background; past hard expiry, or after revocation,
    /// the request fails closed.
    ///
    /// # Errors
    /// [`AgentError`]; see [`AgentError::code`] for the local error code.
    pub fn fetch(
        self: &Arc<Self>,
        name: &SecretName,
        caller: &Caller,
    ) -> Result<(u64, LockedBuf), AgentError> {
        if self.is_revoked() {
            return Err(AgentError::Refused(ErrorCode::REVOKED));
        }
        let hit = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name.as_str(), caller, now());
        match hit {
            Lookup::Fresh(v, b) => Ok((v, b)),
            Lookup::Stale(v, b) => {
                self.refresh_in_background(name, caller);
                Ok((v, b))
            }
            Lookup::Miss => self.fetch_remote(name, caller),
        }
    }

    fn refresh_in_background(self: &Arc<Self>, name: &SecretName, caller: &Caller) {
        let key = (name.as_str().to_owned(), caller.clone());
        if !self
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone())
        {
            return;
        }
        let (me, n, c, k) = (self.clone(), name.clone(), caller.clone(), key.clone());
        let spawned = std::thread::Builder::new()
            .name("vault-refresh".into())
            .spawn(move || {
                // A refusal drops the entry inside fetch_remote; an
                // unreachable vault leaves it to serve until hard expiry.
                let _ = me.fetch_remote(&n, &c);
                me.refreshing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&k);
            });
        if spawned.is_err() {
            self.refreshing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
        }
    }

    /// The live connection, waiting up to `grace` for one (not after a
    /// revocation or a stop).
    fn wait_for_link(&self, grace: Duration) -> Result<Link, AgentError> {
        let start = Instant::now();
        loop {
            if let Some(l) = self.current_link().filter(Link::is_alive) {
                return Ok(l);
            }
            if self.is_revoked() || self.stop.load(Ordering::SeqCst) || start.elapsed() >= grace {
                return Err(AgentError::Unreachable("not connected".into()));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn fetch_remote(
        &self,
        name: &SecretName,
        caller: &Caller,
    ) -> Result<(u64, LockedBuf), AgentError> {
        let link = self.wait_for_link(CONNECT_GRACE)?;
        let generation = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .generation();
        let rid: [u8; 16] = crypto::rng::array();
        let reply = link.call(&VaultMsg::Fetch(Fetch {
            request_id: rid,
            name: name.clone(),
            version: None,
            claims: CallerClaims {
                account: caller.account.clone(),
                app_name: caller.app.clone(),
                exe_path: caller.exe.clone(),
                exe_hash: Vec::new(),
            },
        }))?;
        match reply {
            VaultMsg::Secret(s) if s.name == *name => {
                let ctx = e2e::Context {
                    request_id: &rid,
                    enrollment_id: &self.ident.id,
                    name: name.as_str(),
                    version: s.version,
                };
                let value = e2e::open_from_vault(&self.ident.kem, &ctx, &s.wrapped)
                    .map_err(|_| AgentError::Crypto)?;
                self.cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .put(
                        generation,
                        name.as_str(),
                        caller,
                        s.version,
                        value.as_slice(),
                        s.soft_expiry,
                        s.hard_expiry,
                    )
                    .map_err(|_| AgentError::Crypto)?;
                Ok((s.version, value))
            }
            VaultMsg::Error(e) => {
                if e.code == ErrorCode::REVOKED {
                    self.revoke();
                } else if e.code != ErrorCode::UNAVAILABLE && e.code != ErrorCode::SEALED {
                    // Refused now: stop serving any cached copy to this caller.
                    self.cache
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .forget(name.as_str(), caller);
                }
                Err(AgentError::Refused(e.code))
            }
            _ => Err(AgentError::Refused(ErrorCode::BAD_REQUEST)),
        }
    }
}
