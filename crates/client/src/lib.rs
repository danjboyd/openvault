//! vault-client: the Rust core every language library wraps (spec § Client
//! libraries).
//!
//! ```no_run
//! let secret = vault_client::fetch("db/prod/password")?;
//! secret.expose(|pw| {
//!     // use pw; it is valid only inside this closure
//!     # let _ = pw;
//! });
//! # Ok::<(), vault_client::Error>(())
//! ```
//!
//! - The plaintext lives only in a page-aligned, locked, wipe-on-drop buffer
//!   ([`memlock::LockedBuf`]); the bytes are read from the socket straight
//!   into it.
//! - [`Secret`] exposes bytes only inside [`Secret::expose`]. It has no
//!   `Clone`, `Copy`, `Display` or serialization, and its `Debug` is
//!   redacted (spec § Client libraries, rules 1–3).
//! - Every failure is an error; there is no empty or default secret.
//! - Synchronous: `fetch` blocks for one local round trip (plus one network
//!   round trip in the agent on a cache miss).

use memlock::LockedBuf;
use proto::frame::{self, HEADER_LEN, MsgType};
use proto::local::{LocalFetch, LocalMsg};
use proto::{MAX_SECRET, SecretName};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// The connection to the agent. On Windows this becomes the named pipe
/// `\\.\pipe\vault-agent`, with a check that the pipe's server is the
/// agent's service (docs/m5-plan.md step 3). Until then, connecting there
/// fails closed.
#[cfg(unix)]
type Stream = UnixStream;
#[cfg(not(unix))]
type Stream = std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

/// Where the agent listens on Linux (spec § Local protocol).
#[cfg(target_os = "linux")]
pub const DEFAULT_SOCKET: &str = "/run/vault-agent/agent.sock";
/// Where the agent listens on macOS (spec § Local protocol) and on the
/// BSDs, which have no `/run` (the OpenBSD rc script uses this path).
#[cfg(all(unix, not(target_os = "linux")))]
pub const DEFAULT_SOCKET: &str = "/var/run/vault-agent/agent.sock";
/// The agent's named pipe.
#[cfg(windows)]
pub const DEFAULT_SOCKET: &str = r"\\.\pipe\vault-agent";
/// Environment variable naming the account the agent runs as (Windows):
/// the pipe must be owned by it. Default `NT SERVICE\vault-agent`.
#[cfg(windows)]
pub const AGENT_ACCOUNT_ENV: &str = "OPENVAULT_AGENT_ACCOUNT";
/// Environment variable that overrides [`DEFAULT_SOCKET`].
pub const SOCKET_ENV: &str = "OPENVAULT_AGENT_SOCKET";
/// How long to wait for the agent (a cache miss costs one vault round trip).
pub const TIMEOUT: Duration = Duration::from_secs(15);
/// How long a connect keeps trying while the agent's socket is missing or
/// refuses, in a folder that exists: the agent restarting (a package
/// upgrade) takes about a second, and a fetch in that moment would
/// otherwise fail. A socket folder that doesn't exist fails at once.
pub const RESTART_GRACE: Duration = Duration::from_secs(3);

/// Why a fetch failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The secret name is not valid.
    BadName,
    /// The agent's socket could not be reached or the connection failed.
    Agent(String),
    /// The agent or vault refused; the protocol error code.
    Refused(u16),
    /// The agent sent something malformed.
    Protocol,
    /// Locked memory or randomness was unavailable.
    Memory,
    /// The secret was wiped in place ([`Secret::clear`]).
    Cleared,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadName => f.write_str("invalid secret name"),
            Self::Agent(s) => write!(f, "vault-agent: {s}"),
            Self::Refused(c) => write!(f, "refused ({})", describe(*c)),
            Self::Protocol => f.write_str("malformed reply from vault-agent"),
            Self::Memory => f.write_str("cannot allocate locked memory"),
            Self::Cleared => f.write_str("the secret was wiped"),
        }
    }
}

impl std::error::Error for Error {}

/// A short description of a protocol error code.
#[must_use]
pub fn describe(code: u16) -> &'static str {
    use proto::vault::ErrorCode as E;
    match proto::vault::ErrorCode(code) {
        E::DENIED => "access denied",
        E::NOT_FOUND => "no such secret",
        E::REVOKED => "host revoked",
        E::UNAVAILABLE => "vault unavailable",
        E::SEALED => "vault sealed",
        E::BAD_REQUEST => "bad request",
        _ => "error",
    }
}

/// A fetched secret. The bytes are reachable only through
/// [`Secret::expose`] and are wiped when it is dropped.
///
/// It can't be cloned, copied or printed (rule 3):
///
/// ```compile_fail
/// fn f(s: &vault_client::Secret) -> vault_client::Secret { s.clone() }
/// ```
///
/// ```compile_fail
/// fn f(s: &vault_client::Secret) -> String { format!("{s}") }
/// ```
///
/// ```compile_fail
/// fn f(s: vault_client::Secret) -> (vault_client::Secret, vault_client::Secret) { (s, s) }
/// ```
///
/// and the slice can't escape the closure (rule 2):
///
/// ```compile_fail
/// fn f(s: &vault_client::Secret) -> &[u8] { s.expose(|b| b) }
/// ```
pub struct Secret {
    version: u64,
    buf: LockedBuf,
    /// Wiped in place by [`Secret::clear`].
    cleared: bool,
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Secret(version {}, redacted)", self.version)
    }
}

impl Secret {
    /// The secret's version.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Always false: an empty secret is never returned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Run `f` with the plaintext. The slice is valid only for the call;
    /// this is the only way to reach the bytes.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(self.buf.as_slice())
    }

    /// Copy the secret into an ordinary `String`, for an API that insists on
    /// one.
    ///
    /// **This leaves an unwipeable copy** in ordinary memory, which may be
    /// swapped, dumped or kept after free. Prefer [`Secret::expose`].
    ///
    /// # Errors
    /// [`Error::Protocol`] if the secret is not UTF-8; [`Error::Cleared`]
    /// after [`Secret::clear`].
    pub fn expose_as_str_unsafe(&self) -> Result<String, Error> {
        if self.cleared {
            return Err(Error::Cleared);
        }
        core::str::from_utf8(self.buf.as_slice())
            .map(str::to_owned)
            .map_err(|_| Error::Protocol)
    }

    /// Zero the bytes in place, keeping the buffer mapped. For a binding
    /// whose views may outlive the secret's scope: they then read zeros,
    /// and the buffer is released later, when the last view is gone.
    ///
    /// Afterwards [`Secret::expose`] sees zeros and
    /// [`Secret::expose_as_str_unsafe`] fails with [`Error::Cleared`]. Not
    /// for ordinary callers: drop the secret instead.
    #[doc(hidden)]
    pub fn clear(&mut self) {
        zeroize::Zeroize::zeroize(self.buf.as_mut_slice());
        self.cleared = true;
    }

    /// Wipe and release now (dropping does the same).
    pub fn wipe(self) {
        drop(self);
    }
}

/// The socket path: `$OPENVAULT_AGENT_SOCKET`, else [`DEFAULT_SOCKET`].
#[must_use]
pub fn socket_path() -> PathBuf {
    std::env::var_os(SOCKET_ENV).map_or_else(|| PathBuf::from(DEFAULT_SOCKET), PathBuf::from)
}

/// Fetch `name` through the agent at [`socket_path`].
///
/// # Errors
/// [`Error`].
pub fn fetch(name: &str) -> Result<Secret, Error> {
    Client::connect(&socket_path())?.fetch(name)
}

/// A connection to the agent, reusable for many fetches. Fetches from
/// several threads take turns on the one connection.
#[derive(Debug)]
pub struct Client {
    stream: Mutex<Stream>,
    /// Set after an I/O or protocol error: the stream may be mid-frame, so
    /// every later call on this client fails fast (connect again).
    broken: AtomicBool,
}

impl Client {
    /// Connect to the agent's socket.
    ///
    /// # Errors
    /// [`Error::Agent`].
    #[cfg(not(any(unix, windows)))]
    pub fn connect(path: &Path) -> Result<Self, Error> {
        let _ = (path, TIMEOUT);
        Err(Error::Agent("no agent transport on this system".into()))
    }

    /// Connect to the agent's named pipe, refusing a pipe that isn't owned
    /// by the agent's account (`$OPENVAULT_AGENT_ACCOUNT`, else
    /// `NT SERVICE\vault-agent`): another process that created the name
    /// first can't serve us. No I/O timeout yet on Windows (docs/m5-plan.md).
    ///
    /// # Errors
    /// [`Error::Agent`].
    #[cfg(windows)]
    pub fn connect(path: &Path) -> Result<Self, Error> {
        let account = std::env::var(AGENT_ACCOUNT_ENV)
            .unwrap_or_else(|_| platform_win::pipe::DEFAULT_AGENT_ACCOUNT.to_owned());
        Self::connect_owned_by(path, &account)
    }

    /// As [`connect`](Self::connect), with the pipe's expected owner given
    /// directly (an agent running under another account, such as a
    /// developer's own, or the test agent).
    ///
    /// # Errors
    /// [`Error::Agent`].
    #[cfg(windows)]
    pub fn connect_owned_by(path: &Path, account: &str) -> Result<Self, Error> {
        let _ = TIMEOUT;
        let name = path
            .to_str()
            .ok_or_else(|| Error::Agent("pipe name is not UTF-8".into()))?;
        let stream = platform_win::pipe::connect(name, account)
            .map_err(|e| Error::Agent(format!("{name}: {e}")))?;
        Ok(Self {
            stream: Mutex::new(stream),
            broken: AtomicBool::new(false),
        })
    }

    /// Connect to the agent's socket.
    ///
    /// # Errors
    /// [`Error::Agent`].
    #[cfg(unix)]
    pub fn connect(path: &Path) -> Result<Self, Error> {
        let stream = connect_unix(path, RESTART_GRACE)
            .map_err(|e| Error::Agent(format!("{}: {e}", path.display())))?;
        stream
            .set_read_timeout(Some(TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(TIMEOUT)))
            .map_err(|e| Error::Agent(e.to_string()))?;
        Ok(Self {
            stream: Mutex::new(stream),
            broken: AtomicBool::new(false),
        })
    }

    fn stream(&self) -> Result<std::sync::MutexGuard<'_, Stream>, Error> {
        // A poisoned lock means a fetch panicked mid-frame: treat the
        // connection as broken.
        let g = self.stream.lock().map_err(|_| {
            self.broken.store(true, Ordering::SeqCst);
            Error::Agent("connection broken; connect again".into())
        })?;
        if self.broken.load(Ordering::SeqCst) {
            return Err(Error::Agent("connection broken; connect again".into()));
        }
        Ok(g)
    }

    /// Mark the connection broken after an I/O or protocol error.
    fn check<T>(&self, r: Result<T, Error>) -> Result<T, Error> {
        if matches!(r, Err(Error::Agent(_) | Error::Protocol)) {
            self.broken.store(true, Ordering::SeqCst);
        }
        r
    }

    /// Fetch `name`.
    ///
    /// # Errors
    /// [`Error`]. After an I/O or protocol error the connection is broken:
    /// every later call on this client fails; connect again.
    pub fn fetch(&self, name: &str) -> Result<Secret, Error> {
        let name = SecretName::new(name).map_err(|_| Error::BadName)?;
        let mut rid = [0u8; 16];
        getrandom::fill(&mut rid).map_err(|_| Error::Memory)?;
        let req = LocalMsg::Fetch(LocalFetch {
            request_id: rid,
            name,
        })
        .encode_frame()
        .map_err(|_| Error::BadName)?;
        let io = |e: std::io::Error| Error::Agent(e.to_string());
        let mut stream = self.stream()?;
        let r = stream
            .write_all(&req)
            .map_err(io)
            .and_then(|()| read_reply(&mut stream, &rid));
        self.check(r)
    }

    /// Check that the agent answers.
    ///
    /// # Errors
    /// [`Error`].
    pub fn ping(&self) -> Result<(), Error> {
        let mut stream = self.stream()?;
        let r = Self::ping_on(&mut stream);
        self.check(r)
    }

    fn ping_on(stream: &mut Stream) -> Result<(), Error> {
        let mut rid = [0u8; 16];
        getrandom::fill(&mut rid).map_err(|_| Error::Memory)?;
        let req = LocalMsg::Ping(proto::local::LocalPing { request_id: rid })
            .encode_frame()
            .map_err(|_| Error::Protocol)?;
        let io = |e: std::io::Error| Error::Agent(e.to_string());
        stream.write_all(&req).map_err(io)?;
        let mut header = [0u8; HEADER_LEN];
        stream.read_exact(&mut header).map_err(io)?;
        let (_, _, len) = frame::decode_header(&header).map_err(|_| Error::Protocol)?;
        let mut whole = Zeroizing::new(vec![0u8; HEADER_LEN.saturating_add(len)]);
        let (h, body) = whole.split_at_mut(HEADER_LEN);
        h.copy_from_slice(&header);
        stream.read_exact(body).map_err(io)?;
        match LocalMsg::decode_frame(&whole).map_err(|_| Error::Protocol)? {
            LocalMsg::Ping(p) if p.request_id == rid => Ok(()),
            _ => Err(Error::Protocol),
        }
    }
}

fn read_reply(stream: &mut Stream, rid: &[u8; 16]) -> Result<Secret, Error> {
    let io = |e: std::io::Error| Error::Agent(e.to_string());
    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header).map_err(io)?;
    let (ty, flags, len) = frame::decode_header(&header).map_err(|_| Error::Protocol)?;
    if ty == MsgType::LocalOk && flags == 0 {
        // OK = request ID (16) | version (8) | length (4) | bytes.
        let mut fixed = [0u8; 28];
        stream.read_exact(&mut fixed).map_err(io)?;
        let (got_rid, rest) = fixed.split_at(16);
        let (ver, n) = rest.split_at(8);
        let version = u64::from_be_bytes(ver.try_into().map_err(|_| Error::Protocol)?);
        let n = usize::try_from(u32::from_be_bytes(
            n.try_into().map_err(|_| Error::Protocol)?,
        ))
        .map_err(|_| Error::Protocol)?;
        if got_rid != rid || n == 0 || n > MAX_SECRET || len != n.saturating_add(28) {
            return Err(Error::Protocol);
        }
        // Straight from the socket into locked memory.
        let mut buf = LockedBuf::new(n).map_err(|_| Error::Memory)?;
        stream.read_exact(buf.as_mut_slice()).map_err(io)?;
        return Ok(Secret {
            version,
            buf,
            cleared: false,
        });
    }
    let mut whole = Zeroizing::new(vec![0u8; HEADER_LEN.saturating_add(len)]);
    let (h, body) = whole.split_at_mut(HEADER_LEN);
    h.copy_from_slice(&header);
    stream.read_exact(body).map_err(io)?;
    match LocalMsg::decode_frame(&whole).map_err(|_| Error::Protocol)? {
        LocalMsg::Err(e) if e.request_id == *rid => Err(Error::Refused(e.code.0)),
        _ => Err(Error::Protocol),
    }
}

/// Connect, retrying for up to `grace` while the socket is missing or
/// refuses and its folder exists (the agent restarting).
#[cfg(unix)]
fn connect_unix(path: &Path, grace: Duration) -> std::io::Result<UnixStream> {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    let deadline = std::time::Instant::now().checked_add(grace);
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(e)
                if matches!(e.kind(), NotFound | ConnectionRefused)
                    && path.parent().is_some_and(Path::is_dir)
                    && deadline.is_some_and(|d| std::time::Instant::now() < d) =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
}

// The fake agents below are Unix sockets; Windows gets its own with the
// named-pipe transport (docs/m5-plan.md step 3).
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use proto::SecretBytes;
    use proto::local::{LocalErr, LocalOk};

    fn serve_one(reply: LocalMsg) -> (PathBuf, std::thread::JoinHandle<()>) {
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).unwrap();
        let path = std::env::temp_dir().join(format!("ovc-{}.sock", u64::from_be_bytes(tag)));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut h = [0u8; HEADER_LEN];
            s.read_exact(&mut h).unwrap();
            let (_, _, len) = frame::decode_header(&h).unwrap();
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            let rid: [u8; 16] = body[..16].try_into().unwrap();
            let reply = match reply {
                LocalMsg::Ok(mut m) => {
                    m.request_id = rid;
                    LocalMsg::Ok(m)
                }
                LocalMsg::Err(mut m) => {
                    m.request_id = rid;
                    LocalMsg::Err(m)
                }
                other => other,
            };
            s.write_all(&reply.encode_frame().unwrap()).unwrap();
        });
        (path, handle)
    }

    #[test]
    fn ok_reads_into_locked_buffer() {
        let (p, t) = serve_one(LocalMsg::Ok(LocalOk {
            request_id: [0; 16],
            version: 7,
            value: SecretBytes::from_slice(b"hunter2"),
        }));
        let s = Client::connect(&p).unwrap().fetch("db/pw").unwrap();
        t.join().unwrap();
        assert_eq!(s.version(), 7);
        assert!(s.expose(|b| b == b"hunter2"));
        assert_eq!(format!("{s:?}"), "Secret(version 7, redacted)");
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn errors_are_errors() {
        let (p, t) = serve_one(LocalMsg::Err(LocalErr {
            request_id: [0; 16],
            code: proto::vault::ErrorCode::DENIED,
        }));
        let e = Client::connect(&p).unwrap().fetch("db/pw").unwrap_err();
        t.join().unwrap();
        assert_eq!(e, Error::Refused(proto::vault::ErrorCode::DENIED.0));
        std::fs::remove_file(p).unwrap();
        assert_eq!(
            Client::connect(Path::new("/nonexistent/sock")).map(|_| ()),
            Err(Error::Agent(
                "/nonexistent/sock: No such file or directory (os error 2)".into()
            ))
        );
    }

    /// An agent that is restarting (its socket gone for a moment) is
    /// waited for; a socket folder that doesn't exist fails at once, and
    /// a socket that stays missing fails after the grace.
    #[test]
    fn a_restarting_agent_is_waited_for() {
        let (p, t) = serve_one(LocalMsg::Ok(LocalOk {
            request_id: [0; 16],
            version: 1,
            value: SecretBytes::from_slice(b"x"),
        }));
        // The agent is down: its socket is moved away, and comes back 0.5 s later.
        let away = p.with_extension("away");
        std::fs::rename(&p, &away).unwrap();
        let back = {
            let (away, p) = (away.clone(), p.clone());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(500));
                std::fs::rename(away, p).unwrap();
            })
        };
        let t0 = std::time::Instant::now();
        let s = Client::connect(&p).unwrap().fetch("db/pw").unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(400));
        assert_eq!(s.version(), 1);
        back.join().unwrap();
        t.join().unwrap();
        std::fs::remove_file(&p).unwrap();
        // Missing for longer than the grace: an error after it.
        let t0 = std::time::Instant::now();
        assert!(connect_unix(&p, Duration::from_millis(300)).is_err());
        assert!(t0.elapsed() >= Duration::from_millis(300));
        // No such folder: at once.
        let t0 = std::time::Instant::now();
        assert!(connect_unix(Path::new("/nonexistent/sock"), RESTART_GRACE).is_err());
        assert!(t0.elapsed() < Duration::from_millis(100));
    }

    /// Rules 3 and 6: no error's text carries the secret.
    #[test]
    fn errors_never_carry_the_secret() {
        // A reply whose length field lies: the bytes that arrive are a
        // secret, but the client must error without echoing them.
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).unwrap();
        let path = std::env::temp_dir().join(format!("ovc-{}.sock", u64::from_be_bytes(tag)));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut h = [0u8; HEADER_LEN];
            s.read_exact(&mut h).unwrap();
            let (_, _, len) = frame::decode_header(&h).unwrap();
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            let mut ok = LocalMsg::Ok(LocalOk {
                request_id: body[..16].try_into().unwrap(),
                version: 1,
                value: SecretBytes::from_slice(b"SEKRIT-hunter2"),
            })
            .encode_frame()
            .unwrap();
            ok[HEADER_LEN + 27] ^= 1; // the 4-byte length's last byte
            s.write_all(&ok).unwrap();
        });
        let e = Client::connect(&path).unwrap().fetch("db/pw").unwrap_err();
        t.join().unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(e, Error::Protocol);
        for text in [e.to_string(), format!("{e:?}")] {
            assert!(!text.contains("SEKRIT"), "{text}");
        }
        // Non-UTF-8 through the escape hatch: an error, no bytes in it.
        let s = Secret {
            version: 1,
            buf: LockedBuf::from_slice(&[0xff, 0x53, 0x45, 0x4b]).unwrap(),
            cleared: false,
        };
        let e = s.expose_as_str_unsafe().unwrap_err();
        assert!(!format!("{e} {e:?}").contains("SEK"));
    }

    /// A fake agent that answers each request with the bytes `reply` makes
    /// from its request ID, then hangs up after `n` requests.
    fn serve_raw(
        n: usize,
        reply: impl Fn([u8; 16]) -> Vec<u8> + Send + 'static,
    ) -> (PathBuf, std::thread::JoinHandle<usize>) {
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).unwrap();
        let path = std::env::temp_dir().join(format!("ovc-{}.sock", u64::from_be_bytes(tag)));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut served = 0usize;
            for _ in 0..n {
                let mut h = [0u8; HEADER_LEN];
                if s.read_exact(&mut h).is_err() {
                    break;
                }
                let (_, _, len) = frame::decode_header(&h).unwrap();
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).unwrap();
                s.write_all(&reply(body[..16].try_into().unwrap())).unwrap();
                served = served.saturating_add(1);
            }
            served
        });
        (path, handle)
    }

    fn ok_frame(rid: [u8; 16], value: &[u8]) -> Vec<u8> {
        LocalMsg::Ok(LocalOk {
            request_id: rid,
            version: 3,
            value: SecretBytes::from_slice(value),
        })
        .encode_frame()
        .unwrap()
        .to_vec()
    }

    #[test]
    fn a_reply_to_another_request_breaks_the_connection() {
        // The agent answers with a different request ID: the client must
        // refuse the reply and every later call on that connection, so a
        // stale or crossed reply never reaches the caller as its secret.
        let (p, t) = serve_raw(2, |mut rid| {
            rid[0] ^= 1;
            ok_frame(rid, b"not-yours")
        });
        let c = Client::connect(&p).unwrap();
        assert_eq!(c.fetch("db/pw").unwrap_err(), Error::Protocol);
        assert!(matches!(c.fetch("db/pw"), Err(Error::Agent(_))));
        assert!(matches!(c.ping(), Err(Error::Agent(_))));
        drop(c);
        assert_eq!(t.join().unwrap(), 1, "nothing more was sent");
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn a_refusal_for_another_request_is_a_protocol_error() {
        let (p, t) = serve_raw(1, |mut rid| {
            rid[15] ^= 0x80;
            LocalMsg::Err(LocalErr {
                request_id: rid,
                code: proto::vault::ErrorCode::DENIED,
            })
            .encode_frame()
            .unwrap()
            .to_vec()
        });
        let e = Client::connect(&p).unwrap().fetch("db/pw").unwrap_err();
        t.join().unwrap();
        std::fs::remove_file(p).unwrap();
        assert_eq!(e, Error::Protocol);
    }

    #[test]
    fn a_refusal_leaves_the_connection_usable() {
        // DENIED is an answer, not a broken stream: the next fetch works.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let (p, t) = serve_raw(2, move |rid| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                LocalMsg::Err(LocalErr {
                    request_id: rid,
                    code: proto::vault::ErrorCode::NOT_FOUND,
                })
                .encode_frame()
                .unwrap()
                .to_vec()
            } else {
                ok_frame(rid, b"v")
            }
        });
        let c = Client::connect(&p).unwrap();
        assert_eq!(
            c.fetch("a").unwrap_err(),
            Error::Refused(proto::vault::ErrorCode::NOT_FOUND.0)
        );
        assert!(c.fetch("a").unwrap().expose(|b| b == b"v"));
        drop(c);
        assert_eq!(t.join().unwrap(), 2);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn an_empty_secret_is_a_protocol_error() {
        // The wire form of OK with a zero length: the agent never sends
        // one, so a reply like it is not trusted.
        let (p, t) = serve_raw(1, |rid| {
            let mut f = ok_frame(rid, b"x");
            let body_len = 28u32;
            f[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&body_len.to_be_bytes());
            f.truncate(HEADER_LEN + 28);
            f[HEADER_LEN + 24..HEADER_LEN + 28].copy_from_slice(&0u32.to_be_bytes());
            f
        });
        let e = Client::connect(&p).unwrap().fetch("db/pw").unwrap_err();
        t.join().unwrap();
        std::fs::remove_file(p).unwrap();
        assert_eq!(e, Error::Protocol);
    }

    #[test]
    fn a_bad_name_is_refused_before_anything_is_sent() {
        let (p, t) = serve_raw(1, |rid| ok_frame(rid, b"x"));
        let c = Client::connect(&p).unwrap();
        for bad in ["", "/abs", "Upper", "a b", "a\0b", ".hidden"] {
            assert_eq!(c.fetch(bad).unwrap_err(), Error::BadName, "{bad:?}");
        }
        // The connection is still good, and nothing was sent for the bad names.
        assert!(c.fetch("ok/name").unwrap().expose(|b| b == b"x"));
        drop(c);
        assert_eq!(t.join().unwrap(), 1);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn ping_checks_the_request_id() {
        let ping = |rid| {
            LocalMsg::Ping(proto::local::LocalPing { request_id: rid })
                .encode_frame()
                .unwrap()
                .to_vec()
        };
        let (p, t) = serve_raw(1, ping);
        assert_eq!(Client::connect(&p).unwrap().ping(), Ok(()));
        t.join().unwrap();
        std::fs::remove_file(p).unwrap();
        let (p, t) = serve_raw(1, move |mut rid| {
            rid[3] ^= 4;
            ping(rid)
        });
        assert_eq!(Client::connect(&p).unwrap().ping(), Err(Error::Protocol));
        t.join().unwrap();
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn clear_zeroes_in_place() {
        let mut s = Secret {
            version: 1,
            buf: LockedBuf::from_slice(b"hunter2").unwrap(),
            cleared: false,
        };
        let p = s.expose(<[u8]>::as_ptr);
        s.clear();
        assert_eq!(s.expose_as_str_unsafe(), Err(Error::Cleared));
        assert!(s.expose(|b| b.len() == 7 && b.iter().all(|x| *x == 0)));
        assert_eq!(s.expose(<[u8]>::as_ptr), p, "same buffer");
    }
}
