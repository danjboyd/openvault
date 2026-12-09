//! vault-client: the Rust core every language library wraps (spec § Client
//! libraries).
//!
//! ```no_run
//! let secret = vault_client::fetch("db/prod/password")?;
//! secret.with_bytes(|pw| {
//!     // use pw; it is valid only inside this closure
//!     # let _ = pw;
//! });
//! # Ok::<(), vault_client::Error>(())
//! ```
//!
//! - The plaintext lives only in a page-aligned, locked, wipe-on-drop buffer
//!   ([`memlock::LockedBuf`]); the bytes are read from the socket straight
//!   into it.
//! - [`Secret`] exposes bytes only inside [`Secret::with_bytes`]. It has no
//!   `Clone`, `Display` or serialization, and its `Debug` is redacted.
//! - Every failure is an error; there is no empty or default secret.
//! - Synchronous: `fetch` blocks for one local round trip (plus one network
//!   round trip in the agent on a cache miss).

use memlock::LockedBuf;
use proto::frame::{self, HEADER_LEN, MsgType};
use proto::local::{LocalFetch, LocalMsg};
use proto::{MAX_SECRET, SecretName};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// Where the agent listens on Linux (spec § Local protocol).
pub const DEFAULT_SOCKET: &str = "/run/vault-agent/agent.sock";
/// Environment variable that overrides [`DEFAULT_SOCKET`].
pub const SOCKET_ENV: &str = "OPENVAULT_AGENT_SOCKET";
/// How long to wait for the agent (a cache miss costs one vault round trip).
pub const TIMEOUT: Duration = Duration::from_secs(15);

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
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadName => f.write_str("invalid secret name"),
            Self::Agent(s) => write!(f, "vault-agent: {s}"),
            Self::Refused(c) => write!(f, "refused ({})", describe(*c)),
            Self::Protocol => f.write_str("malformed reply from vault-agent"),
            Self::Memory => f.write_str("cannot allocate locked memory"),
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
/// [`Secret::with_bytes`] and are wiped when it is dropped.
pub struct Secret {
    version: u64,
    buf: LockedBuf,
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

    /// Run `f` with the plaintext. The slice is valid only for the call.
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(self.buf.as_slice())
    }

    /// Copy the secret into an ordinary `String`, for an API that insists on
    /// one.
    ///
    /// **This leaves an unwipeable copy** in ordinary memory, which may be
    /// swapped, dumped or kept after free. Prefer [`Secret::with_bytes`].
    ///
    /// # Errors
    /// [`Error::Protocol`] if the secret is not UTF-8.
    pub fn expose_as_str_unsafe(&self) -> Result<String, Error> {
        core::str::from_utf8(self.buf.as_slice())
            .map(str::to_owned)
            .map_err(|_| Error::Protocol)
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

/// A connection to the agent, reusable for many fetches.
#[derive(Debug)]
pub struct Client {
    stream: UnixStream,
}

impl Client {
    /// Connect to the agent's socket.
    ///
    /// # Errors
    /// [`Error::Agent`].
    pub fn connect(path: &Path) -> Result<Self, Error> {
        let stream = UnixStream::connect(path)
            .map_err(|e| Error::Agent(format!("{}: {e}", path.display())))?;
        stream
            .set_read_timeout(Some(TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(TIMEOUT)))
            .map_err(|e| Error::Agent(e.to_string()))?;
        Ok(Self { stream })
    }

    /// Fetch `name`.
    ///
    /// # Errors
    /// [`Error`]. After an I/O or protocol error, drop this client and
    /// connect again.
    pub fn fetch(&mut self, name: &str) -> Result<Secret, Error> {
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
        self.stream.write_all(&req).map_err(io)?;
        self.read_reply(&rid)
    }

    fn read_reply(&mut self, rid: &[u8; 16]) -> Result<Secret, Error> {
        let io = |e: std::io::Error| Error::Agent(e.to_string());
        let mut header = [0u8; HEADER_LEN];
        self.stream.read_exact(&mut header).map_err(io)?;
        let (ty, flags, len) = frame::decode_header(&header).map_err(|_| Error::Protocol)?;
        if ty == MsgType::LocalOk && flags == 0 {
            // OK = request ID (16) | version (8) | length (4) | bytes.
            let mut fixed = [0u8; 28];
            self.stream.read_exact(&mut fixed).map_err(io)?;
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
            self.stream.read_exact(buf.as_mut_slice()).map_err(io)?;
            return Ok(Secret { version, buf });
        }
        let mut whole = Zeroizing::new(vec![0u8; HEADER_LEN.saturating_add(len)]);
        let (h, body) = whole.split_at_mut(HEADER_LEN);
        h.copy_from_slice(&header);
        self.stream.read_exact(body).map_err(io)?;
        match LocalMsg::decode_frame(&whole).map_err(|_| Error::Protocol)? {
            LocalMsg::Err(e) if e.request_id == *rid => Err(Error::Refused(e.code.0)),
            _ => Err(Error::Protocol),
        }
    }

    /// Check that the agent answers.
    ///
    /// # Errors
    /// [`Error`].
    pub fn ping(&mut self) -> Result<(), Error> {
        let mut rid = [0u8; 16];
        getrandom::fill(&mut rid).map_err(|_| Error::Memory)?;
        let req = LocalMsg::Ping(proto::local::LocalPing { request_id: rid })
            .encode_frame()
            .map_err(|_| Error::Protocol)?;
        let io = |e: std::io::Error| Error::Agent(e.to_string());
        self.stream.write_all(&req).map_err(io)?;
        let mut header = [0u8; HEADER_LEN];
        self.stream.read_exact(&mut header).map_err(io)?;
        let (_, _, len) = frame::decode_header(&header).map_err(|_| Error::Protocol)?;
        let mut whole = vec![0u8; HEADER_LEN.saturating_add(len)];
        let (h, body) = whole.split_at_mut(HEADER_LEN);
        h.copy_from_slice(&header);
        self.stream.read_exact(body).map_err(io)?;
        match LocalMsg::decode_frame(&whole).map_err(|_| Error::Protocol)? {
            LocalMsg::Ping(p) if p.request_id == rid => Ok(()),
            _ => Err(Error::Protocol),
        }
    }
}

#[cfg(test)]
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
        assert!(s.with_bytes(|b| b == b"hunter2"));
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
}
