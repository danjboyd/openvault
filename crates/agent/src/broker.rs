//! The TPM broker's wire protocol (Windows, DECISIONS N66; spec
//! "restricted service token", N48).
//!
//! On Windows the service process is a small broker: it keeps the
//! unrestricted service SID, which the Platform Crypto Provider needs,
//! and runs the agent proper as a child under a write-restricted copy of
//! its token. The two share only an anonymous pipe pair (the child's
//! standard input and output), over which the child asks for a fixed set
//! of operations with the agent's TPM keys:
//!
//! | op | request | response |
//! |----|---------|----------|
//! | `POINT` | – | the identity key's 65-byte public point |
//! | `SEED` | – | the KEM seed, unsealed (once per connection) |
//! | `SIGN` | a 32-byte SHA-256 digest | `r ‖ s`, 64 bytes |
//! | `QUOTE` | a nonce, 1–64 bytes | `u32 len ‖ attest ‖ signature`, over the broker's own PCR set |
//! | `ACTIVATE`, `ACTIVATE_IDENT` | `u32 len ‖ id_object ‖ secret` | the credential |
//!
//! Frames: request `op u8 ‖ len u32 ‖ body`, response `status u8 ‖ len
//! u32 ‖ body` (big-endian, at most [`MAX_FRAME`]). A TPM failure is a
//! status, and the connection goes on; anything malformed (an unknown op,
//! a bad length, a second `SEED`) ends it, and the broker stops the child.
//! The broker never creates, exports or deletes keys: enrollment runs
//! elsewhere, as an administrator.

use std::io::{self, Read, Write};
use zeroize::Zeroizing;

/// The largest body either side sends.
pub const MAX_FRAME: u32 = 64 * 1024;

/// The identity key's public point.
pub const OP_POINT: u8 = 1;
/// Unseal the KEM seed.
pub const OP_SEED: u8 = 2;
/// Sign a digest with the identity key.
pub const OP_SIGN: u8 = 3;
/// Quote the broker's PCR set with the AK.
pub const OP_QUOTE: u8 = 4;
/// `TPM2_ActivateCredential` through the AK.
pub const OP_ACTIVATE: u8 = 5;
/// `TPM2_ActivateCredential` through the identity key.
pub const OP_ACTIVATE_IDENT: u8 = 6;

const OK: u8 = 0;

/// What the broker does with the TPM: the agent's runtime operations and
/// nothing else.
pub trait TpmOps {
    /// The identity key's public point.
    ///
    /// # Errors
    /// TPM errors.
    fn ident_point(&self) -> platform_tpm::Result<[u8; 65]>;
    /// The KEM seed.
    ///
    /// # Errors
    /// TPM errors.
    fn unseal_seed(&mut self) -> platform_tpm::Result<Zeroizing<Vec<u8>>>;
    /// Sign a digest: `(r, s)`.
    ///
    /// # Errors
    /// TPM errors.
    fn sign_digest(&mut self, digest: &[u8; 32]) -> platform_tpm::Result<([u8; 32], [u8; 32])>;
    /// Quote `pcrs` with `nonce`.
    ///
    /// # Errors
    /// TPM errors.
    fn quote(&mut self, nonce: &[u8], pcrs: &[u8]) -> platform_tpm::Result<platform_tpm::Signed>;
    /// Activate a credential through the AK.
    ///
    /// # Errors
    /// TPM errors.
    fn activate(
        &mut self,
        id_object: &[u8],
        secret: &[u8],
    ) -> platform_tpm::Result<Zeroizing<Vec<u8>>>;
    /// Activate a credential through the identity key.
    ///
    /// # Errors
    /// TPM errors.
    fn activate_ident(
        &mut self,
        id_object: &[u8],
        secret: &[u8],
    ) -> platform_tpm::Result<Zeroizing<Vec<u8>>>;
}

#[cfg(windows)]
impl TpmOps for platform_win::Pcp {
    fn ident_point(&self) -> platform_tpm::Result<[u8; 65]> {
        Self::ident_point(self)
    }
    fn unseal_seed(&mut self) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        Self::unseal_seed(self)
    }
    fn sign_digest(&mut self, d: &[u8; 32]) -> platform_tpm::Result<([u8; 32], [u8; 32])> {
        Self::sign_digest(self, d)
    }
    fn quote(&mut self, n: &[u8], p: &[u8]) -> platform_tpm::Result<platform_tpm::Signed> {
        Self::quote(self, n, p)
    }
    fn activate(&mut self, i: &[u8], s: &[u8]) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        Self::activate(self, i, s)
    }
    fn activate_ident(&mut self, i: &[u8], s: &[u8]) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        Self::activate_ident(self, i, s)
    }
}

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "broker: malformed frame")
}

/// Write one frame: `tag u8 ‖ len u32 ‖ body` (also the Secure Enclave
/// helper's format, `se.rs`).
///
/// # Errors
/// I/O errors; a body over 64 KiB.
pub fn write_frame(w: &mut impl Write, tag: u8, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| bad())?;
    if len > MAX_FRAME {
        return Err(bad());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(body.len().saturating_add(5)));
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    w.write_all(&out)?;
    w.flush()
}

/// Read one frame; `None` at a clean end of stream (before a frame
/// starts).
///
/// # Errors
/// I/O errors; a truncated frame; a length over 64 KiB.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<(u8, Zeroizing<Vec<u8>>)>> {
    let mut tag = [0u8; 1];
    loop {
        match r.read(&mut tag) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let [tag] = tag;
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME {
        return Err(bad());
    }
    let mut body = Zeroizing::new(vec![0u8; usize::try_from(len).map_err(|_| bad())?]);
    r.read_exact(&mut body)?;
    Ok(Some((tag, body)))
}

/// Split `u32 len ‖ a ‖ b`.
fn split(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = body.split_first_chunk::<4>()?;
    let n = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    (n <= rest.len()).then(|| rest.split_at(n))
}

fn join(a: &[u8], b: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        a.len().saturating_add(b.len()).saturating_add(4),
    ));
    out.extend_from_slice(&u32::try_from(a.len()).map_err(|_| bad())?.to_be_bytes());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    Ok(out)
}

/// Serve the child on `r`/`w` until it closes the pipe (`Ok`) or breaks
/// the protocol (`Err`: stop the child). `pcrs` is what every quote
/// covers, whatever the child would like.
///
/// # Errors
/// I/O errors and protocol violations.
pub fn serve(
    tpm: &mut impl TpmOps,
    pcrs: &[u8],
    mut r: impl Read,
    mut w: impl Write,
) -> io::Result<()> {
    let mut seed_given = false;
    while let Some((op, body)) = read_frame(&mut r)? {
        let res: platform_tpm::Result<Zeroizing<Vec<u8>>> = match op {
            OP_POINT if body.is_empty() => tpm.ident_point().map(|p| Zeroizing::new(p.to_vec())),
            OP_SEED if body.is_empty() && !seed_given => {
                seed_given = true;
                tpm.unseal_seed()
            }
            OP_SIGN => {
                let d: &[u8; 32] = body.as_slice().try_into().map_err(|_| bad())?;
                tpm.sign_digest(d).map(|(r, s)| {
                    let mut o = Zeroizing::new(r.to_vec());
                    o.extend_from_slice(&s);
                    o
                })
            }
            OP_QUOTE if (1..=64).contains(&body.len()) => match tpm.quote(&body, pcrs) {
                Ok(q) => Ok(join(&q.attest, &q.signature)?),
                Err(e) => Err(e),
            },
            OP_ACTIVATE | OP_ACTIVATE_IDENT => {
                let (id, secret) = split(&body).ok_or_else(bad)?;
                if op == OP_ACTIVATE {
                    tpm.activate(id, secret)
                } else {
                    tpm.activate_ident(id, secret)
                }
            }
            _ => return Err(bad()),
        };
        match res {
            Ok(out) => write_frame(&mut w, OK, &out)?,
            Err(e) => write_frame(&mut w, error_code(e), &[])?,
        }
    }
    Ok(())
}

fn error_code(e: platform_tpm::Error) -> u8 {
    match e {
        platform_tpm::Error::Unsupported => 1,
        platform_tpm::Error::Connect => 2,
        platform_tpm::Error::Tpm => 3,
        platform_tpm::Error::Format => 4,
        platform_tpm::Error::InvalidInput => 5,
    }
}

fn error_of(code: u8) -> platform_tpm::Error {
    match code {
        1 => platform_tpm::Error::Unsupported,
        2 => platform_tpm::Error::Connect,
        4 => platform_tpm::Error::Format,
        5 => platform_tpm::Error::InvalidInput,
        _ => platform_tpm::Error::Tpm,
    }
}

/// The child's end: the agent's TPM, reached through the broker. Every
/// call is one request and one response; a broken pipe is
/// [`platform_tpm::Error::Connect`].
#[derive(Debug)]
pub struct Client<R, W> {
    r: R,
    w: W,
}

impl<R: Read, W: Write> Client<R, W> {
    /// Talk to the broker over `r` (its responses) and `w` (requests).
    pub const fn new(r: R, w: W) -> Self {
        Self { r, w }
    }

    fn call(&mut self, op: u8, body: &[u8]) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        let conn = |_| platform_tpm::Error::Connect;
        write_frame(&mut self.w, op, body).map_err(conn)?;
        match read_frame(&mut self.r).map_err(conn)? {
            Some((OK, out)) => Ok(out),
            Some((code, _)) => Err(error_of(code)),
            None => Err(platform_tpm::Error::Connect),
        }
    }

    /// The identity key's public point.
    ///
    /// # Errors
    /// Broker or TPM errors.
    pub fn ident_point(&mut self) -> platform_tpm::Result<[u8; 65]> {
        let out = self.call(OP_POINT, &[])?;
        out.as_slice()
            .try_into()
            .map_err(|_| platform_tpm::Error::Format)
    }

    /// The KEM seed (the broker gives it once).
    ///
    /// # Errors
    /// Broker or TPM errors.
    pub fn unseal_seed(&mut self) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        self.call(OP_SEED, &[])
    }

    /// Sign a digest: `(r, s)`.
    ///
    /// # Errors
    /// Broker or TPM errors.
    pub fn sign_digest(&mut self, digest: &[u8; 32]) -> platform_tpm::Result<([u8; 32], [u8; 32])> {
        let out = self.call(OP_SIGN, digest)?;
        let (r, s) = out
            .split_first_chunk::<32>()
            .ok_or(platform_tpm::Error::Format)?;
        let s: [u8; 32] = s.try_into().map_err(|_| platform_tpm::Error::Format)?;
        Ok((*r, s))
    }

    /// A quote over the broker's PCR set (`_pcrs` is not sent: the broker
    /// decides).
    ///
    /// # Errors
    /// Broker or TPM errors.
    pub fn quote(
        &mut self,
        nonce: &[u8],
        _pcrs: &[u8],
    ) -> platform_tpm::Result<platform_tpm::Signed> {
        let out = self.call(OP_QUOTE, nonce)?;
        let (attest, signature) = split(&out).ok_or(platform_tpm::Error::Format)?;
        Ok(platform_tpm::Signed {
            attest: attest.to_vec(),
            signature: signature.to_vec(),
        })
    }

    /// Activate a credential through the AK.
    ///
    /// # Errors
    /// Broker or TPM errors.
    pub fn activate(
        &mut self,
        id_object: &[u8],
        secret: &[u8],
    ) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        let body = join(id_object, secret).map_err(|_| platform_tpm::Error::InvalidInput)?;
        self.call(OP_ACTIVATE, &body)
    }

    /// Activate a credential through the identity key.
    ///
    /// # Errors
    /// Broker or TPM errors.
    pub fn activate_ident(
        &mut self,
        id_object: &[u8],
        secret: &[u8],
    ) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        let body = join(id_object, secret).map_err(|_| platform_tpm::Error::InvalidInput)?;
        self.call(OP_ACTIVATE_IDENT, &body)
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests;

/// The child's broker connection: its standard input and output.
#[cfg(windows)]
pub type StdClient = Client<std::fs::File, std::fs::File>;

#[cfg(windows)]
static CHANNEL: std::sync::Mutex<Option<StdClient>> = std::sync::Mutex::new(None);

/// In the child: send every TPM operation through `client` from now on
/// (the next [`WinTpm::open`] takes it).
#[cfg(windows)]
pub fn use_broker(client: StdClient) {
    *CHANNEL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(client);
}

/// The agent's TPM on Windows: the Platform Crypto Provider itself (the
/// broker, and `enroll`, run as an administrator), or the broker (the
/// write-restricted child).
#[cfg(windows)]
#[derive(Debug)]
pub enum WinTpm {
    /// The provider, in this process.
    Direct(platform_win::Pcp),
    /// Through the broker.
    Broker(StdClient),
}

#[cfg(windows)]
impl WinTpm {
    fn direct(&mut self) -> platform_tpm::Result<&mut platform_win::Pcp> {
        match self {
            Self::Direct(p) => Ok(p),
            Self::Broker(_) => Err(platform_tpm::Error::Unsupported),
        }
    }

    /// The broker's connection if [`use_broker`] set one, else the
    /// provider.
    ///
    /// # Errors
    /// As `Pcp::open`.
    pub fn open(tcti: &str) -> platform_tpm::Result<Self> {
        let taken = CHANNEL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match taken {
            Some(c) => Ok(Self::Broker(c)),
            None => platform_win::Pcp::open(tcti).map(Self::Direct),
        }
    }

    /// Enrollment only: the broker never makes keys.
    ///
    /// # Errors
    /// [`platform_tpm::Error::Unsupported`] through the broker.
    pub fn provision(&mut self, seed: &[u8]) -> platform_tpm::Result<platform_tpm::Blobs> {
        self.direct()?.provision(seed)
    }

    /// Load the keys; through the broker, a no-op (it loaded the same
    /// files itself).
    ///
    /// # Errors
    /// As `Pcp::load`.
    pub fn load(&mut self, b: &platform_tpm::Blobs) -> platform_tpm::Result<()> {
        match self {
            Self::Direct(p) => p.load(b),
            Self::Broker(_) => Ok(()),
        }
    }

    /// # Errors
    /// TPM or broker errors.
    pub fn ident_point(&mut self) -> platform_tpm::Result<[u8; 65]> {
        match self {
            Self::Direct(p) => p.ident_point(),
            Self::Broker(c) => c.ident_point(),
        }
    }

    /// # Errors
    /// TPM or broker errors.
    pub fn unseal_seed(&mut self) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Direct(p) => p.unseal_seed(),
            Self::Broker(c) => c.unseal_seed(),
        }
    }

    /// # Errors
    /// TPM or broker errors.
    pub fn sign_digest(&mut self, d: &[u8; 32]) -> platform_tpm::Result<([u8; 32], [u8; 32])> {
        match self {
            Self::Direct(p) => p.sign_digest(d),
            Self::Broker(c) => c.sign_digest(d),
        }
    }

    /// # Errors
    /// TPM or broker errors.
    pub fn quote(&mut self, n: &[u8], pcrs: &[u8]) -> platform_tpm::Result<platform_tpm::Signed> {
        match self {
            Self::Direct(p) => p.quote(n, pcrs),
            Self::Broker(c) => c.quote(n, pcrs),
        }
    }

    /// Enrollment only.
    ///
    /// # Errors
    /// [`platform_tpm::Error::Unsupported`] through the broker.
    pub fn publics(&mut self) -> platform_tpm::Result<[Vec<u8>; 3]> {
        self.direct()?.publics()
    }

    /// Enrollment only; `None` through the broker.
    pub fn ek_certificate(&mut self) -> Option<Vec<u8>> {
        self.direct().ok()?.ek_certificate()
    }

    /// # Errors
    /// TPM or broker errors.
    pub fn activate(&mut self, i: &[u8], s: &[u8]) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Direct(p) => p.activate(i, s),
            Self::Broker(c) => c.activate(i, s),
        }
    }

    /// # Errors
    /// TPM or broker errors.
    pub fn activate_ident(
        &mut self,
        i: &[u8],
        s: &[u8],
    ) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Direct(p) => p.activate_ident(i, s),
            Self::Broker(c) => c.activate_ident(i, s),
        }
    }
}

/// In the broker: open the provider and load the agent's keys from the
/// state directory `dir`.
///
/// # Errors
/// As [`crate::identity::Identity::load`].
#[cfg(windows)]
pub fn open_keys(dir: &std::path::Path) -> Result<platform_win::Pcp, crate::AgentError> {
    crate::identity::open_tpm(dir).and_then(|t| match t {
        WinTpm::Direct(p) => Ok(p),
        WinTpm::Broker(_) => Err(crate::AgentError::State("tpm: already brokered".into())),
    })
}
