//! The Secure Enclave back end (macOS, docs/m7-plan.md).
//!
//! The keys live in the Secure Enclave and are reached only through
//! `vault-se-helper` (`helpers/macos-se`), which the agent runs as a child:
//! `create DIR` once at enrollment (the KEM seed in on stdin, the identity
//! point out), then `serve DIR` for the agent's life, speaking the TPM
//! broker's frames (`broker.rs`) on its stdin and stdout:
//!
//! | op | request | response |
//! |----|---------|----------|
//! | `POINT` (1) | – | the identity key's 65-byte public point |
//! | `SEED` (2) | – | the KEM seed, opened from its HPKE envelope (once) |
//! | `SIGN_MSG` (7) | the message | DER ECDSA P-256 SHA-256 over it |
//!
//! `SIGN_MSG` takes the message, not a digest: `CryptoKit` hashes it
//! itself. That gives the same signature the TPM path makes from
//! `signing_digest`, and rustls hands signers the message anyway. Every
//! signature is checked against the point before use. Tests (and Linux
//! runs) use a stand-in, `vault-fake-se-helper`, with the same protocol.

use crate::AgentError;
use crate::broker::{OP_POINT, OP_SEED, read_frame, write_frame};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Sign a message with the identity key.
pub const OP_SIGN_MSG: u8 = 7;
/// The state file naming the helper (its presence marks an SE identity).
pub const HELPER_FILE: &str = "se-helper";
/// The state file holding the identity point seen at enrollment; every
/// later helper session must give the same one.
pub const POINT_FILE: &str = "se-point";

/// Whether `msg` is something the agent signs: its own framed messages
/// (`crypto::ident::signing_input`) or a TLS 1.3 client `CertificateVerify`
/// content (RFC 8446 §4.4.3, SHA-256 or SHA-384 transcript hash). The
/// helper refuses anything else, so its pipe is no general signing
/// oracle; this is the same rule, for the stand-in and for tests.
#[must_use]
pub fn signable(msg: &[u8]) -> bool {
    const IDENT: &[u8] = b"openvault/ident/v1";
    const TLS_CTX: &[u8] = b"TLS 1.3, client CertificateVerify\0";
    if let Some(rest) = msg.strip_prefix(IDENT) {
        return rest.split_first_chunk::<2>().is_some_and(|(n, tail)| {
            let n = usize::from(u16::from_be_bytes(*n));
            n > 0 && tail.len() >= n
        });
    }
    match msg.split_first_chunk::<64>() {
        Some((pad, rest)) if pad.iter().all(|&b| b == 0x20) => rest
            .strip_prefix(TLS_CTX)
            .is_some_and(|h| h.len() == 32 || h.len() == 48),
        _ => false,
    }
}

/// Only an absolute path: a bare name would be looked up in `PATH`, and
/// the agent runs as root.
fn absolute(helper: &Path) -> Result<(), AgentError> {
    if helper.is_absolute() {
        Ok(())
    } else {
        Err(AgentError::State(format!(
            "se helper {}: not an absolute path",
            helper.display()
        )))
    }
}

const OK: u8 = 0;

/// A session with the helper.
pub struct Conn {
    r: Box<dyn Read + Send>,
    w: Option<Box<dyn Write + Send>>,
    child: Option<Child>,
}

impl core::fmt::Debug for Conn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("se::Conn").finish_non_exhaustive()
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        // Closing its stdin ends the helper; then reap it.
        drop(self.w.take());
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }
}

fn state(what: &str) -> impl Fn(std::io::Error) -> AgentError + '_ {
    move |e| AgentError::State(format!("se helper {what}: {e}"))
}

impl Conn {
    /// Start `helper serve DIR`.
    ///
    /// # Errors
    /// [`AgentError::State`] if it can't be started.
    pub fn spawn(helper: &Path, dir: &Path) -> Result<Self, AgentError> {
        absolute(helper)?;
        let mut child = Command::new(helper)
            .arg("serve")
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(state("start"))?;
        let (Some(w), Some(r)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(AgentError::State("se helper: no pipes".into()));
        };
        Ok(Self {
            r: Box::new(r),
            w: Some(Box::new(w)),
            child: Some(child),
        })
    }

    /// A session over existing streams (tests).
    #[must_use]
    pub fn from_streams(r: Box<dyn Read + Send>, w: Box<dyn Write + Send>) -> Self {
        Self {
            r,
            w: Some(w),
            child: None,
        }
    }

    fn call(&mut self, op: u8, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        let w = self
            .w
            .as_mut()
            .ok_or_else(|| AgentError::State("se helper: closed".into()))?;
        write_frame(w, op, body).map_err(state("write"))?;
        match read_frame(&mut self.r).map_err(state("read"))? {
            Some((OK, out)) => Ok(out),
            Some(_) => Err(AgentError::Crypto),
            None => Err(AgentError::State("se helper: ended".into())),
        }
    }

    /// The identity key's public point.
    ///
    /// # Errors
    /// [`AgentError::State`], [`AgentError::Crypto`].
    pub fn point(&mut self) -> Result<[u8; 65], AgentError> {
        let out = self.call(OP_POINT, &[])?;
        let p: [u8; 65] = out.as_slice().try_into().map_err(|_| AgentError::Crypto)?;
        if p[0] != 0x04 {
            return Err(AgentError::Crypto);
        }
        Ok(p)
    }

    /// The KEM seed (the helper gives it once per session).
    ///
    /// # Errors
    /// [`AgentError::State`], [`AgentError::Crypto`].
    pub fn seed(&mut self) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        self.call(OP_SEED, &[])
    }

    /// Whether the helper this session started has exited (a session
    /// over streams never says so).
    pub fn ended(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| !matches!(c.try_wait(), Ok(None)))
    }

    /// DER ECDSA P-256 SHA-256 over `msg` (unchecked: see [`SeKey`]).
    ///
    /// # Errors
    /// [`AgentError::State`], [`AgentError::Crypto`].
    pub fn sign_msg(&mut self, msg: &[u8]) -> Result<Vec<u8>, AgentError> {
        if msg.is_empty() {
            return Err(AgentError::Crypto);
        }
        Ok(self.call(OP_SIGN_MSG, msg)?.to_vec())
    }
}

/// Run `helper create DIR` with `seed` on its stdin: the helper makes
/// the keys, seals the seed and writes its files to `dir`. Returns the
/// identity point.
///
/// # Errors
/// [`AgentError::State`] if the helper fails (it says why on stderr).
pub fn create(helper: &Path, dir: &Path, seed: &[u8]) -> Result<[u8; 65], AgentError> {
    absolute(helper)?;
    let mut child = Command::new(helper)
        .arg("create")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(state("start"))?;
    if let Some(mut w) = child.stdin.take() {
        w.write_all(seed).map_err(state("write"))?;
    }
    let out = child.wait_with_output().map_err(state("wait"))?;
    if !out.status.success() {
        return Err(AgentError::State(format!(
            "se helper create: {}",
            out.status
        )));
    }
    let p: [u8; 65] = out
        .stdout
        .as_slice()
        .try_into()
        .map_err(|_| AgentError::State("se helper create: bad point".into()))?;
    if p[0] != 0x04 {
        return Err(AgentError::State("se helper create: bad point".into()));
    }
    Ok(p)
}

/// The identity key in the Secure Enclave, behind its helper session.
pub struct SeKey {
    conn: Mutex<Conn>,
    /// The 65-byte public point.
    pub point: [u8; 65],
    /// The helper's path, as saved in [`HELPER_FILE`].
    pub helper: PathBuf,
}

impl core::fmt::Debug for SeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeKey")
            .field("helper", &self.helper)
            .finish_non_exhaustive()
    }
}

impl SeKey {
    /// A key whose point the session has already given.
    #[must_use]
    pub fn new(conn: Conn, point: [u8; 65], helper: PathBuf) -> Self {
        Self {
            conn: Mutex::new(conn),
            point,
            helper,
        }
    }

    /// Whether the helper has exited. The agent can't start another once
    /// it has dropped root, so it stops and launchd restarts it.
    pub fn helper_ended(&self) -> bool {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ended()
    }

    /// Sign `msg` and keep the signature only if `check` accepts it (a
    /// fault, or a helper answering for another key, becomes
    /// [`AgentError::Crypto`]).
    ///
    /// # Errors
    /// [`AgentError::State`], [`AgentError::Crypto`].
    pub fn sign_msg(
        &self,
        msg: &[u8],
        check: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, AgentError> {
        let sig = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sign_msg(msg)?;
        if check(&sig) {
            Ok(sig)
        } else {
            Err(AgentError::Crypto)
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests;
