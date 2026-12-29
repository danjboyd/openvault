//! keeper ↔ logger channel (docs/m6-plan.md piece 0).
//!
//! The keeper builds and signs each entry; the logger only checks that it
//! comes next in the chain, appends it and `fsync`s before answering. The
//! keeper releases a response only after the logger has confirmed its
//! entry, so nothing is served unlogged.
//!
//! | op       | request                 | reply (`R_OK`)                 |
//! | -------- | ----------------------- | ------------------------------ |
//! | `APPEND` | stored entry            | empty                          |
//! | `HEAD`   | empty                   | `next_seq u64 | prev [32]`     |
//! | `READ`   | `from u64 | max u32`    | `count u32 | stored entries…`  |
//!
//! `R_ERR` carries one code byte. Anything malformed ends the channel.

use super::file::FileError;
use super::{Head, MAX_ENTRY, Stored};
use crate::ipc::{Channel, IpcError, MAX_FRAME};
use crypto::hash::HASH_LEN;
use proto::Reader;
use proto::codec::{put_string, put_u32, put_u64};
use std::io::{Read, Write};

pub(crate) const L_APPEND: u8 = 1;
pub(crate) const L_HEAD: u8 = 2;
const L_READ: u8 = 3;
/// Ask the collector, through the logger, for its newest root (M6 piece 2).
const L_WITNESS: u8 = 4;
pub(crate) const R_OK: u8 = 0x80;
pub(crate) const R_ERR: u8 = 0x81;

pub(crate) const E_REFUSED: u8 = 1;
pub(crate) const E_IO: u8 = 2;

/// Most entries one `READ` returns.
pub const MAX_READ: u32 = 512;

/// What the logger answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogError {
    /// The channel failed or the logger misbehaved.
    Ipc(IpcError),
    /// The entry didn't come next in the chain.
    Refused,
    /// The logger couldn't write.
    Io,
}

impl core::fmt::Display for LogError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ipc(e) => write!(f, "logger: {e}"),
            Self::Refused => f.write_str("logger refused the entry"),
            Self::Io => f.write_str("logger could not write"),
        }
    }
}

impl std::error::Error for LogError {}

impl From<IpcError> for LogError {
    fn from(e: IpcError) -> Self {
        Self::Ipc(e)
    }
}

pub(crate) fn decode_stored_all(b: &[u8], count: usize) -> Result<Vec<Stored>, IpcError> {
    let mut out = Vec::with_capacity(count.min(MAX_READ as usize));
    let mut at = 0usize;
    for _ in 0..count {
        let rest = b.get(at..).ok_or(IpcError::Protocol)?;
        let (s, used) = Stored::decode_prefix(rest)
            .map_err(|_| IpcError::Protocol)?
            .ok_or(IpcError::Protocol)?;
        at = at.checked_add(used).ok_or(IpcError::Protocol)?;
        out.push(s);
    }
    if at != b.len() {
        return Err(IpcError::Protocol);
    }
    Ok(out)
}

/// What the logger reports when asked for the collector's newest root:
/// the root entry, none yet, or why it couldn't ask.
pub type WitnessAnswer = Result<Option<Stored>, String>;

/// Longest reason in a [`WitnessAnswer`] on the channel.
const MAX_REASON: usize = 512;

/// The logger's side: serve the keeper until the channel closes.
/// `witness` asks the collector for its newest root.
///
/// # Errors
/// [`IpcError`] on a broken or malformed channel. A failed write is
/// answered, not returned: the keeper decides (it halts).
pub fn serve_logger<T: Read + Write>(
    chan: &mut Channel<T>,
    log: &super::ship::SharedLog,
    witness: &dyn Fn() -> WitnessAnswer,
) -> Result<(), IpcError> {
    while let Some((op, body)) = chan.recv()? {
        match op {
            L_WITNESS => {
                if !body.is_empty() {
                    return Err(IpcError::Protocol);
                }
                let mut out = Vec::new();
                match witness() {
                    Err(why) => {
                        out.push(0);
                        let cut: String = why.chars().take(MAX_REASON / 4).collect();
                        put_string(&mut out, &cut)?;
                    }
                    Ok(None) => out.push(1),
                    Ok(Some(s)) => {
                        out.push(2);
                        out.extend(s.encode().map_err(|_| IpcError::Protocol)?);
                    }
                }
                chan.send(R_OK, &out)?;
            }
            L_APPEND => {
                let (s, used) = Stored::decode_prefix(&body)
                    .map_err(|_| IpcError::Protocol)?
                    .ok_or(IpcError::Protocol)?;
                if used != body.len() {
                    return Err(IpcError::Protocol);
                }
                match log.append(&s) {
                    Ok(()) => chan.send(R_OK, &[])?,
                    Err(e @ FileError::Refused(_)) => {
                        eprintln!("vaultd[logger]: {e}");
                        chan.send(R_ERR, &[E_REFUSED])?;
                    }
                    // The keeper withholds the reply and restarts sealed;
                    // say why here, where the operator looks (a full or
                    // read-only disk shows as "audit log: ...").
                    Err(e) => {
                        eprintln!(
                            "vaultd[logger]: the request is refused and the vault restarts sealed: {e}"
                        );
                        chan.send(R_ERR, &[E_IO])?;
                    }
                }
            }
            L_HEAD => {
                if !body.is_empty() {
                    return Err(IpcError::Protocol);
                }
                let Ok(h) = log.head() else {
                    chan.send(R_ERR, &[E_IO])?;
                    continue;
                };
                let mut out = Vec::with_capacity(8 + HASH_LEN);
                put_u64(&mut out, h.next_seq);
                out.extend_from_slice(&h.prev);
                chan.send(R_OK, &out)?;
            }
            L_READ => {
                let mut r = Reader::new(&body);
                let from = r.u64()?;
                let max = r.u32()?.min(MAX_READ);
                r.finish()?;
                // Leave room for the count and one oversized entry.
                let budget = MAX_FRAME.saturating_sub(MAX_ENTRY.saturating_add(8192));
                match log.read(from, usize::try_from(max).unwrap_or(0), budget) {
                    Ok(entries) => {
                        let mut out = Vec::new();
                        put_u32(
                            &mut out,
                            u32::try_from(entries.len()).map_err(|_| IpcError::Protocol)?,
                        );
                        for s in &entries {
                            out.extend(s.encode().map_err(|_| IpcError::Protocol)?);
                        }
                        chan.send(R_OK, &out)?;
                    }
                    Err(_) => chan.send(R_ERR, &[E_IO])?,
                }
            }
            _ => return Err(IpcError::Protocol),
        }
    }
    Ok(())
}

/// The keeper's side.
#[derive(Debug)]
pub struct LoggerClient<T> {
    chan: Channel<T>,
}

impl<T: Read + Write> LoggerClient<T> {
    /// Wrap the keeper's end of the channel.
    pub fn new(io: T) -> Self {
        Self {
            chan: Channel::new(io),
        }
    }

    fn call(&mut self, op: u8, body: &[u8]) -> Result<Vec<u8>, LogError> {
        self.chan.send(op, body)?;
        let (code, reply) = self.chan.recv()?.ok_or(IpcError::Io)?;
        match code {
            R_OK => Ok(reply.to_vec()),
            R_ERR => match reply.as_slice() {
                [E_REFUSED] => Err(LogError::Refused),
                [E_IO] => Err(LogError::Io),
                _ => Err(IpcError::Protocol.into()),
            },
            _ => Err(IpcError::Protocol.into()),
        }
    }

    /// Append `s`; returns once the logger has `fsync`ed it.
    ///
    /// # Errors
    /// [`LogError`].
    pub fn append(&mut self, s: &Stored) -> Result<(), LogError> {
        let b = s.encode().map_err(|_| LogError::Refused)?;
        let reply = self.call(L_APPEND, &b)?;
        if !reply.is_empty() {
            return Err(IpcError::Protocol.into());
        }
        Ok(())
    }

    /// The log's head.
    ///
    /// # Errors
    /// [`LogError`].
    pub fn head(&mut self) -> Result<Head, LogError> {
        let reply = self.call(L_HEAD, &[])?;
        let mut r = Reader::new(&reply);
        let next_seq = r.u64().map_err(IpcError::from)?;
        let prev = r.array::<HASH_LEN>().map_err(IpcError::from)?;
        r.finish().map_err(IpcError::from)?;
        Ok(Head { next_seq, prev })
    }

    /// Ask the collector, through the logger, for its newest root.
    ///
    /// # Errors
    /// [`LogError`] if the logger can't be asked; the collector being
    /// unreachable is an `Ok(Err(reason))`.
    pub fn witness(&mut self) -> Result<WitnessAnswer, LogError> {
        let reply = self.call(L_WITNESS, &[])?;
        let mut r = Reader::new(&reply);
        let answer = match r.u8().map_err(IpcError::from)? {
            0 => Err(r.string().map_err(IpcError::from)?),
            1 => Ok(None),
            2 => {
                let rest = reply.get(1..).ok_or(IpcError::Protocol)?;
                let (s, used) = Stored::decode_prefix(rest)
                    .map_err(|_| IpcError::Protocol)?
                    .ok_or(IpcError::Protocol)?;
                if used != rest.len() {
                    return Err(IpcError::Protocol.into());
                }
                return Ok(Ok(Some(s)));
            }
            _ => return Err(IpcError::Protocol.into()),
        };
        r.finish().map_err(IpcError::from)?;
        Ok(answer)
    }

    /// Up to `max` entries from `from`.
    ///
    /// # Errors
    /// [`LogError`].
    pub fn read(&mut self, from: u64, max: u32) -> Result<Vec<Stored>, LogError> {
        let mut body = Vec::with_capacity(12);
        put_u64(&mut body, from);
        put_u32(&mut body, max);
        let reply = self.call(L_READ, &body)?;
        let mut r = Reader::new(&reply);
        let count = r.u32().map_err(IpcError::from)?;
        if count > max.min(MAX_READ) {
            return Err(IpcError::Protocol.into());
        }
        let rest = reply.get(4..).ok_or(IpcError::Protocol)?;
        Ok(decode_stored_all(
            rest,
            usize::try_from(count).unwrap_or(0),
        )?)
    }
}

// Socketpair tests: the vault server is Unix-only.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::super::{Decision, Entry};
    use super::*;
    use std::os::unix::net::UnixStream;

    fn entry(h: Head) -> Stored {
        Stored {
            entry: Entry {
                seq: h.next_seq,
                prev: h.prev,
                time: 1,
                request: [0; 16],
                who: "vaultd".into(),
                op: "unseal".into(),
                name: None,
                version: None,
                decision: Decision::Info,
                detail: Vec::new(),
            }
            .encode()
            .unwrap(),
            sig: None,
        }
    }

    #[test]
    fn append_head_read_over_a_socketpair() {
        let d = std::env::temp_dir().join(format!("ov-auditchan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let (keeper_end, logger_end) = UnixStream::pair().unwrap();
        let dir = d.clone();
        let server = std::thread::spawn(move || {
            let log = super::super::ship::SharedLog::new(
                super::super::file::AuditFile::open(&dir).unwrap(),
            );
            serve_logger(&mut Channel::new(logger_end), &log, &|| Ok(None))
        });
        let mut client = LoggerClient::new(keeper_end);
        assert_eq!(client.head().unwrap(), Head::EMPTY);
        let mut written = Vec::new();
        for _ in 0..3 {
            let head = client.head().unwrap();
            let stored = entry(head);
            client.append(&stored).unwrap();
            written.push(stored);
        }
        // Replaying an entry is refused, and the logger keeps serving.
        assert_eq!(client.append(&written[1]), Err(LogError::Refused));
        assert_eq!(client.head().unwrap().next_seq, 3);
        assert_eq!(client.read(0, 10).unwrap(), written);
        assert_eq!(client.read(2, 10).unwrap(), written[2..].to_vec());
        assert_eq!(client.read(1, 1).unwrap(), written[1..2].to_vec());
        drop(client);
        server.join().unwrap().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
