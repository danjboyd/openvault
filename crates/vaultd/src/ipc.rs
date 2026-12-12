//! Internal channels between vaultd's processes (spec § vaultd server:
//! "imsg-style framed socketpairs").
//!
//! Frame: `len u32be | op u8 | body`, `len` covering op and body, at most
//! [`MAX_FRAME`]. Every buffer is wiped on drop: the frontend↔keeper channel
//! carries admin secret values.
//!
//! - keeper ↔ store: the [`Storage`] calls, served by [`serve_store`] and
//!   called through [`StoreClient`].
//! - frontend ↔ keeper: one admin request (admin name + wire frame) and its
//!   response frame, served by [`serve_keeper`] and called through
//!   [`KeeperClient`].
//!
//! A peer that sends anything malformed is treated as compromised or broken:
//! the receiving side drops the channel, and the parent restarts the set.

use crate::admin::State;
use crate::audit::recorder::Recorder;
use crate::root::SignedRoot;
use crate::session::{Principal, Push, Reply, encode_pushes, read_pushes};
use crate::storage::{KeyFile, Storage, TreeState};
use crate::store::StoreError;
use crate::store::record::Record;
use proto::codec::{put_blob, put_string, put_u8, put_u32, put_u64};
use proto::vault::VaultMsg;
use proto::{Reader, SecretName};
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// Largest internal frame (a full snapshot listing fits easily).
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

/// IPC failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    /// The channel closed or an I/O error occurred.
    Io,
    /// The peer sent something malformed.
    Protocol,
}

impl core::fmt::Display for IpcError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Io => "channel closed",
            Self::Protocol => "malformed internal message",
        })
    }
}

impl std::error::Error for IpcError {}

impl From<std::io::Error> for IpcError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

impl From<proto::ProtoError> for IpcError {
    fn from(_: proto::ProtoError) -> Self {
        Self::Protocol
    }
}

/// One received frame: op code and wiped-on-drop body.
pub type Frame = (u8, Zeroizing<Vec<u8>>);

/// A framed, bidirectional channel.
#[derive(Debug)]
pub struct Channel<T> {
    io: T,
}

impl<T: Read + Write> Channel<T> {
    /// Wrap a stream (one end of a socketpair).
    pub fn new(io: T) -> Self {
        Self { io }
    }

    /// Send one frame.
    ///
    /// # Errors
    /// [`IpcError::Io`]; [`IpcError::Protocol`] if `body` is too large.
    pub fn send(&mut self, op: u8, body: &[u8]) -> Result<(), IpcError> {
        let len = body.len().checked_add(1).ok_or(IpcError::Protocol)?;
        if len > MAX_FRAME {
            return Err(IpcError::Protocol);
        }
        let len32 = u32::try_from(len).map_err(|_| IpcError::Protocol)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(len.saturating_add(4)));
        buf.extend_from_slice(&len32.to_be_bytes());
        buf.push(op);
        buf.extend_from_slice(body);
        self.io.write_all(&buf)?;
        self.io.flush()?;
        Ok(())
    }

    /// Receive one frame; `None` on clean EOF before a frame starts.
    ///
    /// # Errors
    /// [`IpcError::Io`], [`IpcError::Protocol`].
    pub fn recv(&mut self) -> Result<Option<Frame>, IpcError> {
        let mut len = [0u8; 4];
        match self.io.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(_) => return Err(IpcError::Io),
        }
        let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| IpcError::Protocol)?;
        if len == 0 || len > MAX_FRAME {
            return Err(IpcError::Protocol);
        }
        let mut buf = Zeroizing::new(vec![0u8; len]);
        self.io.read_exact(&mut buf)?;
        let op = *buf.first().ok_or(IpcError::Protocol)?;
        buf.remove(0);
        Ok(Some((op, buf)))
    }

    pub(crate) fn call(&mut self, op: u8, body: &[u8]) -> Result<Frame, IpcError> {
        self.send(op, body)?;
        self.recv()?.ok_or(IpcError::Io)
    }
}

// ---- keeper ↔ store ----

const S_APPEND: u8 = 1;
const S_READ_BACK: u8 = 2;
const S_TREE_STATE: u8 = 3;
const S_COMMIT_ROOT: u8 = 4;
const S_ROOT: u8 = 5;
const S_LATEST: u8 = 6;
const S_GET: u8 = 7;
const S_NEXT_VERSION: u8 = 8;
const S_LIST: u8 = 9;
const S_COMPACT: u8 = 10;
const S_READ_FILE: u8 = 11;
const S_RECORD: u8 = 12;
const S_CATCHUP_BEGIN: u8 = 13;
const S_CATCHUP_RECORD: u8 = 14;
const S_CATCHUP_FINISH: u8 = 15;
const S_DISCARD_PENDING: u8 = 16;
const S_MARK_PROMOTED: u8 = 17;
const S_SCRUB: u8 = 18;
const S_BACKUP: u8 = 19;
const S_BACKUP_VERIFY: u8 = 20;
const S_RESTORE_CHECK: u8 = 21;
const S_RESTORE_INSTALL: u8 = 22;
const R_OK: u8 = 0x80;
const R_ERR: u8 = 0x81;

fn err_code(e: StoreError) -> u8 {
    match e {
        StoreError::Io => 1,
        StoreError::Corrupt => 2,
        StoreError::Conflict => 3,
        StoreError::NotFound => 4,
        StoreError::Invalid => 5,
    }
}

fn err_from(c: u8) -> StoreError {
    match c {
        3 => StoreError::Conflict,
        4 => StoreError::NotFound,
        5 => StoreError::Invalid,
        // Unknown codes are treated as the most severe.
        1 => StoreError::Io,
        _ => StoreError::Corrupt,
    }
}

fn put_opt_blob(out: &mut Vec<u8>, v: Option<&[u8]>) -> Result<(), IpcError> {
    match v {
        None => put_u8(out, 0),
        Some(b) => {
            put_u8(out, 1);
            put_blob(out, b, MAX_FRAME)?;
        }
    }
    Ok(())
}

fn read_opt_blob<'a>(r: &mut Reader<'a>) -> Result<Option<&'a [u8]>, IpcError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.blob(MAX_FRAME)?)),
        _ => Err(IpcError::Protocol),
    }
}

/// The catch-up store requests (a standby's, M6 piece 3).
/// Backups and restores (M6 piece 5): store ops 19 to 22.
fn backup_op<S: Storage>(
    store: &mut S,
    op: u8,
    mut r: Reader<'_>,
) -> Result<Result<Vec<u8>, StoreError>, IpcError> {
    let mut out = Vec::new();
    let res = match op {
        S_BACKUP | S_BACKUP_VERIFY => {
            r.finish()?;
            if op == S_BACKUP {
                store.backup()
            } else {
                store.backup_verify()
            }
            .map(|c| put_u64(&mut out, c))
        }
        S_RESTORE_CHECK => {
            let counter = r.u64()?;
            r.finish()?;
            store.restore_check(counter).and_then(|root| {
                put_blob(&mut out, &root.encode(), MAX_FRAME).map_err(|_| StoreError::Invalid)
            })
        }
        _ => {
            let counter = r.u64()?;
            let root = SignedRoot::decode(r.blob(MAX_FRAME)?).map_err(|_| IpcError::Protocol)?;
            r.finish()?;
            store.restore_install(counter, &root)
        }
    };
    Ok(res.map(|()| out))
}

fn catch_up_op<S: Storage>(
    store: &mut S,
    op: u8,
    mut r: Reader<'_>,
) -> Result<Result<(), StoreError>, IpcError> {
    Ok(match op {
        S_CATCHUP_BEGIN => {
            let root = SignedRoot::decode(r.blob(MAX_FRAME)?).map_err(|_| IpcError::Protocol)?;
            r.finish()?;
            store.catch_up_begin(&root)
        }
        S_CATCHUP_RECORD => {
            let rec = Record::decode(r.blob(MAX_FRAME)?).map_err(|_| IpcError::Protocol)?;
            r.finish()?;
            store.catch_up_record(&rec)
        }
        S_DISCARD_PENDING => {
            r.finish()?;
            store.discard_pending()
        }
        S_MARK_PROMOTED => {
            r.finish()?;
            store.mark_promoted()
        }
        S_SCRUB => {
            r.finish()?;
            store.scrub()
        }
        _ => {
            r.finish()?;
            store.catch_up_finish()
        }
    })
}

/// Handle one store request. `Err` here means the request was malformed.
fn store_op<S: Storage>(
    store: &mut S,
    op: u8,
    body: &[u8],
) -> Result<Result<Vec<u8>, StoreError>, IpcError> {
    let mut r = Reader::new(body);
    let mut out = Vec::new();
    let res: Result<(), StoreError> = match op {
        S_APPEND => {
            let rec = Record::decode(r.blob(MAX_FRAME)?).map_err(|_| IpcError::Protocol)?;
            r.finish()?;
            store.append(&rec).map(|i| put_u64(&mut out, i))
        }
        S_READ_BACK | S_RECORD => {
            let i = r.u64()?;
            r.finish()?;
            let rec = if op == S_RECORD {
                store.record(i)
            } else {
                store.read_back(i)
            };
            rec.and_then(|rec| {
                put_blob(&mut out, &rec.encode(), MAX_FRAME).map_err(|_| StoreError::Invalid)
            })
        }
        S_TREE_STATE => {
            r.finish()?;
            store.tree_state().map(|t| {
                put_u64(&mut out, t.tree_size);
                out.extend_from_slice(&t.merkle_root);
                put_u64(&mut out, t.next_counter);
            })
        }
        S_COMMIT_ROOT => {
            let root = SignedRoot::decode(r.blob(MAX_FRAME)?).map_err(|_| IpcError::Protocol)?;
            r.finish()?;
            store.commit_root(&root)
        }
        S_CATCHUP_BEGIN | S_CATCHUP_RECORD | S_CATCHUP_FINISH | S_DISCARD_PENDING
        | S_MARK_PROMOTED | S_SCRUB => {
            return catch_up_op(store, op, r).map(|res| res.map(|()| out));
        }
        S_BACKUP | S_BACKUP_VERIFY | S_RESTORE_CHECK | S_RESTORE_INSTALL => {
            return backup_op(store, op, r);
        }
        S_ROOT => {
            r.finish()?;
            store.root().and_then(|o| {
                put_opt_blob(&mut out, o.map(|x| x.encode()).as_deref())
                    .map_err(|_| StoreError::Invalid)
            })
        }
        S_LATEST | S_GET => {
            let name = SecretName::read(&mut r)?;
            let rec = if op == S_GET {
                let v = r.u64()?;
                r.finish()?;
                store.get(&name, v)
            } else {
                r.finish()?;
                store.latest(&name)
            };
            rec.and_then(|o| {
                put_opt_blob(&mut out, o.map(|x| x.encode()).as_deref())
                    .map_err(|_| StoreError::Invalid)
            })
        }
        S_NEXT_VERSION => {
            let name = SecretName::read(&mut r)?;
            r.finish()?;
            store.next_version(&name).map(|v| put_u64(&mut out, v))
        }
        S_LIST => {
            let prefix = r.string()?;
            r.finish()?;
            store.list(&prefix).and_then(|items| {
                let n = u32::try_from(items.len()).map_err(|_| StoreError::Invalid)?;
                put_u32(&mut out, n);
                for (name, v) in items {
                    name.write(&mut out).map_err(|_| StoreError::Invalid)?;
                    put_u64(&mut out, v);
                }
                Ok(())
            })
        }
        S_COMPACT => {
            r.finish()?;
            store.compact()
        }
        S_READ_FILE => {
            let which = KeyFile::from_code(r.u8()?).ok_or(IpcError::Protocol)?;
            r.finish()?;
            store
                .read_file(which)
                .and_then(|o| put_opt_blob(&mut out, o.as_deref()).map_err(|_| StoreError::Invalid))
        }
        _ => return Err(IpcError::Protocol),
    };
    Ok(res.map(|()| out))
}

/// The store process's loop: serve requests until the keeper hangs up.
///
/// # Errors
/// [`IpcError`] when the channel breaks or the keeper misbehaves.
pub fn serve_store<S: Storage, T: Read + Write>(
    chan: &mut Channel<T>,
    store: &mut S,
) -> Result<(), IpcError> {
    while let Some((op, body)) = chan.recv()? {
        match store_op(store, op, &body)? {
            Ok(out) => chan.send(R_OK, &out)?,
            Err(e) => chan.send(R_ERR, &[err_code(e)])?,
        }
    }
    Ok(())
}

/// The keeper's handle on the store process.
#[derive(Debug)]
pub struct StoreClient<T> {
    chan: Channel<T>,
}

impl<T: Read + Write> StoreClient<T> {
    /// Wrap the keeper's end of the store channel.
    pub fn new(io: T) -> Self {
        Self {
            chan: Channel::new(io),
        }
    }

    /// A broken channel or a malformed reply is reported as `Corrupt`: the
    /// keeper cannot trust the store any more and must stop.
    fn call(&mut self, op: u8, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        match self.chan.call(op, body) {
            Ok((R_OK, out)) => Ok(out),
            Ok((R_ERR, out)) if out.len() == 1 => Err(err_from(out.first().copied().unwrap_or(0))),
            Ok(_) | Err(IpcError::Protocol) => Err(StoreError::Corrupt),
            Err(IpcError::Io) => Err(StoreError::Io),
        }
    }

    fn call_u64(&mut self, op: u8) -> Result<u64, StoreError> {
        let out = self.call(op, &[])?;
        let mut r = Reader::new(&out);
        let v = r.u64().map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Ok(v)
    }

    fn opt_record(out: &[u8]) -> Result<Option<Record>, StoreError> {
        let mut r = Reader::new(out);
        let rec = read_opt_blob(&mut r).map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        rec.map(Record::decode).transpose()
    }
}

fn name_body(name: &SecretName) -> Result<Vec<u8>, StoreError> {
    let mut b = Vec::new();
    name.write(&mut b).map_err(|_| StoreError::Invalid)?;
    Ok(b)
}

impl<T: Read + Write> Storage for StoreClient<T> {
    fn append(&mut self, rec: &Record) -> Result<u64, StoreError> {
        let mut b = Vec::new();
        put_blob(&mut b, &rec.encode(), MAX_FRAME).map_err(|_| StoreError::Invalid)?;
        let out = self.call(S_APPEND, &b)?;
        let mut r = Reader::new(&out);
        let i = r.u64().map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Ok(i)
    }

    fn read_back(&mut self, index: u64) -> Result<Record, StoreError> {
        let out = self.call(S_READ_BACK, &index.to_be_bytes())?;
        let mut r = Reader::new(&out);
        let rec = r.blob(MAX_FRAME).map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Record::decode(rec)
    }

    fn record(&mut self, index: u64) -> Result<Record, StoreError> {
        let out = self.call(S_RECORD, &index.to_be_bytes())?;
        let mut r = Reader::new(&out);
        let rec = r.blob(MAX_FRAME).map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Record::decode(rec)
    }

    fn tree_state(&mut self) -> Result<TreeState, StoreError> {
        let out = self.call(S_TREE_STATE, &[])?;
        let mut r = Reader::new(&out);
        let t = (|| -> Result<TreeState, proto::ProtoError> {
            Ok(TreeState {
                tree_size: r.u64()?,
                merkle_root: r.array()?,
                next_counter: r.u64()?,
            })
        })()
        .map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Ok(t)
    }

    fn commit_root(&mut self, root: &SignedRoot) -> Result<(), StoreError> {
        let mut b = Vec::new();
        put_blob(&mut b, &root.encode(), MAX_FRAME).map_err(|_| StoreError::Invalid)?;
        self.call(S_COMMIT_ROOT, &b).map(|_| ())
    }

    fn catch_up_begin(&mut self, root: &SignedRoot) -> Result<(), StoreError> {
        let mut b = Vec::new();
        put_blob(&mut b, &root.encode(), MAX_FRAME).map_err(|_| StoreError::Invalid)?;
        self.call(S_CATCHUP_BEGIN, &b).map(|_| ())
    }

    fn catch_up_record(&mut self, rec: &Record) -> Result<(), StoreError> {
        let mut b = Vec::new();
        put_blob(&mut b, &rec.encode(), MAX_FRAME).map_err(|_| StoreError::Invalid)?;
        self.call(S_CATCHUP_RECORD, &b).map(|_| ())
    }

    fn catch_up_finish(&mut self) -> Result<(), StoreError> {
        self.call(S_CATCHUP_FINISH, &[]).map(|_| ())
    }

    fn restore_check(&mut self, counter: u64) -> Result<SignedRoot, StoreError> {
        let out = self.call(S_RESTORE_CHECK, &counter.to_be_bytes())?;
        let mut r = Reader::new(&out);
        let root = SignedRoot::decode(r.blob(MAX_FRAME).map_err(|_| StoreError::Corrupt)?)
            .map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Ok(root)
    }

    fn restore_install(&mut self, counter: u64, root: &SignedRoot) -> Result<(), StoreError> {
        let mut b = counter.to_be_bytes().to_vec();
        put_blob(&mut b, &root.encode(), MAX_FRAME).map_err(|_| StoreError::Invalid)?;
        self.call(S_RESTORE_INSTALL, &b).map(|_| ())
    }

    fn discard_pending(&mut self) -> Result<(), StoreError> {
        self.call(S_DISCARD_PENDING, &[]).map(|_| ())
    }

    fn mark_promoted(&mut self) -> Result<(), StoreError> {
        self.call(S_MARK_PROMOTED, &[]).map(|_| ())
    }

    fn scrub(&mut self) -> Result<(), StoreError> {
        self.call(S_SCRUB, &[]).map(|_| ())
    }

    fn backup(&mut self) -> Result<u64, StoreError> {
        self.call_u64(S_BACKUP)
    }

    fn backup_verify(&mut self) -> Result<u64, StoreError> {
        self.call_u64(S_BACKUP_VERIFY)
    }

    fn root(&mut self) -> Result<Option<SignedRoot>, StoreError> {
        let out = self.call(S_ROOT, &[])?;
        let mut r = Reader::new(&out);
        let b = read_opt_blob(&mut r).map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        b.map(|x| SignedRoot::decode(x).map_err(|_| StoreError::Corrupt))
            .transpose()
    }

    fn latest(&mut self, name: &SecretName) -> Result<Option<Record>, StoreError> {
        let out = self.call(S_LATEST, &name_body(name)?)?;
        Self::opt_record(&out)
    }

    fn get(&mut self, name: &SecretName, version: u64) -> Result<Option<Record>, StoreError> {
        let mut b = name_body(name)?;
        put_u64(&mut b, version);
        let out = self.call(S_GET, &b)?;
        Self::opt_record(&out)
    }

    fn next_version(&mut self, name: &SecretName) -> Result<u64, StoreError> {
        let out = self.call(S_NEXT_VERSION, &name_body(name)?)?;
        let mut r = Reader::new(&out);
        let v = r.u64().map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Ok(v)
    }

    fn list(&mut self, prefix: &str) -> Result<Vec<(SecretName, u64)>, StoreError> {
        let mut b = Vec::new();
        put_string(&mut b, prefix).map_err(|_| StoreError::Invalid)?;
        let out = self.call(S_LIST, &b)?;
        let mut r = Reader::new(&out);
        let parse = |r: &mut Reader<'_>| -> Result<Vec<(SecretName, u64)>, proto::ProtoError> {
            let n = r.u32()?;
            let mut v = Vec::new();
            for _ in 0..n {
                v.push((SecretName::read(r)?, r.u64()?));
            }
            Ok(v)
        };
        let items = parse(&mut r).map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Ok(items)
    }

    fn compact(&mut self) -> Result<(), StoreError> {
        self.call(S_COMPACT, &[]).map(|_| ())
    }

    fn read_file(&mut self, which: KeyFile) -> Result<Option<Vec<u8>>, StoreError> {
        let out = self.call(S_READ_FILE, &[which.code()])?;
        let mut r = Reader::new(&out);
        let b = read_opt_blob(&mut r).map_err(|_| StoreError::Corrupt)?;
        r.finish().map_err(|_| StoreError::Corrupt)?;
        Ok(b.map(<[u8]>::to_vec))
    }
}

// ---- frontend ↔ keeper ----

/// A request: principal, then the frame.
const K_REQ: u8 = 1;
/// The frontend saw a cloned identity: revoke it.
const K_CLONE: u8 = 2;
const K_REPLY: u8 = 0x80;
/// The keeper halted after a failed write; the frontend must stop.
const K_HALTED: u8 = 0x82;

fn encode_reply(frame: &[u8], pushes: &[Push]) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let mut out = Zeroizing::new(Vec::new());
    put_blob(&mut out, frame, MAX_FRAME)?;
    encode_pushes(&mut out, pushes)?;
    Ok(out)
}

/// Encode a reply message, turning one too large for a frame (a list of
/// thousands of names) into an error reply: the keeper must not exit over
/// it, since a restart reseals the vault.
fn reply_frame(reply: &VaultMsg) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    match reply.encode_frame() {
        Ok(b) => Ok(b),
        Err(_) => VaultMsg::Error(proto::vault::Error {
            request_id: *reply.request_id(),
            code: proto::vault::ErrorCode::UNAVAILABLE,
        })
        .encode_frame()
        .map_err(|_| IpcError::Protocol),
    }
}

/// The keeper process's loop: one request at a time. Every request is
/// written to the audit log (through `audit`) before its reply is sent.
///
/// # Errors
/// [`IpcError`] when the channel breaks or the frontend misbehaves, and
/// [`IpcError::Io`] when the audit log can't be written: the reply is then
/// withheld, the keeper exits and the parent restarts the set sealed.
/// Returns `Ok` after reporting a halt, so the caller exits and the parent
/// restarts; also when the daily restart is due (N60).
///
/// `wait` waits a while for the next request: `false` if none came, and
/// the keeper then runs what is due ([`State::tick`]), so an idle vault
/// still scrubs, rechecks its witnesses and restarts on time.
pub fn serve_keeper<S: Storage, T: Read + Write, L: Read + Write>(
    chan: &mut Channel<T>,
    state: &mut State<S>,
    audit: &mut Recorder<L>,
    now: impl Fn() -> u64,
    mut wait: impl FnMut() -> bool,
) -> Result<(), IpcError> {
    let logged = |r: Result<(), crate::audit::chan::LogError>| r.map_err(|_| IpcError::Io);
    loop {
        while !wait() {
            let t = now();
            if state.tick(t) {
                logged(audit.event(state, "daily-restart", None, t))?;
                return Ok(());
            }
            if state.is_halted() {
                return Ok(());
            }
        }
        let Some((op, body)) = chan.recv()? else {
            return Ok(());
        };
        let mut r = Reader::new(&body);
        let (frame, pushes) = match op {
            K_REQ => {
                let who = Principal::read(&mut r)?;
                let frame = r.blob(MAX_FRAME)?;
                r.finish()?;
                let t = now();
                let (described, reply, pushes) = if let Ok(req) = VaultMsg::decode_frame(frame) {
                    // Described before dispatch consumes it.
                    let d = crate::audit::describe::describe(&req);
                    let asked = crate::audit::recorder::AuditRequest::of(&req);
                    let (mut reply, pushes) = state.dispatch(&who, req, t);
                    if let Some(a) = asked {
                        logged(audit.answer(state, a, &mut reply))?;
                    }
                    (Some(d), reply, pushes)
                } else {
                    let reply = VaultMsg::Error(proto::vault::Error {
                        request_id: [0; 16],
                        code: proto::vault::ErrorCode::BAD_REQUEST,
                    });
                    (None, reply, Vec::new())
                };
                logged(audit.request(state, &who, described, &reply, t))?;
                (reply_frame(&reply)?, pushes)
            }
            K_CLONE => {
                let id = r.array::<16>()?;
                r.finish()?;
                let t = now();
                let pushes = state.clone_detected(&id, t);
                logged(audit.event(
                    state,
                    "clone-suspend",
                    Some(format!("agent:{}", crate::pki::hex16(&id))),
                    t,
                ))?;
                (Zeroizing::new(Vec::new()), pushes)
            }
            _ => return Err(IpcError::Protocol),
        };
        chan.send(K_REPLY, &encode_reply(&frame, &pushes)?)?;
        if state.is_halted() {
            chan.send(K_HALTED, &[])?;
            return Ok(());
        }
        // A busy vault restarts on time too, between requests.
        let t = now();
        if state.tick(t) {
            logged(audit.event(state, "daily-restart", None, t))?;
            return Ok(());
        }
    }
}

/// The frontend's handle on the keeper.
#[derive(Debug)]
pub struct KeeperClient<T> {
    chan: Channel<T>,
}

impl<T: Read + Write> KeeperClient<T> {
    /// Wrap the frontend's end of the keeper channel.
    pub fn new(io: T) -> Self {
        Self {
            chan: Channel::new(io),
        }
    }

    fn reply(&mut self, op: u8, body: &[u8]) -> Result<Reply, IpcError> {
        match self.chan.call(op, body)? {
            (K_REPLY, out) => {
                let mut r = Reader::new(&out);
                let frame = Zeroizing::new(r.blob(MAX_FRAME)?.to_vec());
                let pushes = read_pushes(&mut r)?;
                r.finish()?;
                Ok(Reply { frame, pushes })
            }
            _ => Err(IpcError::Protocol),
        }
    }

    /// Forward one request from `who`; returns the reply and pushes.
    ///
    /// # Errors
    /// [`IpcError`].
    pub fn request(&mut self, who: &Principal, frame: &[u8]) -> Result<Reply, IpcError> {
        let mut b = Zeroizing::new(Vec::new());
        who.encode(&mut b)?;
        put_blob(&mut b, frame, MAX_FRAME)?;
        self.reply(K_REQ, &b)
    }

    /// Forward one admin request; returns the response frame.
    ///
    /// # Errors
    /// [`IpcError`].
    pub fn admin(&mut self, admin: &str, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, IpcError> {
        Ok(self
            .request(
                &Principal::Admin {
                    name: admin.to_owned(),
                    cert: [0; 32],
                },
                frame,
            )?
            .frame)
    }

    /// Report a cloned identity; returns the pushes for its sessions.
    ///
    /// # Errors
    /// [`IpcError`].
    pub fn clone_detected(&mut self, id: &[u8; 16]) -> Result<Vec<Push>, IpcError> {
        Ok(self.reply(K_CLONE, id)?.pushes)
    }
}

// Socketpair tests: the vault server is Unix-only.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use crate::service::{self, SealedVault};
    use std::os::unix::net::UnixStream;

    #[test]
    fn keeper_over_store_channel_end_to_end() {
        let r: [u8; 8] = crypto::rng::array();
        let dir = std::env::temp_dir().join(format!("ov-ipc-{}", u64::from_be_bytes(r)));
        let (shares, v) = service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        drop(v);

        let (keeper_end, store_end) = UnixStream::pair().unwrap();
        let d2 = dir.clone();
        let store_thread = std::thread::spawn(move || {
            let mut store = SealedVault::open(&d2).unwrap().into_storage();
            serve_store(&mut Channel::new(store_end), &mut store)
        });

        let mut sv = SealedVault::with_storage(StoreClient::new(keeper_end)).unwrap();
        sv.submit(shares[0].as_slice()).unwrap();
        sv.submit(shares[1].as_slice()).unwrap();
        let mut vault = sv.unseal().map_err(|b| b.1).unwrap();
        let n = SecretName::new("ipc/x").unwrap();
        assert_eq!(vault.put(&n, b"a", [0; 32], 2).unwrap(), 1);
        assert_eq!(vault.put(&n, b"b", [0; 32], 3).unwrap(), 2);
        assert_eq!(vault.get(&n, Some(1)).unwrap().value.as_slice(), b"a");
        assert_eq!(vault.list("ipc/").unwrap(), vec![(n.clone(), 2)]);
        vault.delete(&n, 4).unwrap();
        assert!(vault.get(&n, None).is_err());
        vault.compact().unwrap();
        assert_eq!(vault.root().unwrap().unwrap().body.counter, 4);
        drop(vault);
        store_thread.join().unwrap().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// How the fake logger fails on its first append.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Crash {
        /// The write fails and the logger says so.
        ErrReply,
        /// The logger dies before writing.
        BeforeWrite,
        /// The logger writes and fsyncs, then dies before answering.
        AfterWrite,
    }

    /// A logger over the real file that fails its first append as `crash`.
    fn failing_logger(dir: &std::path::Path, io: UnixStream, crash: Crash) {
        use crate::audit::chan::{E_IO, L_APPEND, L_HEAD, R_ERR, R_OK};
        let mut log = crate::audit::file::AuditFile::open(dir).unwrap();
        let mut chan = Channel::new(io);
        while let Some((op, body)) = chan.recv().unwrap() {
            match op {
                L_HEAD => {
                    let h = log.head();
                    let mut out = Vec::new();
                    put_u64(&mut out, h.next_seq);
                    out.extend_from_slice(&h.prev);
                    chan.send(R_OK, &out).unwrap();
                }
                L_APPEND => match crash {
                    Crash::ErrReply => chan.send(R_ERR, &[E_IO]).unwrap(),
                    Crash::BeforeWrite => return,
                    Crash::AfterWrite => {
                        let (st, _) = crate::audit::Stored::decode_prefix(&body).unwrap().unwrap();
                        log.append(&st).unwrap();
                        return;
                    }
                },
                _ => panic!("unexpected logger op {op}"),
            }
        }
    }

    /// What the frontend got, and how the keeper ended.
    type Outcome = (Result<Zeroizing<Vec<u8>>, IpcError>, Result<(), IpcError>);

    /// One admin status request through a keeper whose logger is `logger`;
    /// returns the frontend's result and the keeper's.
    fn status_through(
        dir: &std::path::Path,
        logger: impl FnOnce(UnixStream) + Send + 'static,
    ) -> Outcome {
        let (k_log, l_end) = UnixStream::pair().unwrap();
        let (k_front, f_end) = UnixStream::pair().unwrap();
        let lt = std::thread::spawn(move || logger(l_end));
        let d = dir.to_path_buf();
        let kt = std::thread::spawn(move || {
            let mut state =
                State::Sealed(SealedVault::open(&d).unwrap(), crate::agents::Agents::new());
            let mut rec = Recorder::open(crate::audit::chan::LoggerClient::new(k_log)).unwrap();
            serve_keeper(
                &mut Channel::new(k_front),
                &mut state,
                &mut rec,
                || 7,
                || true,
            )
        });
        let req = VaultMsg::AdminStatus(proto::vault::AdminSimple {
            request_id: [9; 16],
        });
        let mut front = KeeperClient::new(f_end);
        let got = front.admin("alice", &req.encode_frame().unwrap());
        drop(front);
        let kept = kt.join().unwrap();
        lt.join().unwrap();
        (got, kept)
    }

    /// The keeper never releases a reply the log hasn't durably taken: a
    /// failed write, a logger that dies before writing, and one that dies
    /// after writing but before answering all withhold the reply and stop
    /// the keeper. The log is never left out of chain, and a restarted
    /// logger carries on from what was written.
    #[test]
    fn keeper_withholds_replies_the_logger_did_not_confirm() {
        for crash in [Crash::ErrReply, Crash::BeforeWrite, Crash::AfterWrite] {
            let r: [u8; 8] = crypto::rng::array();
            let dir = std::env::temp_dir().join(format!("ov-crash-{}", u64::from_be_bytes(r)));
            drop(service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap());

            let d = dir.clone();
            let (got, kept) = status_through(&dir, move |io| failing_logger(&d, io, crash));
            assert!(got.is_err(), "{crash:?}: a reply was released");
            assert_eq!(kept, Err(IpcError::Io), "{crash:?}: keeper didn't stop");

            let written = crate::audit::file::AuditFile::open(&dir)
                .unwrap()
                .head()
                .next_seq;
            assert_eq!(written, u64::from(crash == Crash::AfterWrite), "{crash:?}");

            // Restart with a real logger: the chain carries on and verifies.
            let d = dir.clone();
            let (got, kept) = status_through(&dir, move |io| {
                let log = crate::audit::ship::SharedLog::new(
                    crate::audit::file::AuditFile::open(&d).unwrap(),
                );
                crate::audit::chan::serve_logger(&mut Channel::new(io), &log, &|| Ok(None))
                    .unwrap();
            });
            assert!(got.is_ok(), "{crash:?}: {got:?}");
            assert_eq!(kept, Ok(()));
            let bytes = std::fs::read(dir.join("audit").join("log")).unwrap();
            let audit = crypto::sign::DualPublicKey::decode(
                &std::fs::read(dir.join(crate::audit::AUDIT_PUB)).unwrap(),
            )
            .unwrap();
            let root = crate::adminseal::KeeperPub::decode(
                &std::fs::read(dir.join(crate::adminseal::KEEPER_PUB)).unwrap(),
            )
            .unwrap()
            .root;
            let (report, torn) = crate::audit::verify_file(&bytes, &audit, &root).unwrap();
            assert!(!torn);
            assert_eq!(report.entries, written + 1, "{crash:?}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn malformed_frames_are_refused() {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(&0u32.to_be_bytes()).unwrap();
        assert_eq!(Channel::new(a).recv().unwrap_err(), IpcError::Protocol);
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(&u32::MAX.to_be_bytes()).unwrap();
        assert_eq!(Channel::new(a).recv().unwrap_err(), IpcError::Protocol);
        // Unknown store op: the server drops the channel.
        let (a, b) = UnixStream::pair().unwrap();
        let mut client = Channel::new(b);
        client.send(99, &[]).unwrap();
        let mut store = crate::store::Store::open(
            &std::env::temp_dir().join(format!(
                "ov-ipc-bad-{}",
                u64::from_be_bytes(crypto::rng::array())
            )),
            crate::keeper::ceremony(2, 3, 1, b"k")
                .unwrap()
                .1
                .root_public(),
        )
        .unwrap();
        assert_eq!(
            serve_store(&mut Channel::new(a), &mut store).unwrap_err(),
            IpcError::Protocol
        );
    }
}
