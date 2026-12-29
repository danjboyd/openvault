//! The audit log's entries, hash chain and verification (spec § Integrity
//! "Audit log", docs/m6-plan.md piece 0).
//!
//! An entry records who did what to which secret, and the decision, never
//! a value. Entries form a hash chain: each carries the hash of the one
//! before (the first, [`GENESIS`]). The keeper signs an entry's hash with
//! the audit key (label `"audit"`) when it is unsealed. While sealed it has
//! no key, so entries (unseal attempts) go unsigned; the next signed entry
//! covers them through the chain. Every signed database root is also an
//! entry, so the chain and the roots interlock: dropping or reordering
//! either shows up in the other.
//!
//! Entry layout (big-endian, `proto::codec` conventions):
//! `format u8 | seq u64 | prev [32] | time u64 | request [16] | who str |
//!  op str | name opt-str | version opt-u64 | decision u8 | detail blob`
//!
//! Hash: `SHA-512/256("openvault audit entry v1\0" || entry)`.
//!
//! On disk, and between processes, a stored entry is
//! `len u32 | entry | signed u8 | [dual signature]`, with `len` covering
//! the entry only.

pub mod chan;
pub mod collect;
pub mod describe;
pub mod file;
pub mod recorder;
pub mod ship;

use crate::root::{self, SignedRoot};
use crypto::hash::{HASH_LEN, Hash, sha512_256};
use crypto::sign::{self, DUAL_SIG_LEN, DualPublicKey, DualSignature};
use proto::codec::{Reader, put_blob, put_opt_u64, put_string, put_u8, put_u32, put_u64};

/// Entry format version.
pub const AUDIT_FORMAT: u8 = 1;
/// Signature label for audit entries.
pub const LABEL: &str = "audit";
/// The `prev` of the first entry.
pub const GENESIS: Hash = [0u8; HASH_LEN];
/// The operation name of a database-root entry; its detail is the
/// encoded [`SignedRoot`].
pub const OP_ROOT: &str = "root";
/// The operation name of an entry saying roots were committed that this
/// log never held (DECISIONS N80): those a standby received from its
/// primary, before it was promoted, are logged on that primary. Its
/// `version` is the first such counter and its detail the last, as 8
/// big-endian bytes; the next root must follow the last.
pub const OP_ROOTS_ELSEWHERE: &str = "roots-elsewhere";
/// Largest detail: a signed root fits.
pub const MAX_DETAIL: usize = 4096;
/// Largest encoded entry.
pub const MAX_ENTRY: usize = 8192;

const DOMAIN: &[u8] = b"openvault audit entry v1\0";

/// What was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Allowed and done.
    Allow,
    /// Refused by policy, tier or authentication.
    Deny,
    /// Failed for another reason.
    Error,
    /// An event, not a request (a root, a start).
    Info,
}

impl Decision {
    const fn code(self) -> u8 {
        match self {
            Self::Allow => 1,
            Self::Deny => 2,
            Self::Error => 3,
            Self::Info => 4,
        }
    }

    const fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::Allow),
            2 => Some(Self::Deny),
            3 => Some(Self::Error),
            4 => Some(Self::Info),
            _ => None,
        }
    }

    /// Lower-case name, for `audit tail`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Error => "error",
            Self::Info => "info",
        }
    }
}

/// One audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Position in the chain, from 0.
    pub seq: u64,
    /// Hash of the previous entry ([`GENESIS`] for the first).
    pub prev: Hash,
    /// Unix seconds.
    pub time: u64,
    /// The request this answers (zeros for events).
    pub request: [u8; 16],
    /// The admin or agent, as authenticated.
    pub who: String,
    /// The operation (`get`, `put`, `unseal`, [`OP_ROOT`], …).
    pub op: String,
    /// The secret's name, if any.
    pub name: Option<String>,
    /// The secret's version (or the root's counter), if any.
    pub version: Option<u64>,
    /// The outcome.
    pub decision: Decision,
    /// Extra bytes: the signed root for [`OP_ROOT`], else empty.
    pub detail: Vec<u8>,
}

/// Why entries were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// Bytes that don't parse.
    Malformed,
    /// An entry whose `seq` isn't the next one.
    Sequence(u64),
    /// An entry whose `prev` isn't the previous entry's hash.
    Chain(u64),
    /// A signature that doesn't verify.
    Signature(u64),
    /// A root entry that doesn't verify or doesn't follow the last root.
    Root(u64),
}

impl core::fmt::Display for AuditError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed audit entry"),
            Self::Sequence(s) => write!(f, "audit entry {s}: out of sequence"),
            Self::Chain(s) => write!(f, "audit entry {s}: breaks the hash chain"),
            Self::Signature(s) => write!(f, "audit entry {s}: bad signature"),
            Self::Root(s) => write!(f, "audit entry {s}: bad or out-of-order root"),
        }
    }
}

impl std::error::Error for AuditError {}

fn put_opt_string(out: &mut Vec<u8>, v: Option<&str>) -> Result<(), AuditError> {
    match v {
        None => put_u8(out, 0),
        Some(s) => {
            put_u8(out, 1);
            put_string(out, s).map_err(|_| AuditError::Malformed)?;
        }
    }
    Ok(())
}

impl Entry {
    /// The entry's bytes.
    ///
    /// # Errors
    /// [`AuditError::Malformed`] if a field is too long.
    pub fn encode(&self) -> Result<Vec<u8>, AuditError> {
        let mut out = Vec::with_capacity(self.detail.len().saturating_add(128));
        put_u8(&mut out, AUDIT_FORMAT);
        put_u64(&mut out, self.seq);
        out.extend_from_slice(&self.prev);
        put_u64(&mut out, self.time);
        out.extend_from_slice(&self.request);
        put_string(&mut out, &self.who).map_err(|_| AuditError::Malformed)?;
        put_string(&mut out, &self.op).map_err(|_| AuditError::Malformed)?;
        put_opt_string(&mut out, self.name.as_deref())?;
        put_opt_u64(&mut out, self.version);
        put_u8(&mut out, self.decision.code());
        put_blob(&mut out, &self.detail, MAX_DETAIL).map_err(|_| AuditError::Malformed)?;
        if out.len() > MAX_ENTRY {
            return Err(AuditError::Malformed);
        }
        Ok(out)
    }

    /// Parse [`encode`](Self::encode)'s output, exactly.
    ///
    /// # Errors
    /// [`AuditError::Malformed`].
    pub fn decode(b: &[u8]) -> Result<Self, AuditError> {
        let m = |_| AuditError::Malformed;
        if b.len() > MAX_ENTRY {
            return Err(AuditError::Malformed);
        }
        let mut r = Reader::new(b);
        if r.u8().map_err(m)? != AUDIT_FORMAT {
            return Err(AuditError::Malformed);
        }
        let seq = r.u64().map_err(m)?;
        let prev = r.array::<HASH_LEN>().map_err(m)?;
        let time = r.u64().map_err(m)?;
        let request = r.array::<16>().map_err(m)?;
        let who = r.string().map_err(m)?;
        let op = r.string().map_err(m)?;
        let name = if r.option_tag().map_err(m)? {
            Some(r.string().map_err(m)?)
        } else {
            None
        };
        let version = r.opt_u64().map_err(m)?;
        let decision = Decision::from_code(r.u8().map_err(m)?).ok_or(AuditError::Malformed)?;
        let detail = r.blob(MAX_DETAIL).map_err(m)?.to_vec();
        r.finish().map_err(m)?;
        Ok(Self {
            seq,
            prev,
            time,
            request,
            who,
            op,
            name,
            version,
            decision,
            detail,
        })
    }
}

/// The chain hash of an encoded entry.
#[must_use]
pub fn entry_hash(encoded: &[u8]) -> Hash {
    sha512_256(&[DOMAIN, encoded])
}

/// An encoded entry and, if the keeper was unsealed, its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// [`Entry::encode`] output.
    pub entry: Vec<u8>,
    /// Dual signature over [`entry_hash`] under [`LABEL`].
    pub sig: Option<DualSignature>,
}

impl Stored {
    /// `len u32 | entry | signed u8 | [signature]`.
    ///
    /// # Errors
    /// [`AuditError::Malformed`] for an oversized entry.
    pub fn encode(&self) -> Result<Vec<u8>, AuditError> {
        if self.entry.len() > MAX_ENTRY {
            return Err(AuditError::Malformed);
        }
        let mut out = Vec::with_capacity(self.entry.len().saturating_add(5 + DUAL_SIG_LEN));
        put_u32(
            &mut out,
            u32::try_from(self.entry.len()).map_err(|_| AuditError::Malformed)?,
        );
        out.extend_from_slice(&self.entry);
        match &self.sig {
            None => put_u8(&mut out, 0),
            Some(s) => {
                put_u8(&mut out, 1);
                out.extend_from_slice(&s.encode());
            }
        }
        Ok(out)
    }

    /// Parse one stored entry from the front of `b`; returns it and the
    /// bytes it used. `Ok(None)` for a torn tail (fewer bytes than the
    /// entry claims): the caller decides whether that is a crash remnant.
    ///
    /// # Errors
    /// [`AuditError::Malformed`].
    pub fn decode_prefix(b: &[u8]) -> Result<Option<(Self, usize)>, AuditError> {
        let Some(len) = b.get(..4) else {
            return Ok(None);
        };
        let len = u32::from_be_bytes(len.try_into().map_err(|_| AuditError::Malformed)?);
        let len = usize::try_from(len).map_err(|_| AuditError::Malformed)?;
        if len > MAX_ENTRY {
            return Err(AuditError::Malformed);
        }
        // `len` <= MAX_ENTRY, so none of these sums can overflow.
        let (body_end, sig_end) = (len.saturating_add(4), len.saturating_add(5 + DUAL_SIG_LEN));
        let Some(entry) = b.get(4..body_end) else {
            return Ok(None);
        };
        let Some(&flag) = b.get(body_end) else {
            return Ok(None);
        };
        let (sig, used) = match flag {
            0 => (None, body_end.saturating_add(1)),
            1 => {
                let Some(s) = b.get(body_end.saturating_add(1)..sig_end) else {
                    return Ok(None);
                };
                (
                    Some(DualSignature::decode(s).map_err(|_| AuditError::Malformed)?),
                    sig_end,
                )
            }
            _ => return Err(AuditError::Malformed),
        };
        Ok(Some((
            Self {
                entry: entry.to_vec(),
                sig,
            },
            used,
        )))
    }
}

/// The chain's head: what the next entry must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// The next entry's `seq`.
    pub next_seq: u64,
    /// The next entry's `prev`.
    pub prev: Hash,
}

impl Head {
    /// An empty log.
    pub const EMPTY: Self = Self {
        next_seq: 0,
        prev: GENESIS,
    };

    /// Check that `encoded` (an entry) comes next, and advance past it.
    ///
    /// # Errors
    /// [`AuditError::Malformed`], [`AuditError::Sequence`] or
    /// [`AuditError::Chain`].
    pub fn append(&mut self, encoded: &[u8]) -> Result<Entry, AuditError> {
        let e = Entry::decode(encoded)?;
        if e.seq != self.next_seq {
            return Err(AuditError::Sequence(e.seq));
        }
        if e.prev != self.prev {
            return Err(AuditError::Chain(e.seq));
        }
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(AuditError::Sequence(e.seq))?;
        self.prev = entry_hash(encoded);
        Ok(e)
    }
}

/// What [`verify`] found in a sound log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Report {
    /// Entries checked.
    pub entries: u64,
    /// Of those, signed.
    pub signed: u64,
    /// Unsigned entries after the last signed one: chained, but not yet
    /// covered by a signature.
    pub unanchored: u64,
    /// Root entries.
    pub roots: u64,
    /// The last root's counter.
    pub last_root: Option<u64>,
    /// Roots this log says were logged elsewhere ([`OP_ROOTS_ELSEWHERE`]).
    pub elsewhere: u64,
}

/// Checks a log entry by entry, from its first (see [`verify`]).
#[derive(Debug, Clone)]
pub struct Verifier<'k> {
    audit_pk: &'k DualPublicKey,
    root_pk: &'k DualPublicKey,
    head: Head,
    rep: Report,
}

impl<'k> Verifier<'k> {
    /// Start at the first entry.
    #[must_use]
    pub const fn new(audit_pk: &'k DualPublicKey, root_pk: &'k DualPublicKey) -> Self {
        Self {
            audit_pk,
            root_pk,
            head: Head::EMPTY,
            rep: Report {
                entries: 0,
                signed: 0,
                unanchored: 0,
                roots: 0,
                last_root: None,
                elsewhere: 0,
            },
        }
    }

    /// Check the next entry.
    ///
    /// # Errors
    /// The problem found; the log is unsound from that entry on.
    pub fn push(&mut self, s: &Stored) -> Result<(), AuditError> {
        let e = self.head.append(&s.entry)?;
        let rep = &mut self.rep;
        rep.entries = rep.entries.saturating_add(1);
        match &s.sig {
            Some(sig) => {
                sign::verify(self.audit_pk, LABEL, &entry_hash(&s.entry), sig)
                    .map_err(|_| AuditError::Signature(e.seq))?;
                rep.signed = rep.signed.saturating_add(1);
                rep.unanchored = 0;
            }
            None => rep.unanchored = rep.unanchored.saturating_add(1),
        }
        if e.op == OP_ROOT {
            let r = SignedRoot::decode(&e.detail).map_err(|_| AuditError::Root(e.seq))?;
            r.verify(self.root_pk)
                .map_err(|_| AuditError::Root(e.seq))?;
            if e.version != Some(r.body.counter) {
                return Err(AuditError::Root(e.seq));
            }
            if let Some(last) = rep.last_root
                && last.checked_add(1) != Some(r.body.counter)
            {
                return Err(AuditError::Root(e.seq));
            }
            rep.last_root = Some(r.body.counter);
            rep.roots = rep.roots.saturating_add(1);
        } else if e.op == OP_ROOTS_ELSEWHERE {
            let first = e.version.ok_or(AuditError::Root(e.seq))?;
            let last = <[u8; 8]>::try_from(e.detail.as_slice())
                .map(u64::from_be_bytes)
                .map_err(|_| AuditError::Root(e.seq))?;
            if last < first
                || rep
                    .last_root
                    .is_some_and(|l| l.checked_add(1) != Some(first))
            {
                return Err(AuditError::Root(e.seq));
            }
            rep.last_root = Some(last);
            rep.elsewhere = rep
                .elsewhere
                .saturating_add(last.saturating_sub(first).saturating_add(1));
        }
        Ok(())
    }

    /// What has been checked so far.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.rep
    }
}

/// Verify a whole log from its first entry: the hash chain, every
/// signature (audit key), and every root (root key; counters strictly one
/// apart, after the first, except across an [`OP_ROOTS_ELSEWHERE`] entry
/// that names the roots between).
///
/// # Errors
/// The first problem found.
pub fn verify<'a>(
    log: impl IntoIterator<Item = &'a Stored>,
    audit_pk: &DualPublicKey,
    root_pk: &DualPublicKey,
) -> Result<Report, AuditError> {
    let mut v = Verifier::new(audit_pk, root_pk);
    for s in log {
        v.push(s)?;
    }
    Ok(v.report())
}

/// Verify a copied log file's bytes offline, with only the public keys
/// (`audit.pub`, and the root key from `keeper.pub`): nothing from the
/// running vault is trusted. Returns the report and whether the file ends
/// in a torn entry (a crash mid-append; the logger cuts it at its next
/// start).
///
/// # Errors
/// The first problem found.
pub fn verify_file(
    bytes: &[u8],
    audit_pk: &DualPublicKey,
    root_pk: &DualPublicKey,
) -> Result<(Report, bool), AuditError> {
    let mut v = Verifier::new(audit_pk, root_pk);
    let parsed = file::parse_log(bytes, |_, s| v.push(&s))?;
    Ok((v.report(), parsed.torn))
}

/// The audit signing key's public half, in the data directory and in
/// `vaultd init -o`'s output, for checking a copied log offline
/// ([`verify_file`]; `vaultctl audit check`).
pub const AUDIT_PUB: &str = "audit.pub";

/// A root entry's detail and version, from a signed root.
#[must_use]
pub fn root_detail(r: &SignedRoot) -> (Vec<u8>, u64) {
    (r.encode(), r.body.counter)
}

const _: () = assert!(root::ENCODED_LEN <= MAX_DETAIL);

#[cfg(test)]
mod tests;
