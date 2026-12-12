//! Rollback witnesses (spec § Integrity, "Rollback"; docs/m6-plan.md
//! piece 2; DECISIONS N40, N46, N47).
//!
//! The signed root carries a monotonic counter. Before the keeper unseals,
//! it asks each witness for the newest root it has seen (the off-box
//! collector; the standby, piece 3; a TPM NV counter, N47) and refuses if:
//! - a witness has seen a higher counter than the local root (the
//!   database was rolled back), or the same counter with a different root
//!   (it was replaced);
//! - witnesses are configured and none can be reached (N40), unless two
//!   admins approved a one-time unseal without them;
//! - none is configured and the operator didn't say so (`-N`, N49).
//!
//! Every root a witness reports is checked against the root key here: a
//! witness is trusted to report, never to sign.

use crate::root::SignedRoot;
use crypto::sign::DualPublicKey;

/// What one witness says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// The newest root it holds.
    Root(SignedRoot),
    /// Only a counter (a TPM NV counter, N47).
    Counter(u64),
    /// Reachable, and has seen no root yet (a new collector).
    Nothing,
    /// Couldn't be asked; why.
    Unreachable(String),
}

/// A source of [`Seen`] answers.
pub trait Witness: Send {
    /// For the log: "collector log.example:7444".
    fn name(&self) -> String;
    /// Ask it now.
    fn latest(&mut self) -> Seen;
}

/// Why unseal was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A witness has seen a newer root, or a different one at the same
    /// counter.
    RolledBack(String),
    /// None could be reached, or none is configured.
    NoWitness(String),
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RolledBack(s) | Self::NoWitness(s) => f.write_str(s),
        }
    }
}

/// The witnesses a keeper consults, and what it does without any.
pub struct Witnesses {
    list: Vec<Box<dyn Witness>>,
    /// No witness configured is acceptable (`-N`; tests and single-node
    /// development).
    allow_none: bool,
    /// Two admins approved one unseal without reachable witnesses (N40).
    without_once: bool,
    /// The last check passed only because of that approval.
    used_without: bool,
}

/// What a witness that comes back says after an unseal without one
/// ([`Witnesses::recheck`], N40).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recheck {
    /// Still none reachable: ask again later.
    Pending,
    /// One answered, and agrees with this vault's history.
    Agreed(String),
    /// One has seen a root this vault never signed after the one it
    /// unsealed with: it was rolled back or replaced. Halt.
    RolledBack(String),
}

impl core::fmt::Debug for Witnesses {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Witnesses")
            .field("count", &self.list.len())
            .field("allow_none", &self.allow_none)
            .finish_non_exhaustive()
    }
}

impl Witnesses {
    /// No witnesses, and none needed: tests and `-N`.
    #[must_use]
    pub fn none_needed() -> Self {
        Self {
            list: Vec::new(),
            allow_none: true,
            without_once: false,
            used_without: false,
        }
    }

    /// These witnesses; an empty list refuses every unseal unless
    /// `allow_none`.
    #[must_use]
    pub fn new(list: Vec<Box<dyn Witness>>, allow_none: bool) -> Self {
        Self {
            list,
            allow_none,
            without_once: false,
            used_without: false,
        }
    }

    /// The next unseal may proceed with no witness reachable (N40: after
    /// two admins approved it). Used once.
    pub fn allow_once_without(&mut self) {
        self.without_once = true;
    }

    /// Whether the last [`Witnesses::check`] passed only because two admins
    /// approved an unseal without witnesses.
    #[must_use]
    pub const fn used_without(&self) -> bool {
        self.used_without
    }

    /// After an unseal without witnesses: ask them again. `unsealed` is the
    /// root the vault unsealed with; `ours(c)` is the Merkle root of the
    /// root this vault signed at counter `c` since then, if it did. A
    /// witness root at the unseal counter must be that root; above it, one
    /// of ours; a bare counter must not be above the newest of ours.
    pub fn recheck(
        &mut self,
        unsealed: &SignedRoot,
        newest: u64,
        ours: impl Fn(u64) -> Option<crypto::hash::Hash>,
        root_pk: &DualPublicKey,
    ) -> Recheck {
        let base = unsealed.body.counter;
        for w in &mut self.list {
            let name = w.name();
            match w.latest() {
                Seen::Unreachable(_) => {}
                Seen::Nothing => {
                    return Recheck::Agreed(format!("witness {name}: has seen no root yet"));
                }
                Seen::Root(r) => {
                    if r.verify(root_pk).is_err() {
                        continue;
                    }
                    let c = r.body.counter;
                    let fits = match c.cmp(&base) {
                        core::cmp::Ordering::Less => true,
                        core::cmp::Ordering::Equal => r == *unsealed,
                        core::cmp::Ordering::Greater => {
                            ours(c).is_some_and(|m| crypto::ct_eq(&m, &r.body.merkle_root))
                        }
                    };
                    if !fits {
                        return Recheck::RolledBack(format!(
                            "witness {name} holds root {c}, which this vault (unsealed at \
                             root {base} without witnesses) never signed: the database was \
                             rolled back or replaced"
                        ));
                    }
                    return Recheck::Agreed(format!(
                        "witness {name}: root {c}, unsealed at {base}: agrees"
                    ));
                }
                Seen::Counter(c) => {
                    if c > newest {
                        return Recheck::RolledBack(format!(
                            "witness {name} counts {c}, above this vault's newest root \
                             {newest}: the database was rolled back"
                        ));
                    }
                    return Recheck::Agreed(format!("witness {name}: counter {c}: agrees"));
                }
            }
        }
        Recheck::Pending
    }

    /// Ask every witness about `local` (the store's verified root) and
    /// decide. `report` gets one line per witness, for the vault's log.
    ///
    /// # Errors
    /// [`Refusal`].
    pub fn check(
        &mut self,
        local: &SignedRoot,
        root_pk: &DualPublicKey,
        mut report: impl FnMut(&str),
    ) -> Result<(), Refusal> {
        let without = core::mem::take(&mut self.without_once);
        self.used_without = false;
        if self.list.is_empty() {
            if self.allow_none {
                return Ok(());
            }
            return Err(Refusal::NoWitness(
                "no rollback witness is configured: give -L (the audit collector), \
                 or -N to run without one"
                    .into(),
            ));
        }
        let ours = local.body.counter;
        let mut reached = 0usize;
        for w in &mut self.list {
            let name = w.name();
            match w.latest() {
                Seen::Root(r) => {
                    if r.verify(root_pk).is_err() {
                        report(&format!(
                            "witness {name}: its root doesn't verify; not counted"
                        ));
                        continue;
                    }
                    reached = reached.saturating_add(1);
                    let theirs = r.body.counter;
                    if theirs > ours {
                        return Err(Refusal::RolledBack(format!(
                            "witness {name} has seen root {theirs}, this vault holds {ours}: \
                             the database was rolled back"
                        )));
                    }
                    if theirs == ours && r != *local {
                        return Err(Refusal::RolledBack(format!(
                            "witness {name} holds a different root {theirs}: \
                             the database was replaced"
                        )));
                    }
                    report(&format!("witness {name}: root {theirs}, ours {ours}: ok"));
                }
                Seen::Counter(theirs) => {
                    reached = reached.saturating_add(1);
                    if theirs > ours {
                        return Err(Refusal::RolledBack(format!(
                            "witness {name} counts {theirs}, this vault holds root {ours}: \
                             the database was rolled back"
                        )));
                    }
                    report(&format!(
                        "witness {name}: counter {theirs}, ours {ours}: ok"
                    ));
                }
                Seen::Nothing => {
                    reached = reached.saturating_add(1);
                    report(&format!("witness {name}: has seen no root yet"));
                }
                Seen::Unreachable(why) => {
                    report(&format!("witness {name}: unreachable: {why}"));
                }
            }
        }
        if reached == 0 {
            if without {
                report("no witness reached; unsealing anyway, as two admins approved (N40)");
                self.used_without = true;
                return Ok(());
            }
            return Err(Refusal::NoWitness(
                "no rollback witness could be reached".into(),
            ));
        }
        Ok(())
    }
}

/// The audit collector, asked through the logger (the keeper has no
/// network; N45, N46).
#[derive(Debug)]
pub struct Collector<T> {
    log: crate::audit::chan::LoggerClient<T>,
}

impl<T> Collector<T> {
    /// Ask over `log`, a second handle on the keeper's logger channel.
    pub const fn new(log: crate::audit::chan::LoggerClient<T>) -> Self {
        Self { log }
    }
}

impl<T: std::io::Read + std::io::Write + Send> Witness for Collector<T> {
    fn name(&self) -> String {
        "audit collector".into()
    }

    fn latest(&mut self) -> Seen {
        match self.log.witness() {
            Err(e) => Seen::Unreachable(format!("logger: {e}")),
            Ok(Err(why)) => Seen::Unreachable(why),
            Ok(Ok(None)) => Seen::Nothing,
            Ok(Ok(Some(s))) => {
                let root = crate::audit::Entry::decode(&s.entry)
                    .ok()
                    .filter(|e| e.op == crate::audit::OP_ROOT)
                    .and_then(|e| SignedRoot::decode(&e.detail).ok());
                root.map_or_else(
                    || Seen::Unreachable("the collector's root entry is malformed".into()),
                    Seen::Root,
                )
            }
        }
    }
}

#[cfg(test)]
mod tests;
