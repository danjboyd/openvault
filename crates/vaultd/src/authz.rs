//! The policy process (docs/m3-plan.md step 5, DECISIONS N22). It holds the
//! parsed policy and answers `load` and `authorize`. The keeper reaches it
//! through [`Authorizer`]: in production [`AuthzClient`], which asks the
//! policy process (a privsep child under `pledge("stdio")`,
//! [`serve_policy`]), so policy text is never parsed where the master key
//! lives; in tests, [`Local`].
//!
//! The keeper verifies the admin signature on a policy before it gets here,
//! and keeps its own checks on every fetch (host Active with a tier, name
//! not reserved, latest version): this process can only narrow them.

use crate::agents::is_reserved;
use crate::guard::Guarded;
use crate::policy::{self, Lease, Location, Policy, Requester, Tier};
use proto::SecretName;
use proto::codec::{put_blob, put_count, put_string};

/// Why the policy process said no to a request (not to a fetch: a denied
/// fetch is `Ok(None)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// The policy does not parse, or names a reserved `sys/` secret.
    Invalid,
    /// The policy process could not answer. Fail closed.
    Unavailable,
}

/// Where policy is evaluated.
pub trait Authorizer: Send {
    /// Parse and validate `text` (empty is the empty policy), make it
    /// current, and return the names whose grants changed from the
    /// previous current policy, sorted.
    ///
    /// # Errors
    /// [`Reject::Invalid`] leaves the current policy as it was;
    /// [`Reject::Unavailable`] leaves it unknown.
    fn load(&mut self, text: &[u8]) -> Result<Vec<SecretName>, Reject>;

    /// As [`Authorizer::load`], but leave the current policy as it is: for
    /// reviewing a policy before a second admin approves it.
    ///
    /// # Errors
    /// [`Reject::Invalid`]; [`Reject::Unavailable`].
    fn check(&mut self, text: &[u8]) -> Result<Vec<SecretName>, Reject>;

    /// Decide a fetch under the current policy: the lease, or `None`.
    ///
    /// # Errors
    /// [`Reject::Unavailable`].
    fn authorize(
        &mut self,
        name: &SecretName,
        who: &Requester<'_>,
    ) -> Result<Option<Lease>, Reject>;
}

/// Names whose grants differ between two policies (all names in either if
/// the host groups changed, since rules refer to groups).
fn changed_names(old: &Policy, new: &Policy) -> Vec<SecretName> {
    let groups_changed = old.groups != new.groups;
    let mut out: Vec<SecretName> = old
        .secrets
        .keys()
        .chain(new.secrets.keys())
        .filter(|n| groups_changed || old.secrets.get(*n) != new.secrets.get(*n))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Evaluate policy in this process. Only the policy's text outlives a
/// request, under an in-memory MAC ([`crate::guard`], N57); it is parsed
/// again for each decision, so the parsed rules never outlive one.
#[derive(Debug)]
pub struct Local {
    text: Guarded<Vec<u8>>,
}

const POLICY_TEXT: &str = "policy text";

impl Default for Local {
    fn default() -> Self {
        Self {
            text: Guarded::new(POLICY_TEXT, Vec::new()),
        }
    }
}

fn parse_text(text: &[u8]) -> Result<Policy, Reject> {
    let src = core::str::from_utf8(text).map_err(|_| Reject::Invalid)?;
    let parsed = policy::parse(src).map_err(|_| Reject::Invalid)?;
    if parsed.secrets.keys().any(|n| is_reserved(n.as_str())) {
        return Err(Reject::Invalid);
    }
    Ok(parsed)
}

impl Local {
    /// The loaded policy, parsed from its checked text (empty: the empty
    /// policy). It parsed when loaded, so a failure now is corruption.
    fn current(&self) -> Policy {
        let text = self.text.get();
        if text.is_empty() {
            return Policy::default();
        }
        parse_text(text).unwrap_or_else(|_| crate::guard::corrupted(POLICY_TEXT))
    }

    fn parse(&self, text: &[u8]) -> Result<(Policy, Vec<SecretName>), Reject> {
        let parsed = parse_text(text)?;
        let changed = changed_names(&self.current(), &parsed);
        Ok((parsed, changed))
    }
}

impl Authorizer for Local {
    fn load(&mut self, text: &[u8]) -> Result<Vec<SecretName>, Reject> {
        let (_, changed) = self.parse(text)?;
        self.text = Guarded::new(POLICY_TEXT, text.to_vec());
        Ok(changed)
    }

    fn check(&mut self, text: &[u8]) -> Result<Vec<SecretName>, Reject> {
        Ok(self.parse(text)?.1)
    }

    fn authorize(
        &mut self,
        name: &SecretName,
        who: &Requester<'_>,
    ) -> Result<Option<Lease>, Reject> {
        Ok(self.current().authorize(name, who))
    }
}

// ---- keeper ↔ policy process ----
//
// Requests: op, then fields. Replies: `R_OK` and the result, or `R_ERR`
// (an invalid policy). A load reply is a count and the changed names; an
// authorize reply is 0 (deny) or 1 and the soft and hard lease.

const P_LOAD: u8 = 1;
const P_AUTHORIZE: u8 = 2;
const P_CHECK: u8 = 3;
const R_OK: u8 = 0;
const R_ERR: u8 = 1;

fn tier_code(t: Tier) -> u8 {
    match t {
        Tier::T1 => 1,
        Tier::T2 => 2,
        Tier::T3 => 3,
    }
}

fn tier_from(c: u8) -> Option<Tier> {
    Some(match c {
        1 => Tier::T1,
        2 => Tier::T2,
        3 => Tier::T3,
        _ => return None,
    })
}

fn location_code(l: Location) -> u8 {
    match l {
        Location::OnPrem => 1,
        Location::Oci => 2,
    }
}

fn location_from(c: u8) -> Option<Location> {
    Some(match c {
        1 => Location::OnPrem,
        2 => Location::Oci,
        _ => return None,
    })
}

fn encode_request(name: &SecretName, who: &Requester<'_>) -> Result<Vec<u8>, proto::ProtoError> {
    let mut b = Vec::new();
    name.write(&mut b)?;
    put_string(&mut b, who.host)?;
    b.push(tier_code(who.tier));
    b.push(location_code(who.location));
    put_string(&mut b, who.account)?;
    match who.app {
        Some(app) => {
            b.push(1);
            put_string(&mut b, app)?;
        }
        None => b.push(0),
    }
    Ok(b)
}

/// The keeper's handle on the policy process. Any channel failure is
/// [`Reject::Unavailable`]: fail closed.
#[derive(Debug)]
pub struct AuthzClient<T> {
    chan: crate::ipc::Channel<T>,
}

impl<T: std::io::Read + std::io::Write> AuthzClient<T> {
    /// Wrap the keeper's end of the policy channel.
    pub fn new(io: T) -> Self {
        Self {
            chan: crate::ipc::Channel::new(io),
        }
    }

    fn call(&mut self, op: u8, body: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, Reject> {
        self.chan.send(op, body).map_err(|_| Reject::Unavailable)?;
        match self.chan.recv() {
            Ok(Some((R_OK, out))) => Ok(out),
            Ok(Some((R_ERR, out))) if out.is_empty() => Err(Reject::Invalid),
            _ => Err(Reject::Unavailable),
        }
    }
}

impl<T: std::io::Read + std::io::Write> AuthzClient<T> {
    fn names(&mut self, op: u8, text: &[u8]) -> Result<Vec<SecretName>, Reject> {
        let mut b = Vec::new();
        put_blob(&mut b, text, policy::MAX_POLICY_LEN).map_err(|_| Reject::Invalid)?;
        let out = self.call(op, &b)?;
        let mut r = proto::Reader::new(&out);
        let names = (|| {
            let n = r.u16()?;
            (0..n)
                .map(|_| SecretName::read(&mut r))
                .collect::<Result<Vec<_>, _>>()
        })()
        .map_err(|_| Reject::Unavailable)?;
        r.finish().map_err(|_| Reject::Unavailable)?;
        Ok(names)
    }
}

impl<T: std::io::Read + std::io::Write + Send> Authorizer for AuthzClient<T> {
    fn load(&mut self, text: &[u8]) -> Result<Vec<SecretName>, Reject> {
        self.names(P_LOAD, text)
    }

    fn check(&mut self, text: &[u8]) -> Result<Vec<SecretName>, Reject> {
        self.names(P_CHECK, text)
    }

    fn authorize(
        &mut self,
        name: &SecretName,
        who: &Requester<'_>,
    ) -> Result<Option<Lease>, Reject> {
        let b = encode_request(name, who).map_err(|_| Reject::Unavailable)?;
        let out = self.call(P_AUTHORIZE, &b)?;
        let mut r = proto::Reader::new(&out);
        let lease = (|| {
            Ok::<_, proto::ProtoError>(match r.u8()? {
                0 => None,
                1 => Some(Lease {
                    soft: r.u64()?,
                    hard: r.u64()?,
                }),
                _ => return Err(proto::ProtoError::BadValue),
            })
        })()
        .map_err(|_| Reject::Unavailable)?;
        r.finish().map_err(|_| Reject::Unavailable)?;
        Ok(lease)
    }
}

/// One request to the policy process. `Err(())` is an invalid policy (or
/// request), answered with `R_ERR`.
fn handle(p: &mut Local, op: u8, body: &[u8]) -> Result<Vec<u8>, ()> {
    let mut r = proto::Reader::new(body);
    let mut out = Vec::new();
    match op {
        P_LOAD | P_CHECK => {
            let text = r.blob(policy::MAX_POLICY_LEN).map_err(drop)?;
            r.finish().map_err(drop)?;
            let changed = if op == P_LOAD {
                p.load(text)
            } else {
                p.check(text)
            }
            .map_err(drop)?;
            put_count(&mut out, changed.len()).map_err(drop)?;
            for n in &changed {
                n.write(&mut out).map_err(drop)?;
            }
        }
        P_AUTHORIZE => {
            let name = SecretName::read(&mut r).map_err(drop)?;
            let host = r.string().map_err(drop)?;
            let tier = tier_from(r.u8().map_err(drop)?).ok_or(())?;
            let location = location_from(r.u8().map_err(drop)?).ok_or(())?;
            let account = r.string().map_err(drop)?;
            let app = match r.u8().map_err(drop)? {
                0 => None,
                1 => Some(r.string().map_err(drop)?),
                _ => return Err(()),
            };
            r.finish().map_err(drop)?;
            let who = Requester {
                host: &host,
                tier,
                location,
                account: &account,
                app: app.as_deref(),
            };
            match p.authorize(&name, &who).map_err(drop)? {
                None => out.push(0),
                Some(l) => {
                    out.push(1);
                    out.extend_from_slice(&l.soft.to_be_bytes());
                    out.extend_from_slice(&l.hard.to_be_bytes());
                }
            }
        }
        _ => return Err(()),
    }
    Ok(out)
}

/// See `crate::fuzzing::policy_request`.
#[doc(hidden)]
pub fn fuzz_handle(policy: &[u8], op: u8, body: &[u8]) {
    let mut p = Local::default();
    let _ = p.load(policy);
    let _ = handle(&mut p, op, body);
}

/// The policy process's loop: answer until the keeper closes the channel.
///
/// # Errors
/// Channel failures.
pub fn serve_policy<T: std::io::Read + std::io::Write>(
    chan: &mut crate::ipc::Channel<T>,
) -> Result<(), crate::ipc::IpcError> {
    let mut p = Local::default();
    while let Some((op, body)) = chan.recv()? {
        match handle(&mut p, op, &body) {
            Ok(out) => chan.send(R_OK, &out)?,
            Err(()) => chan.send(R_ERR, &[])?,
        }
    }
    Ok(())
}

// Socketpair tests: the vault server is Unix-only.
#[cfg(test)]
#[cfg(unix)]
mod tests;
