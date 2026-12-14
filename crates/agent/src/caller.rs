//! Who is on the local socket (spec § Local protocol, "Caller identity").
//!
//! The kernel reports the peer's user and process ID at connect time
//! (`SO_PEERCRED`). The account is the user's name. On Linux the executable
//! is `/proc/<pid>/exe`; elsewhere it is left empty, so a policy rule that
//! names an executable denies (fails closed). The executable's hash is not
//! computed yet (the field is sent empty, which the protocol allows), since
//! hashing per request would break the 1 ms cache-hit budget; see
//! DECISIONS N12.

//!
//! On macOS the kernel gives the same through `LOCAL_PEERCRED` and
//! `LOCAL_PEERPID`, and the executable through `proc_pidpath`. The socket
//! is 0660 in a `root:vault-clients` 0750 directory, so the file system
//! admits only that group; the agent checks again from the peer's own
//! credentials ([`admit`]), so a loose directory mode can't let an
//! outsider in (docs/m7-plan.md).
//!
//! On Windows the pipe gives the client's token (its account, `DOMAIN\name`)
//! and process ID (`platform_win::pipe::client_identity`).

use crate::AgentError;
use crate::cache::Caller;
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Identify the client of a pipe connection.
///
/// # Errors
/// [`AgentError::Caller`] if its token can't be read.
#[cfg(windows)]
pub fn identify(pipe: &std::fs::File) -> Result<Caller, AgentError> {
    let p =
        platform_win::pipe::client_identity(pipe).map_err(|e| AgentError::Caller(e.to_string()))?;
    let app = std::path::Path::new(&p.exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    Ok(Caller {
        account: p.account,
        app,
        exe: p.exe,
    })
}

/// The clients group's ID (macOS: set once at startup, see [`admit`]).
#[cfg(target_os = "macos")]
static CLIENTS_GID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// macOS: admit only root, the agent's own user and members of the group
/// `gid` from now on. Call once, before serving.
///
/// # Errors
/// [`AgentError::Caller`] if a group was already set.
#[cfg(target_os = "macos")]
pub fn set_clients_group(gid: u32) -> Result<(), AgentError> {
    CLIENTS_GID
        .set(gid)
        .map_err(|_| AgentError::Caller("clients group already set".into()))
}

/// Whether a peer may use the socket: root, the agent's own user, or a
/// member of the clients group by the kernel's record of the peer's
/// groups.
#[must_use]
pub fn admit(peer_uid: u32, own_uid: u32, peer_groups: &[u32], clients_gid: u32) -> bool {
    peer_uid == 0 || peer_uid == own_uid || peer_groups.contains(&clients_gid)
}

/// Identify the process on the other end of `stream`.
///
/// # Errors
/// [`AgentError::Caller`] if the kernel won't say or the user has no name.
#[cfg(unix)]
pub fn identify(stream: &UnixStream) -> Result<Caller, AgentError> {
    let pc = sandbox::peer_cred(stream).map_err(|e| AgentError::Caller(e.to_string()))?;
    #[cfg(target_os = "macos")]
    {
        // Fail closed: no group set means nobody but root and ourselves.
        let gid = CLIENTS_GID.get().copied().unwrap_or(u32::MAX);
        let groups = sandbox::peer_groups(stream).map_err(|e| AgentError::Caller(e.to_string()))?;
        if !admit(pc.uid, sandbox::effective_uid(), &groups, gid) {
            return Err(AgentError::Caller(format!(
                "uid {} is not in the clients group",
                pc.uid
            )));
        }
    }
    let account = sandbox::user_name(pc.uid).map_err(|e| AgentError::Caller(e.to_string()))?;
    let exe = exe_path(pc.pid);
    let app = std::path::Path::new(&exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    Ok(Caller { account, app, exe })
}

#[cfg(target_os = "linux")]
fn exe_path(pid: u32) -> String {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn exe_path(pid: u32) -> String {
    sandbox::pid_path(pid)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn exe_path(_pid: u32) -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use super::admit;

    #[test]
    fn only_root_ourselves_and_the_clients_group_are_admitted() {
        let (own, gid) = (270, 801);
        assert!(admit(0, own, &[], gid), "root");
        assert!(admit(own, own, &[], gid), "the agent's own user");
        assert!(admit(501, own, &[20, gid], gid), "a member");
        assert!(!admit(502, own, &[20, 12, 61], gid), "an outsider");
        assert!(!admit(502, own, &[], gid), "no groups");
        // No group configured (u32::MAX): nobody else.
        assert!(!admit(501, own, &[20, gid], u32::MAX));
    }
}
