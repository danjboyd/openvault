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

/// Identify the process on the other end of `stream`.
///
/// # Errors
/// [`AgentError::Caller`] if the kernel won't say or the user has no name.
#[cfg(unix)]
pub fn identify(stream: &UnixStream) -> Result<Caller, AgentError> {
    let pc = sandbox::peer_cred(stream).map_err(|e| AgentError::Caller(e.to_string()))?;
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

#[cfg(all(unix, not(target_os = "linux")))]
fn exe_path(_pid: u32) -> String {
    String::new()
}
