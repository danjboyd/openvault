//! The local socket (spec § Local protocol): `FETCH(name)` and `PING` from
//! apps on this host, answered with `OK(version, len, bytes)` or `ERR(code)`.
//!
//! A Unix socket on Unix; on Windows the named pipe `\\.\pipe\vault-agent`
//! (`platform_win::pipe`). Both serve the same loop, [`handle_conn`].

use crate::caller;
use crate::{Agent, AgentError};
use proto::SecretBytes;
use proto::local::{LocalErr, LocalMsg, LocalOk};
use proto::vault::ErrorCode;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Idle limit for one local connection.
pub const IDLE: Duration = Duration::from_secs(60);
/// Most concurrent local connections.
pub const MAX_LOCAL: usize = 256;

/// Bind the socket at `path`, mode 0660. A stale socket left by a previous
/// run is replaced; any other file there is an error.
///
/// # Errors
/// [`AgentError::State`].
#[cfg(unix)]
pub fn bind(path: &Path) -> Result<UnixListener, AgentError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| AgentError::State(e.to_string()))?;
        }
        Ok(_) => {
            return Err(AgentError::State(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        Err(_) => {}
    }
    let l = UnixListener::bind(path)
        .map_err(|e| AgentError::State(format!("{}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| AgentError::State(e.to_string()))?;
    Ok(l)
}

/// Make the socket's directory if it is missing: owned by root and
/// `gid`, mode 0750, so only the clients group can reach the socket.
/// macOS empties `/var/run` at boot, and launchd (unlike systemd's
/// `RuntimeDirectory=`) doesn't recreate it, so the agent does
/// (docs/macos-packaging-plan.md). A directory that exists is left as
/// it is; a file in its place is refused.
///
/// # Errors
/// [`AgentError::State`].
#[cfg(unix)]
pub fn socket_dir(sock: &Path, gid: u32) -> Result<(), AgentError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let Some(dir) = sock.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(AgentError::State(format!(
                "{} exists and is not a directory",
                dir.display()
            )));
        }
        Err(_) => {}
    }
    let err = |e: std::io::Error| AgentError::State(format!("{}: {e}", dir.display()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(err)?;
    std::os::unix::fs::chown(dir, None, Some(gid)).map_err(err)?;
    // After the chown: until then only the owner can enter.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750)).map_err(err)?;
    Ok(())
}

/// Accept local connections until the listener fails.
#[cfg(unix)]
pub fn serve(listener: &UnixListener, agent: &Arc<Agent>) {
    serve_with(listener.incoming(), handle, agent);
}

/// Create the agent's pipe `name` for members of `clients_group`. Fails if
/// the name is taken (an earlier agent, or a squatter).
///
/// # Errors
/// [`AgentError::State`].
#[cfg(windows)]
pub fn bind_pipe(
    name: &str,
    clients_group: &str,
) -> Result<platform_win::pipe::PipeServer, AgentError> {
    platform_win::pipe::PipeServer::bind(name, clients_group)
        .map_err(|e| AgentError::State(format!("{name}: {e}")))
}

/// Accept pipe clients until the server fails.
#[cfg(windows)]
pub fn serve_pipe(mut server: platform_win::pipe::PipeServer, agent: &Arc<Agent>) {
    let conns = std::iter::from_fn(move || Some(server.accept()));
    serve_with(conns, handle_pipe, agent);
}

fn serve_with<S: Send + 'static>(
    conns: impl Iterator<Item = std::io::Result<S>>,
    handle: fn(S, &Arc<Agent>) -> std::io::Result<()>,
    agent: &Arc<Agent>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in conns {
        let Ok(stream) = conn else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_LOCAL {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (agent, slot) = (agent.clone(), active.clone());
        let spawned = std::thread::Builder::new()
            .name("vault-local".into())
            .spawn(move || {
                let _ = handle(stream, &agent);
                slot.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn reply(s: &mut impl Write, m: &LocalMsg) -> std::io::Result<()> {
    let f = m
        .encode_frame()
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    s.write_all(&f)
}

/// Serve one local connection. The caller is identified from the kernel on
/// every request.
///
/// # Errors
/// I/O errors end the connection.
#[cfg(unix)]
pub fn handle(mut s: UnixStream, agent: &Arc<Agent>) -> std::io::Result<()> {
    s.set_read_timeout(Some(IDLE))?;
    s.set_write_timeout(Some(IDLE))?;
    handle_conn(&mut s, caller::identify, agent)
}

/// Serve one pipe connection. No idle timeout yet: synchronous pipe reads
/// can't time out, so a silent client holds one of [`MAX_LOCAL`] slots
/// (members of `vault-clients` only; docs/m5-plan.md).
///
/// # Errors
/// I/O errors end the connection.
#[cfg(windows)]
pub fn handle_pipe(mut s: std::fs::File, agent: &Arc<Agent>) -> std::io::Result<()> {
    handle_conn(&mut s, caller::identify, agent)
}

/// The request loop, for any transport. `identify` names the caller from
/// the OS, once per request.
///
/// # Errors
/// I/O errors end the connection.
pub fn handle_conn<S: Read + Write>(
    s: &mut S,
    identify: fn(&S) -> Result<crate::cache::Caller, AgentError>,
    agent: &Arc<Agent>,
) -> std::io::Result<()> {
    while let Some(frame) = vaultd::tls::read_frame(s)? {
        let msg = match LocalMsg::decode_frame(&frame) {
            Ok(LocalMsg::Fetch(m)) => {
                // Identified per request, so on Unix a process that execs
                // another program after connecting is judged as that
                // program. On Windows the pipe records the client's PID at
                // connect, so the connecting process is what's judged.
                let res = identify(s).and_then(|c| agent.fetch(&m.name, &c));
                match res {
                    Ok((version, value)) => LocalMsg::Ok(LocalOk {
                        request_id: m.request_id,
                        version,
                        value: SecretBytes::from_slice(value.as_slice()),
                    }),
                    Err(e) => LocalMsg::Err(LocalErr {
                        request_id: m.request_id,
                        code: AgentError::code(&e),
                    }),
                }
            }
            Ok(LocalMsg::Ping(p)) => LocalMsg::Ping(p),
            Ok(_) | Err(_) => LocalMsg::Err(LocalErr {
                request_id: [0; 16],
                code: ErrorCode::BAD_REQUEST,
            }),
        };
        reply(s, &msg)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::socket_dir;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn socket_dir_is_made_0750_for_the_group_and_existing_ones_are_kept() {
        let base = std::env::temp_dir().join(format!("ov-sockdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).unwrap();
        let gid = std::fs::metadata(&base).unwrap().gid();
        let dir = base.join("vault-agent");
        let sock = dir.join("agent.sock");

        socket_dir(&sock, gid).unwrap();
        let m = std::fs::metadata(&dir).unwrap();
        assert!(m.is_dir());
        assert_eq!(m.permissions().mode() & 0o7777, 0o750);
        assert_eq!(m.gid(), gid);

        // Already there (a restart): left alone.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        socket_dir(&sock, gid).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );

        // A file where the directory should be: refused.
        std::fs::remove_dir(&dir).unwrap();
        std::fs::write(&dir, b"").unwrap();
        assert!(socket_dir(&sock, gid).is_err());

        // A bare socket name has no directory to make.
        socket_dir(std::path::Path::new("agent.sock"), gid).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }
}
