//! The local socket (spec § Local protocol): `FETCH(name)` and `PING` from
//! apps on this host, answered with `OK(version, len, bytes)` or `ERR(code)`.

use crate::caller;
use crate::{Agent, AgentError};
use proto::SecretBytes;
use proto::local::{LocalErr, LocalMsg, LocalOk};
use proto::vault::ErrorCode;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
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

/// Accept local connections until the listener fails.
pub fn serve(listener: &UnixListener, agent: &Arc<Agent>) {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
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

fn reply(s: &mut UnixStream, m: &LocalMsg) -> std::io::Result<()> {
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
pub fn handle(mut s: UnixStream, agent: &Arc<Agent>) -> std::io::Result<()> {
    s.set_read_timeout(Some(IDLE))?;
    s.set_write_timeout(Some(IDLE))?;
    while let Some(frame) = vaultd::tls::read_frame(&mut s)? {
        let msg = match LocalMsg::decode_frame(&frame) {
            Ok(LocalMsg::Fetch(m)) => {
                // Identified per request, so a process that execs another
                // program after connecting is judged as that program.
                let res = caller::identify(&s).and_then(|c| agent.fetch(&m.name, &c));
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
        reply(&mut s, &msg)?;
    }
    Ok(())
}
