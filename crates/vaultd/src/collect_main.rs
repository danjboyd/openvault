//! `vault-collect`: the off-box audit collector (docs/m6-plan.md piece 1;
//! DECISIONS N45, N46). Runs on the log host.
//!
//! `vault-collect -d DIR -l ADDR:PORT [-D]`. `DIR` holds `ca.crt`,
//! `collect.crt` and `collect.key` (from `vaultd init -o … -C NAME`); the
//! copy of the audit log goes in `DIR/audit/log`, the vault's own format,
//! so `vaultctl audit check` reads it. Only the vault's logger (its client
//! certificate, `urn:openvault:logger`) may connect.
//!
//! Hardened like vaultd's children: no core dumps, memory locked, and
//! confined to `DIR/audit` and the network (`pledge("stdio rpath wpath
//! cpath inet")`, or seccomp and Landlock on Linux).

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vaultd::audit::collect::{self, Collector};
use vaultd::ipc::Channel;
use vaultd::privsep;
use vaultd::service::{CA_CERT, COLLECT_CERT, COLLECT_KEY};
use vaultd::tls;

/// Connections served at once (one logger; a few spare for reconnects).
const MAX_CONNECTIONS: usize = 8;
/// Time a client gets to finish the TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);
const THREAD_STACK: usize = 256 * 1024;

fn usage() -> ExitCode {
    eprintln!("usage: vault-collect -d DIR -l ADDR:PORT [-D]");
    ExitCode::from(2)
}

/// Finish the handshake within [`HANDSHAKE`] and check the client is the
/// logger; then serve it.
fn serve(
    tcp: TcpStream,
    cfg: Arc<rustls::ServerConfig>,
    coll: &Mutex<Collector>,
) -> Result<(), String> {
    let peer = tcp
        .peer_addr()
        .map_or_else(|_| "?".into(), |a| a.to_string());
    let deadline = Instant::now()
        .checked_add(HANDSHAKE)
        .ok_or("clock overflow")?;
    let mut conn = rustls::ServerConnection::new(cfg).map_err(|e| e.to_string())?;
    let mut sock = tcp;
    while conn.is_handshaking() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("{peer}: handshake timed out"));
        }
        sock.set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        conn.complete_io(&mut sock)
            .map_err(|e| format!("{peer}: {e}"))?;
    }
    let ok = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .is_some_and(|c| tls::is_logger(c));
    if !ok {
        return Err(format!(
            "{peer}: not the vault's logger certificate; refused"
        ));
    }
    // The logger keeps its connection open and is often idle.
    sock.set_read_timeout(None).map_err(|e| e.to_string())?;
    let mut chan = Channel::new(rustls::StreamOwned::new(conn, sock));
    collect::serve(coll, &mut chan).map_err(|e| format!("{peer}: {e}"))
}

fn run(dir: &std::path::Path, listen: &str, dev: bool) -> Result<(), String> {
    privsep::harden("collect", dev)?;
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("{f}: {e}"));
    let key = zeroize::Zeroizing::new(read(COLLECT_KEY)?);
    let cfg = tls::collector_server_config(&read(CA_CERT)?, &read(COLLECT_CERT)?, &key)
        .map_err(|e| e.to_string())?;
    drop(key);
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let coll = Collector::open(dir).map_err(|e| format!("audit log: {e}"))?;
    let adir = dir.join(vaultd::audit::file::AUDIT_DIR);
    let path = adir.to_str().ok_or("directory path is not UTF-8")?;
    let confined = sandbox::unveil(path, "rwc")
        .and_then(|()| sandbox::unveil_lock())
        .and_then(|()| sandbox::pledge("stdio rpath wpath cpath inet"));
    privsep::restrict("collect", dev, confined)?;
    let h = coll.head();
    eprintln!(
        "vault-collect: {} entries; listening on {listen}",
        h.next_seq
    );
    let coll = Arc::new(Mutex::new(coll));
    let live = Arc::new(AtomicUsize::new(0));
    for tcp in listener.incoming() {
        let Ok(tcp) = tcp else { continue };
        if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            live.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (cfg, coll, live2) = (cfg.clone(), coll.clone(), live.clone());
        let spawned = std::thread::Builder::new()
            .stack_size(THREAD_STACK)
            .spawn(move || {
                if let Err(e) = serve(tcp, cfg, &coll) {
                    eprintln!("vault-collect: {e}");
                }
                live2.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            live.fetch_sub(1, Ordering::SeqCst);
        }
    }
    Ok(())
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut dir, mut listen, mut dev) = (None, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-D" => dev = true,
            "-d" => dir = it.next().map(PathBuf::from),
            "-l" => listen = it.next().cloned(),
            _ => return usage(),
        }
    }
    let (Some(dir), Some(listen)) = (dir, listen) else {
        return usage();
    };
    match run(&dir, &listen, dev) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vault-collect: {e}");
            ExitCode::FAILURE
        }
    }
}
