//! `vault-collect`: the off-box audit collector (docs/m6-plan.md piece 1;
//! DECISIONS N45, N46). Runs on the log host.
//!
//! `vault-collect -d DIR -l ADDR:PORT [-u USER] [-D]`. `DIR` holds `ca.crt`,
//! `collect.crt` and `collect.key` (from `vaultd init -o … -C NAME`); the
//! copy of the audit log goes in `DIR/audit/log`, the vault's own format,
//! so `vaultctl audit check` reads it. Only the vault's logger (its client
//! certificate, `urn:openvault:logger`) may connect.
//!
//! Hardened like vaultd's children: no core dumps, memory locked, then
//! (as root) it reads its key, binds, hands `DIR` to the unprivileged
//! user (`-u`, default `_vaultd`/`vaultd`; N68) and becomes it, before
//! any connection; then it is confined to `DIR/audit` and the network (`pledge("stdio rpath wpath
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

/// Connections in the handshake at once. Anyone who can reach the port
/// can fill these (firewall it to the vault host); they don't take the
/// logger's slots.
const MAX_HANDSHAKES: usize = 16;
/// Authenticated connections at once (the shipper, a witness query, a
/// few reconnects).
const MAX_LOGGERS: usize = 8;
/// An authenticated connection idle this long is dropped: the shipper
/// sends a heartbeat every minute, so only a dead peer is this quiet.
const IDLE: Duration = Duration::from_secs(300);
/// Time a client gets to finish the TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);
const THREAD_STACK: usize = 256 * 1024;

fn usage() -> ExitCode {
    eprintln!("usage: vault-collect -d DIR -l ADDR:PORT [-u USER] [-D]");
    ExitCode::from(2)
}

/// Finish the handshake within [`HANDSHAKE`] and check the client is the
/// logger; then serve it.
/// Take a slot of `max`, or `None`; the guard gives it back.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(n: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        if n.fetch_add(1, Ordering::SeqCst) >= max {
            n.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(n.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve(
    tcp: TcpStream,
    cfg: Arc<rustls::ServerConfig>,
    coll: &Mutex<Collector>,
    handshake: Slot,
    loggers: &Arc<AtomicUsize>,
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
    drop(handshake);
    let Some(_slot) = Slot::take(loggers, MAX_LOGGERS) else {
        return Err(format!("{peer}: too many logger connections; refused"));
    };
    // The logger keeps its connection open; its heartbeat keeps it alive.
    sock.set_read_timeout(Some(IDLE))
        .map_err(|e| e.to_string())?;
    let mut chan = Channel::new(rustls::StreamOwned::new(conn, sock));
    collect::serve(coll, &mut chan).map_err(|e| format!("{peer}: {e}"))
}

fn run(dir: &std::path::Path, listen: &str, user: Option<&str>, dev: bool) -> Result<(), String> {
    privsep::harden("collect", dev)?;
    let ids = privsep::resolve_user("vault-collect", "it will", user, dev)?;
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("{f}: {e}"));
    let key = zeroize::Zeroizing::new(read(COLLECT_KEY)?);
    let cfg = tls::collector_server_config(&read(CA_CERT)?, &read(COLLECT_CERT)?, &key)
        .map_err(|e| e.to_string())?;
    drop(key);
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    // N68: from here on, not root. The copy lives under DIR, so DIR goes
    // to the user (as vaultd's parent does with its data directory).
    if let Some((uid, gid)) = ids {
        privsep::give_dir(dir, uid, gid)?;
        sandbox::drop_privileges(uid, gid).map_err(|e| format!("{e} (uid {uid}, gid {gid})"))?;
    }
    let coll = Collector::open(dir).map_err(|e| format!("audit log: {e}"))?;
    let adir = dir.join(vaultd::audit::file::AUDIT_DIR);
    let path = adir.to_str().ok_or("directory path is not UTF-8")?;
    let confined = sandbox::unveil(path, "rwc")
        .and_then(|()| sandbox::unveil_lock())
        .and_then(|()| sandbox::pledge("stdio rpath wpath cpath inet"));
    privsep::restrict("collect", dev, confined)?;
    let h = coll.head();
    let branches = coll.heads().len().saturating_sub(1);
    let more = match branches {
        0 => String::new(),
        1 => " and 1 branch".to_owned(),
        n => format!(" and {n} branches"),
    };
    eprintln!(
        "vault-collect: {} entries{more}; listening on {listen}",
        h.next_seq
    );
    let coll = Arc::new(Mutex::new(coll));
    let handshakes = Arc::new(AtomicUsize::new(0));
    let loggers = Arc::new(AtomicUsize::new(0));
    for tcp in listener.incoming() {
        let Ok(tcp) = tcp else { continue };
        let Some(slot) = Slot::take(&handshakes, MAX_HANDSHAKES) else {
            continue;
        };
        let (cfg, coll, loggers) = (cfg.clone(), coll.clone(), loggers.clone());
        // A failed spawn drops the closure, and with it the slot.
        let _ = std::thread::Builder::new()
            .stack_size(THREAD_STACK)
            .spawn(move || {
                if let Err(e) = serve(tcp, cfg, &coll, slot, &loggers) {
                    eprintln!("vault-collect: {e}");
                }
            });
    }
    Ok(())
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut dir, mut listen, mut user, mut dev) = (None, None, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-D" => dev = true,
            "-d" => dir = it.next().map(PathBuf::from),
            "-l" => listen = it.next().cloned(),
            "-u" => user = it.next().cloned(),
            _ => return usage(),
        }
    }
    let (Some(dir), Some(listen)) = (dir, listen) else {
        return usage();
    };
    match run(&dir, &listen, user.as_deref(), dev) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vault-collect: {e}");
            ExitCode::FAILURE
        }
    }
}
