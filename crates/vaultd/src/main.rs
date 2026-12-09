//! vaultd: the vault server.
//!
//! ```text
//! vaultd init  -d DIR -k K -n N -s NAME[,NAME...] [-a ADMIN=SPKI.der ...] [-o OUTDIR]
//! vaultd serve -d DIR -l ADDR:PORT [-D]
//! ```
//!
//! `serve` disables core dumps and locks all memory first, and refuses to
//! run if it cannot (`-D`, for development only, continues with a warning).
//! On OpenBSD it then unveils only DIR and pledges
//! `stdio rpath wpath cpath inet` before accepting connections.
//!
//! `init` runs the key ceremony, prints one share per line (hand each to its
//! holder, then clear the terminal), and issues the first admin
//! certificates into OUTDIR. `serve` starts sealed and waits for
//! `vaultctl unseal`. Process separation and pledge/unveil wrap `serve`
//! later in M1 (docs/m1-plan.md).

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use vaultd::admin::State;
use vaultd::service::{self, CA_CERT, SealedVault, TLS_CERT, TLS_KEY};
use vaultd::tls;

/// Stack size for connection threads; small so `mlockall(MCL_FUTURE)` fits.
const THREAD_STACK: usize = 256 * 1024;

/// Concurrent admin connections served at once; more are refused.
const MAX_CONNECTIONS: usize = 16;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: vaultd init -d DIR -k K -n N -s NAME[,NAME...] [-a ADMIN=SPKI.der ...] [-o OUTDIR]\n       vaultd serve -d DIR -l ADDR:PORT [-D]"
    );
    ExitCode::from(2)
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(
        String::with_capacity(b.len().saturating_mul(2)),
        |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        },
    )
}

#[derive(Default)]
struct Opts {
    dir: Option<PathBuf>,
    k: Option<u8>,
    n: Option<u8>,
    names: Vec<String>,
    admins: Vec<(String, PathBuf)>,
    out: Option<PathBuf>,
    listen: Option<String>,
    dev: bool,
}

fn parse(args: &[String]) -> Option<Opts> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "-D" {
            o.dev = true;
            continue;
        }
        let val = it.next()?;
        match flag.as_str() {
            "-d" => o.dir = Some(PathBuf::from(val)),
            "-k" => o.k = Some(val.parse().ok()?),
            "-n" => o.n = Some(val.parse().ok()?),
            "-s" => o
                .names
                .extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_owned)),
            "-a" => {
                let (name, path) = val.split_once('=')?;
                o.admins.push((name.to_owned(), PathBuf::from(path)));
            }
            "-o" => o.out = Some(PathBuf::from(val)),
            "-l" => o.listen = Some(val.clone()),
            _ => return None,
        }
    }
    Some(o)
}

fn init(o: &Opts) -> Result<(), String> {
    let (Some(dir), Some(k), Some(n)) = (&o.dir, o.k, o.n) else {
        return Err("init needs -d, -k and -n".into());
    };
    if o.names.is_empty() {
        return Err("init needs -s with the server's DNS names or IP addresses".into());
    }
    if !o.admins.is_empty() && o.out.is_none() {
        return Err("-a needs -o OUTDIR for the admin certificates".into());
    }
    let spkis = o
        .admins
        .iter()
        .map(|(name, p)| {
            std::fs::read(p)
                .map(|b| (name, b))
                .map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let t = now();
    let (shares, mut vault) =
        service::initialise(dir, k, n, t, &o.names).map_err(|e| e.to_string())?;
    if let Some(out) = &o.out {
        std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
        std::fs::copy(dir.join(CA_CERT), out.join(CA_CERT)).map_err(|e| e.to_string())?;
        for (name, spki) in &spkis {
            let cert = vault
                .issue_admin(name, spki, t)
                .map_err(|e| format!("admin {name}: {e}"))?;
            std::fs::write(out.join(format!("{name}.crt")), cert).map_err(|e| e.to_string())?;
        }
    }
    println!(
        "vault initialised in {}; {k} of {n} shares unseal it.",
        dir.display()
    );
    println!("Give each line to a different holder, then clear this terminal:");
    for (i, s) in shares.iter().enumerate() {
        println!("share {}: {}", i.saturating_add(1), hex(s.as_slice()));
    }
    Ok(())
}

fn serve(o: &Opts) -> Result<(), String> {
    let (Some(dir), Some(listen)) = (&o.dir, &o.listen) else {
        return Err("serve needs -d and -l".into());
    };
    if let Err(e) = sandbox::harden() {
        if !o.dev {
            return Err(format!(
                "{e}: run as root or raise the memlock limit (-D skips this, development only)"
            ));
        }
        eprintln!(
            "vaultd: WARNING: {e}; continuing because of -D. Secrets may reach swap or core files."
        );
    }
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("{f}: {e}"));
    let cfg = tls::server_config(&read(CA_CERT)?, &read(TLS_CERT)?, &read(TLS_KEY)?)
        .map_err(|e| e.to_string())?;
    let sealed = SealedVault::open(dir).map_err(|e| e.to_string())?;
    let state = Arc::new(Mutex::new(State::Sealed(sealed)));
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    restrict(dir)?;
    eprintln!("vaultd: sealed, listening on {listen}");
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(tcp) = conn else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (cfg, state, slot) = (cfg.clone(), state.clone(), active.clone());
        let spawned = std::thread::Builder::new()
            .stack_size(THREAD_STACK)
            .spawn(move || {
                let peer = tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                if let Err(e) = tls::serve(tcp, cfg, &state, now) {
                    eprintln!("vaultd: {peer}: {e}");
                }
                slot.fetch_sub(1, Ordering::SeqCst);
                // Fail closed: a halted vault exits so the operator restarts it.
                if state.lock().map_or(true, |s| s.is_halted()) {
                    eprintln!("vaultd: halted after a failed write; exiting");
                    std::process::abort();
                }
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
            eprintln!("vaultd: cannot start a connection thread");
        }
    }
    Ok(())
}

/// OpenBSD: see only the data directory, and only the syscalls serving needs.
/// Elsewhere this is a no-op until seccomp and Landlock arrive.
fn restrict(dir: &std::path::Path) -> Result<(), String> {
    let path = dir.to_str().ok_or("data directory path is not UTF-8")?;
    let res = sandbox::unveil(path, "rwc")
        .and_then(|()| sandbox::unveil_lock())
        .and_then(|()| sandbox::pledge("stdio rpath wpath cpath inet"));
    match res {
        Ok(()) | Err(sandbox::Error::Unsupported) => Ok(()),
        Err(e) => Err(format!("sandbox: {e}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        return usage();
    };
    let Some(opts) = parse(rest) else {
        return usage();
    };
    let r = match cmd.as_str() {
        "init" => init(&opts),
        "serve" => serve(&opts),
        _ => return usage(),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vaultd: {e}");
            ExitCode::FAILURE
        }
    }
}
