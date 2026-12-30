//! Process separation (spec § vaultd server, docs/m1-plan.md step 5).
//!
//! `vaultd serve` is the parent. It binds the listening socket, creates four
//! socketpairs and re-executes itself once per role, passing each child its
//! channels as stdin and stdout, and the keeper more as descriptors 3 to 5
//! (attest, policy, logger), and 6 with a standby (the replica;
//! `sandbox::pass_fds`):
//!
//! | role     | stdin                 | stdout            | restrictions ([`confine`]) |
//! | -------- | --------------------- | ----------------- | ---------------------- |
//! | store    | channel to keeper     | /dev/null         | unveil data dir `rwc`; `pledge("stdio rpath wpath cpath flock")` |
//! | attest   | channel to keeper     | /dev/null         | `pledge("stdio")` |
//! | policy   | channel to keeper     | /dev/null         | `pledge("stdio")` |
//! | logger   | channel to keeper     | /dev/null         | unveil `audit/` in the data dir `rwc`; `pledge("stdio rpath wpath cpath")`, plus `inet` when it ships to a collector (`-L`, N45) |
//! | keeper   | channel to frontend   | channel to store  | `pledge("stdio")` before reading anything |
//! | frontend | listening TCP socket  | channel to keeper | reads its TLS files, then `pledge("stdio inet")` |
//! | parent   | (its own)             | (its own)         | unveil `/` `rx` and data dir `rwc`; `pledge("stdio rpath proc exec")` |
//!
//! On Linux the same promises become seccomp filters and the unveils
//! Landlock rulesets (`crates/sandbox`, DECISIONS N25). A Linux filter
//! outlives `exec`, so the parent's also allows its children's promises;
//! each child narrows it with its own.
//!
//! Every child disables core dumps and locks its memory first. If any child
//! exits, the parent stops the others and starts a fresh set after a pause:
//! the vault comes back sealed, which is the fail-closed outcome the spec
//! asks for ("the parent restarts that child"). Restarting only the failed
//! child would need re-unsealing anyway when it is the keeper, and a
//! restarted store must be re-verified by the keeper, so M1 restarts the set.
//! The attest and policy children (M3, DECISIONS N21, N22) are channels
//! 3 and 4 of the keeper, and the logger (M6) channel 5. The keeper logs
//! every request before replying (`audit::recorder`); if the logger dies
//! the keeper's next request fails and the set restarts sealed.

use crate::admin::State;
use crate::agents::Agents;
use crate::ipc::{Channel, KeeperClient, StoreClient, serve_keeper, serve_store};
use crate::service::{CA_CERT, ROOT_PUB, SealedVault, TLS_CERT, TLS_KEY};
use crate::store::{Store, StoreError};
use crate::tls;
use crypto::sign::DualPublicKey;
use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Stack size for frontend connection threads; small so `mlockall` fits.
const THREAD_STACK: usize = 256 * 1024;
/// Concurrent connections; more are refused. Agent sessions are long-lived
/// (one per host), so this bounds hosts plus admin connections; at most
/// `tls::MAX_ANONYMOUS` of them may lack a certificate. Each thread's stack
/// is locked memory (mlockall): 256 × 256 KiB = 64 MiB at the limit.
const MAX_CONNECTIONS: usize = 256;
/// The children, in the order `start_set` starts them.
const ROLES: [&str; 6] = ["store", "attest", "policy", "logger", "keeper", "frontend"];

/// The children `start_set` starts, in its order: [`ROLES`], with the
/// replica before the keeper on a primary with a standby.
fn roles(o: &ServeOpts) -> Vec<&'static str> {
    let mut r = ROLES.to_vec();
    if o.replica().is_some() {
        r.insert(4, "replica");
    }
    r
}
/// How long the rest of a frame may take once its first byte came.
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
/// How often an idle keeper wakes to run what is due (seconds).
const KEEPER_TICK: u64 = 60;
/// Pause before restarting the process set.
const RESTART_DELAY: Duration = Duration::from_secs(1);

type Res = Result<(), String>;

/// The current time in seconds.
#[must_use]
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Core dumps off and memory locked; refuse to continue unless `dev`.
///
/// # Errors
/// The hardening failure, when `dev` is false.
pub fn harden(role: &str, dev: bool) -> Res {
    harden_memory(role, dev)?;
    // A child then becomes the unprivileged user, before it reads input
    // or confines itself (M9; DECISIONS N64). The parent stays root, to
    // start children that can lock their memory.
    if let Some(&(uid, gid)) = CHILD_USER.get() {
        sandbox::drop_privileges(uid, gid)
            .map_err(|e| format!("{e} (uid {uid}, gid {gid}) in the {role} process"))?;
    }
    Ok(())
}

/// The user a child process runs as, from `-U UID:GID` (set by
/// [`set_child_user`] before the role starts).
static CHILD_USER: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();

/// Make this process, a child, drop to `uid`:`gid` in [`harden`].
pub fn set_child_user(uid: u32, gid: u32) {
    let _ = CHILD_USER.set((uid, gid));
}

/// The unprivileged user `who` (vaultd's children, or vault-collect)
/// runs as (N64, N68): `name`, or `_vaultd` (OpenBSD) / `vaultd` (Linux),
/// which install-vaultd.sh and the packages create. `root` keeps `who`
/// root, with a warning; so does `dev` when not run as root.
///
/// # Errors
/// No such user, or `name` is root under another name.
pub fn resolve_user(
    prog: &str,
    who: &str,
    name: Option<&str>,
    dev: bool,
) -> Result<Option<(u32, u32)>, String> {
    const DEFAULT: &str = if cfg!(target_os = "openbsd") {
        "_vaultd"
    } else {
        "vaultd"
    };
    let name = name.unwrap_or(DEFAULT);
    let root = sandbox::effective_uid() == 0;
    if name == "root" || (!root && dev) {
        eprintln!(
            "{prog}: WARNING: {who} run as {} (not an unprivileged user)",
            if root { "root" } else { "the invoking user" }
        );
        return Ok(None);
    }
    match sandbox::lookup_user(name) {
        Ok((0, _)) => Err(format!("-u {name}: that is root; give -u root to mean it")),
        Ok(ids) => Ok(Some(ids)),
        Err(_) => Err(format!(
            "no user {name}: create it (install-vaultd.sh does), or give -u USER, or -u root"
        )),
    }
}

/// The lock `serve`'s parent holds on its data directory for as long as
/// it runs; the offline ceremonies (`recover`, `rotate-master`) take it
/// too, so they never run beside a live vault.
pub const SERVE_LOCK: &str = "serve.lock";

/// Take the data directory's [`SERVE_LOCK`] without waiting. Keep the
/// file open to hold it.
///
/// # Errors
/// The directory holds a running vault, or the file can't be opened.
pub fn lock_dir(dir: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let p = dir.join(SERVE_LOCK);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&p)
        .map_err(|e| format!("{}: {e}{}", p.display(), crate::disk::hint(&e)))?;
    f.try_lock().map_err(|_| {
        format!(
            "{} is in use: a vaultd serve is running on it (stop it first)",
            dir.display()
        )
    })?;
    Ok(f)
}

/// Hand the data directory tree to `uid`:`gid` (the parent, as root,
/// before it confines itself): the store and logger write there as that
/// user, and files `init` or `recover` made are root's. Symbolic links
/// are not followed.
///
/// # Errors
/// The first path that could not be changed.
pub fn give_dir(dir: &Path, uid: u32, gid: u32) -> Res {
    fn walk(p: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
        std::os::unix::fs::lchown(p, Some(uid), Some(gid))?;
        let meta = std::fs::symlink_metadata(p)?;
        if meta.is_dir() {
            for e in std::fs::read_dir(p)? {
                walk(&e?.path(), uid, gid)?;
            }
        }
        Ok(())
    }
    walk(dir, uid, gid).map_err(|e| format!("{}: giving it to uid {uid}: {e}", dir.display()))
}

fn harden_memory(role: &str, dev: bool) -> Res {
    match sandbox::harden() {
        Ok(()) => {
            // mlockall(MCL_CURRENT | MCL_FUTURE) succeeded: locked buffers
            // must not call mlock themselves (pledge forbids it).
            memlock::process_memory_locked();
            Ok(())
        }
        Err(e) if dev => {
            eprintln!("vaultd[{role}]: WARNING: {e}; continuing because of -D (development only)");
            // Unlocked memory accepted: skip per-buffer mlock too, which a
            // pledged process could not call anyway.
            memlock::process_memory_locked();
            Ok(())
        }
        Err(e) => Err(format!(
            "{e}: run as root or raise the memlock limit (-D skips this, development only)"
        )),
    }
}

/// Exit when the parent does. Children have no channel to the parent, so
/// without this, killing the parent (rc.d `stop`) would leave an unsealed
/// keeper and a listening frontend behind. A thread polls the parent PID
/// once a second (portable, and allowed under `pledge("stdio")`).
fn die_with_parent(role: &'static str) -> Res {
    let parent = std::os::unix::process::parent_id();
    std::thread::Builder::new()
        .name("parent-watch".into())
        .stack_size(THREAD_STACK)
        .spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if std::os::unix::process::parent_id() != parent {
                    // Not eprintln!: it panics when stderr is gone (a
                    // closed terminal or pipe), which would end this
                    // thread and leave the orphan running.
                    let _ = writeln!(std::io::stderr(), "vaultd[{role}]: parent exited; stopping");
                    std::process::abort();
                }
            }
        })
        .map(drop)
        .map_err(|e| format!("parent watch: {e}"))
}

/// Check a [`confine`]. Where the platform has no sandbox (not OpenBSD,
/// and not Linux with seccomp and Landlock), refuse to run unless `-D`
/// was given, and then say loudly that the process is unsandboxed.
///
/// # Errors
/// The sandbox failure, unless excused by `dev`.
pub fn restrict(role: &str, dev: bool, res: Result<(), sandbox::Error>) -> Res {
    match res {
        Ok(()) => Ok(()),
        Err(sandbox::Error::Unsupported) if dev => {
            eprintln!(
                "vaultd[{role}]: WARNING: no sandbox on this platform (it needs OpenBSD, \
                 or Linux 5.13+ with seccomp and Landlock); running UNSANDBOXED because \
                 of -D (development only)"
            );
            Ok(())
        }
        Err(sandbox::Error::Unsupported) => Err(
            "no sandbox on this platform: vaultd needs OpenBSD, or Linux 5.13+ with \
             seccomp and Landlock (-D runs unsandboxed, development only)"
                .into(),
        ),
        Err(e) => Err(format!("sandbox: {e}")),
    }
}

/// What the parent's seccomp filter must also allow on Linux, where it
/// outlives `exec`: every child's promises (each child then narrows it).
/// No `dns`: the parent resolves the logger's and the replica's peers
/// before it confines itself ([`pin`]), so no child ever resolves a name.
const CHILD_PROMISES: &str = "stdio rpath wpath cpath flock inet";

/// Each process's restriction, as the spec's process table lists it. On
/// OpenBSD pledge and unveil; on Linux the same promises as a seccomp
/// filter and the paths as Landlock (DECISIONS N25). `dir` is the data
/// directory (parent and store). Call it before starting any thread.
///
/// # Errors
/// The first restriction that could not be applied.
pub fn confine(role: &str, dir: &str) -> Result<(), sandbox::Error> {
    match role {
        // The data directory only.
        "store" => {
            sandbox::unveil(dir, "rwc")?;
            sandbox::unveil_lock()?;
            sandbox::pledge("stdio rpath wpath cpath flock")
        }
        // Its own directory only (created before confinement); and, when
        // shipping, connections to the collector it resolved before.
        "logger" | "logger-ship" => {
            sandbox::unveil(dir, "rwc")?;
            sandbox::unveil_lock()?;
            sandbox::pledge(if role == "logger" {
                "stdio rpath wpath cpath"
            } else {
                "stdio rpath wpath cpath inet"
            })
        }
        // No filesystem, no network: their channels only.
        "keeper" | "attest" | "policy" => sandbox::pledge("stdio"),
        // Accepted connections and its channel; no filesystem. The
        // replica: its connection to the standby, resolved before.
        "frontend" | "replica" => sandbox::pledge("stdio inet"),
        // Starts the children; writes nowhere but the data directory.
        "parent" => {
            sandbox::unveil("/", "rx")?;
            sandbox::unveil(dir, "rwc")?;
            sandbox::unveil_lock()?;
            sandbox::pledge_parent("stdio rpath proc exec", CHILD_PROMISES)
        }
        _ => Err(sandbox::Error::BadArgument),
    }
}

fn stdin_fd() -> Result<OwnedFd, String> {
    std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("stdin: {e}"))
}

fn stdout_fd() -> Result<OwnedFd, String> {
    std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("stdout: {e}"))
}

/// The store child.
///
/// What an operator does about a damaged database or audit log, said
/// where vaultd refuses one (the damage drill checks it is there).
const DAMAGED: &str = "it was left as it is and the vault will not serve from it. \
Copy the data directory aside, then take over on the standby, or restore \
from a backup (docs/runbooks/restore.md, \"A damaged database or audit log\")";

/// # Errors
/// Startup, sandbox or channel failures.
pub fn run_store(dir: &Path, dev: bool) -> Res {
    harden("store", dev)?;
    let path = dir.to_str().ok_or("data directory path is not UTF-8")?;
    restrict("store", dev, confine("store", path))?;
    die_with_parent("store")?;
    let pk = std::fs::read(dir.join(ROOT_PUB)).map_err(|e| format!("{ROOT_PUB}: {e}"))?;
    let pk = DualPublicKey::decode(&pk).map_err(|_| "root.pub is malformed")?;
    let mut store = Store::open(dir, &pk).map_err(|e| match e {
        StoreError::Corrupt => format!("store: {e}: {DAMAGED}"),
        _ => format!("store: {e}"),
    })?;
    eprintln!(
        "{}",
        size_note(store.committed_size(), sandbox::data_limit())
    );
    let mut chan = Channel::new(UnixStream::from(stdin_fd()?));
    serve_store(&mut chan, &mut store).map_err(|e| format!("store channel: {e}"))
}

/// Bytes the store holds per version, measured (docs/memory-plan.md).
const STORE_BYTES_PER_VERSION: u64 = 512;

/// The store's line at start: how many versions it holds, about how much
/// memory that takes, and a warning past 70% of the data limit (the
/// keeper's share is a tenth of the store's and is left out).
fn size_note(versions: u64, limit: Option<u64>) -> String {
    let need = versions.saturating_mul(STORE_BYTES_PER_VERSION);
    let mib = need >> 20;
    let s = if versions == 1 { "" } else { "s" };
    match limit {
        Some(l) if need > (l / 10).saturating_mul(7) => format!(
            "vaultd[store]: WARNING: {versions} version{s} held, about {mib} MiB, over 70% of this \
             process's data limit ({} MiB): raise it (the login class's datasize on OpenBSD, \
             LimitDATA under systemd) before the store can't grow (docs/memory-plan.md)",
            l >> 20
        ),
        _ => format!("vaultd[store]: {versions} version{s} held, about {mib} MiB"),
    }
}

/// The logger child: the audit log's only writer (docs/m6-plan.md piece
/// 0). It holds no keys; it checks the chain, appends and `fsync`s.
///
/// # Errors
/// Startup, sandbox, log or channel failures. A damaged log stops it, and
/// with it the vault.
pub fn run_logger(dir: &Path, dev: bool, collector: Option<&str>) -> Res {
    harden("logger", dev)?;
    // Before confinement: the TLS files and the collector's address.
    let ship = collector.map(|c| ship_target(dir, c)).transpose()?;
    let adir = dir.join(crate::audit::file::AUDIT_DIR);
    // Landlock and unveil confine to paths that exist.
    if !adir.exists() {
        crate::audit::file::create_private_dir(&adir)
            .map_err(|e| format!("{}: {e}", adir.display()))?;
    }
    let path = adir.to_str().ok_or("audit directory path is not UTF-8")?;
    let role = if ship.is_some() {
        "logger-ship"
    } else {
        "logger"
    };
    restrict("logger", dev, confine(role, path))?;
    die_with_parent("logger")?;
    let log = Arc::new(crate::audit::ship::SharedLog::new(
        crate::audit::file::AuditFile::open(dir).map_err(|e| match e {
            crate::audit::file::FileError::Corrupt(_) => format!("{e}: {DAMAGED}"),
            _ => e.to_string(),
        })?,
    ));
    let ship = ship.map(Arc::new);
    if let Some(t) = ship.clone() {
        let log = log.clone();
        let status = crate::audit::ship::ShipStatus::new(Some(adir.clone()));
        std::thread::Builder::new()
            .stack_size(THREAD_STACK)
            .spawn(move || {
                // A panic here must not stop shipping silently: end the
                // logger, and the parent restarts the set (sealed).
                let r =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t.run(&log, &status)));
                if r.is_err() {
                    eprintln!("vaultd[logger]: shipping thread panicked; stopping");
                }
                std::process::abort();
            })
            .map_err(|e| format!("logger: shipping thread: {e}"))?;
    }
    let witness = || match &ship {
        Some(t) => t.latest_root(),
        None => Err("no collector configured".into()),
    };
    let mut chan = Channel::new(UnixStream::from(stdin_fd()?));
    crate::audit::chan::serve_logger(&mut chan, &log, &witness)
        .map_err(|e| format!("logger channel: {e}"))
}

/// Where and how the logger ships (N45).
struct ShipTarget {
    tls: Arc<rustls::ClientConfig>,
    addr: std::net::SocketAddr,
    name: rustls::pki_types::ServerName<'static>,
    shown: String,
}

/// Read the logger's TLS files and resolve `collector` (`HOST:PORT`).
fn ship_target(dir: &Path, collector: &str) -> Result<ShipTarget, String> {
    tls_target(
        dir,
        collector,
        crate::service::LOGGER_CERT,
        crate::service::LOGGER_KEY,
        "logger",
    )
}

/// Read a client certificate and key from `dir` and resolve `target`
/// (`HOST:PORT`), before confinement.
fn tls_target(
    dir: &Path,
    target: &str,
    cert: &str,
    key: &str,
    who: &str,
) -> Result<ShipTarget, String> {
    use std::net::ToSocketAddrs;
    // HOST:PORT@ADDR from the parent (pinned); HOST:PORT resolved here
    // only when run by hand.
    let (target, pinned) = target
        .split_once('@')
        .map_or((target, None), |(t, a)| (t, Some(a)));
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("{who}: {f}: {e}"));
    let key = zeroize::Zeroizing::new(read(key)?);
    let tls = tls::client_config(&read(CA_CERT)?, &read(cert)?, &key)
        .map_err(|e| format!("{who}: {e}"))?;
    let (host, _) = target
        .rsplit_once(':')
        .ok_or_else(|| format!("{target}: want HOST:PORT"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| format!("{target}: bad host name"))?;
    let addr = match pinned {
        Some(a) => a
            .parse::<std::net::SocketAddr>()
            .map_err(|_| format!("{target}: bad address {a}"))?,
        None => target
            .to_socket_addrs()
            .map_err(|e| format!("{target}: {e}"))?
            .next()
            .ok_or_else(|| format!("{target}: no address"))?,
    };
    Ok(ShipTarget {
        tls,
        addr,
        name,
        shown: target.to_owned(),
    })
}

/// The replica child (M6 piece 3): holds the TLS connection to the
/// standby, with the node certificate, and forwards the keeper's
/// replication frames over it. No filesystem after start; its only
/// network is that connection.
///
/// # Errors
/// Startup, sandbox or channel failures.
pub fn run_replica(dir: &Path, dev: bool, standby: &str) -> Res {
    use std::io::Write;
    harden("replica", dev)?;
    let target = tls_target(
        dir,
        standby,
        crate::service::NODE_CERT,
        crate::service::NODE_KEY,
        "replica",
    )?;
    restrict("replica", dev, confine("replica", ""))?;
    die_with_parent("replica")?;
    let target = Arc::new(target);
    let mut conn = None;
    let mut down_until: Option<Instant> = None;
    let mut forward = |frame: &[u8]| -> Result<Vec<u8>, String> {
        // Just failed: fail fast for a moment, rather than hold the
        // keeper (and every request behind it) on each write.
        if down_until.is_some_and(|t| Instant::now() < t) {
            return Err("unreachable (retrying shortly)".into());
        }
        // A connection idle past the standby's timeout is gone: one
        // retry on a fresh one. Replication requests can be repeated
        // (the standby drops a record it already holds pending).
        let mut last = String::new();
        for _ in 0..2 {
            if conn.is_none() {
                match target.connect_within(REPLICA_CONNECT_WAIT) {
                    Ok(c) => conn = Some(c),
                    Err(e) => {
                        last = e;
                        break;
                    }
                }
            }
            let Some(c) = conn.as_mut() else { continue };
            let mut s = Deadline {
                conn: c,
                until: Instant::now()
                    .checked_add(REPLICA_CALL_WAIT)
                    .unwrap_or_else(Instant::now),
            };
            let r = s
                .write_all(frame)
                .and_then(|()| s.flush())
                .and_then(|()| tls::read_frame(&mut s));
            match r {
                Ok(Some(reply)) => {
                    down_until = None;
                    return Ok(reply.to_vec());
                }
                Ok(None) => last = "connection closed".into(),
                Err(e) => last = e.to_string(),
            }
            conn = None;
        }
        down_until = Instant::now().checked_add(REPLICA_BACKOFF);
        Err(last)
    };
    let mut said = String::new();
    let mut report = |e: &str| {
        // Once per change, not once per write.
        if e != said {
            eprintln!("vaultd replica: standby {}: {e}", target.shown);
            e.clone_into(&mut said);
        }
    };
    let mut chan = Channel::new(UnixStream::from(stdin_fd()?));
    crate::replica::serve_replica(&mut chan, &mut forward, &mut report)
        .map_err(|e| format!("replica channel: {e}"))
}

/// How long the keeper waits for the collector's newest root at unseal.
const WITNESS_WAIT: Duration = Duration::from_secs(15);

/// The replica's bounds on the standby, which every write waits for: a
/// connect, each read or write on the connection, and how long it fails
/// fast after a failure.
const REPLICA_CONNECT_WAIT: Duration = Duration::from_secs(5);
const REPLICA_IO_WAIT: Duration = Duration::from_secs(15);
const REPLICA_BACKOFF: Duration = Duration::from_secs(2);

type TlsConn = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// The whole of one replication call (send, then the reply) must finish
/// within this, not just each read: a standby dripping a byte at a time
/// would otherwise hold the keeper, and every request behind it, far
/// longer than [`REPLICA_IO_WAIT`] (M6 review).
const REPLICA_CALL_WAIT: Duration = Duration::from_secs(20);

/// A connection whose reads and writes all end by `until`: each socket
/// operation gets what is left (at most [`REPLICA_IO_WAIT`]), and none
/// starts after it.
struct Deadline<'a> {
    conn: &'a mut TlsConn,
    until: Instant,
}

impl Deadline<'_> {
    fn left(&mut self) -> std::io::Result<()> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let wait = Some(left.min(REPLICA_IO_WAIT));
        self.conn.sock.set_read_timeout(wait)?;
        self.conn.sock.set_write_timeout(wait)
    }
}

impl std::io::Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.left()?;
        self.conn.read(buf)
    }
}

impl std::io::Write for Deadline<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.left()?;
        self.conn.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.left()?;
        self.conn.flush()
    }
}

impl ShipTarget {
    /// [`ShipTarget::connect`] waiting at most `wait` (a thread connects,
    /// and is left to finish on its own if it takes longer), with the
    /// replica's I/O timeouts.
    fn connect_within(self: &Arc<Self>, wait: Duration) -> Result<TlsConn, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let me = self.clone();
        std::thread::Builder::new()
            .stack_size(THREAD_STACK)
            .spawn(move || {
                let _ = tx.send(me.connect());
            })
            .map_err(|e| e.to_string())?;
        let c = rx
            .recv_timeout(wait)
            .map_err(|_| "connect timed out".to_owned())?
            .map_err(|e| e.to_string())?;
        c.sock
            .set_read_timeout(Some(REPLICA_IO_WAIT))
            .and_then(|()| c.sock.set_write_timeout(Some(REPLICA_IO_WAIT)))
            .map_err(|e| e.to_string())?;
        Ok(c)
    }

    fn connect(&self) -> std::io::Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
        // A blocking connect: connect_timeout needs ioctl(FIONBIO), which
        // the Linux filter doesn't allow. An unreachable collector costs
        // the kernel's SYN retries, in the calling thread only.
        let tcp = TcpStream::connect(self.addr)?;
        tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
        let conn = rustls::ClientConnection::new(self.tls.clone(), self.name.clone())
            .map_err(std::io::Error::other)?;
        Ok(rustls::StreamOwned::new(conn, tcp))
    }

    /// Ask the collector for its newest root, on a connection of its own,
    /// waiting at most [`WITNESS_WAIT`] (a thread does the asking, so a
    /// hung connect doesn't hold the keeper).
    fn latest_root(self: &Arc<Self>) -> crate::audit::chan::WitnessAnswer {
        let (tx, rx) = std::sync::mpsc::channel();
        let me = self.clone();
        std::thread::Builder::new()
            .stack_size(THREAD_STACK)
            .spawn(move || {
                let r = me.connect().map_err(|e| e.to_string()).and_then(|io| {
                    crate::audit::collect::CollectClient::new(io)
                        .latest_root()
                        .map_err(|e| e.to_string())
                });
                let _ = tx.send(r);
            })
            .map_err(|e| format!("thread: {e}"))?;
        rx.recv_timeout(WITNESS_WAIT)
            .unwrap_or_else(|_| Err(format!("{}: no answer in {WITNESS_WAIT:?}", self.shown)))
            .map_err(|e| format!("{}: {e}", self.shown))
    }

    /// The shipping thread: runs for the life of the logger.
    fn run(&self, log: &crate::audit::ship::SharedLog, status: &crate::audit::ship::ShipStatus) {
        let connect = || self.connect();
        let mut last = String::new();
        let report = |e: &crate::audit::ship::ShipError| {
            // Once per change, not once per retry.
            let now = e.to_string();
            if now != last {
                eprintln!("vaultd logger: shipping to {}: {now}", self.shown);
                last = now;
            }
        };
        let never = std::sync::atomic::AtomicBool::new(false);
        crate::audit::ship::run(
            log,
            connect,
            report,
            Duration::from_secs(60),
            &never,
            status,
        );
    }
}

/// The keeper child: no filesystem, no network, ever. Standard input is
/// the frontend, standard output the store, descriptor 3 the attest
/// process, 4 the policy process, 5 the logger and, on a primary with a
/// standby, 6 the replica process.
///
/// # Errors
/// Startup, sandbox or channel failures.
pub fn run_keeper(o: &ServeOpts) -> Res {
    let dev = o.dev;
    // A simulated HSM (development only) is read first, while root: its
    // file is outside the data directory the children's user owns.
    let hsm = match &o.hsm_sim {
        Some(p) if dev => Some(crate::hsm::Simulated::load(p)?),
        Some(_) => return Err("keeper: -H (a simulated HSM) needs -D".into()),
        None => None,
    };
    harden("keeper", dev)?;
    let attest = sandbox::take_fd(3).map_err(|e| format!("keeper: attest channel: {e}"))?;
    let policy = sandbox::take_fd(4).map_err(|e| format!("keeper: policy channel: {e}"))?;
    let logger =
        UnixStream::from(sandbox::take_fd(5).map_err(|e| format!("keeper: logger channel: {e}"))?);
    // Rollback witnesses (M6 piece 2): the collector, asked through a
    // second handle on the logger channel (one thread uses both in turn).
    let mut witnesses: Vec<Box<dyn crate::witness::Witness>> = Vec::new();
    if o.collector.is_some() {
        let dup = logger
            .try_clone()
            .map_err(|e| format!("keeper: logger channel: {e}"))?;
        witnesses.push(Box::new(crate::witness::Collector::new(
            crate::audit::chan::LoggerClient::new(dup),
        )));
    }
    let replica = if o.replica().is_some() {
        let fd = sandbox::take_fd(6).map_err(|e| format!("keeper: replica channel: {e}"))?;
        Some(crate::replica::ReplicaClient::new(UnixStream::from(fd)))
    } else {
        None
    };
    let restart_every = match o.restart_every {
        Some(t) if dev => t,
        Some(_) => return Err("keeper: -T needs -D".into()),
        None => crate::service::RESTART_EVERY,
    };
    // The frontend's channel, set up before the sandbox: once a frame
    // starts, the rest must follow within FRAME_TIMEOUT, or the keeper
    // exits and the set restarts sealed (a stalled frame would otherwise
    // hold off the scrub, the witness recheck and the daily restart).
    let front = UnixStream::from(stdin_fd()?);
    front
        .set_read_timeout(Some(FRAME_TIMEOUT))
        .map_err(|e| format!("keeper: channel timeout: {e}"))?;
    restrict("keeper", dev, confine("keeper", ""))?;
    die_with_parent("keeper")?;
    let store = StoreClient::new(UnixStream::from(stdout_fd()?));
    let mut sealed = SealedVault::with_storage(store)
        .map_err(|e| format!("keeper: {e}"))?
        .allow_admin_get(o.admin_get)
        .with_witnesses(crate::witness::Witnesses::new(witnesses, o.no_witness))
        .with_standby(o.node == Node::Standby)
        .restart_every(restart_every);
    if let Some(h) = hsm {
        sealed = sealed.with_hsm(Box::new(h));
    }
    if let Some(r) = replica {
        sealed = sealed.with_link(Box::new(r));
    }
    let checker = crate::tpm_attest::AttestClient::new(UnixStream::from(attest));
    let authz = crate::authz::AuthzClient::new(UnixStream::from(policy));
    let mut state = State::Sealed(sealed, Agents::with(Box::new(checker), Box::new(authz)));
    let mut audit =
        crate::audit::recorder::Recorder::open(crate::audit::chan::LoggerClient::new(logger))
            .map_err(|e| format!("keeper: {e}"))?;
    let mut chan = Channel::new(front);
    // Idle, the keeper wakes every minute (sooner under -T) for what is
    // due: scrub, witness recheck, backups, the daily restart.
    let tick = Duration::from_secs(restart_every.clamp(1, KEEPER_TICK));
    let input = std::io::stdin();
    let wait = || sandbox::wait_readable(&input, tick);
    serve_keeper(&mut chan, &mut state, &mut audit, now, wait)
        .map_err(|e| format!("keeper channel: {e}"))?;
    if state.is_halted() {
        // Fail closed; the parent restarts the set, sealed.
        std::process::abort();
    }
    Ok(())
}

/// The attest child: parses and checks TPM evidence and EK certificates
/// for the keeper (docs/m3-plan.md step 3). It holds nothing secret and
/// gets only `stdio`, so a parser bug reaches neither the master key nor
/// the network.
///
/// # Errors
/// Startup, sandbox or channel failures.
pub fn run_attest(dev: bool) -> Res {
    harden("attest", dev)?;
    restrict("attest", dev, confine("attest", ""))?;
    die_with_parent("attest")?;
    let mut chan = Channel::new(UnixStream::from(stdin_fd()?));
    crate::tpm_attest::serve_attest(&mut chan).map_err(|e| format!("attest channel: {e}"))
}

/// The policy child: parses the policy and decides fetches for the keeper
/// (docs/m3-plan.md step 5). It holds no key and gets only `stdio`; it
/// sees only policy text whose admin signature the keeper has verified.
///
/// # Errors
/// Startup, sandbox or channel failures.
pub fn run_policy(dev: bool) -> Res {
    harden("policy", dev)?;
    restrict("policy", dev, confine("policy", ""))?;
    die_with_parent("policy")?;
    let mut chan = Channel::new(UnixStream::from(stdin_fd()?));
    crate::authz::serve_policy(&mut chan).map_err(|e| format!("policy channel: {e}"))
}

/// The frontend child: TLS and framing only.
///
/// # Errors
/// Startup, sandbox or TLS configuration failures.
pub fn run_frontend(dir: &Path, dev: bool) -> Res {
    harden("frontend", dev)?;
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("{f}: {e}"));
    let cfg = tls::server_config(&read(CA_CERT)?, &read(TLS_CERT)?, &read(TLS_KEY)?)
        .map_err(|e| e.to_string())?;
    restrict("frontend", dev, confine("frontend", ""))?;
    die_with_parent("frontend")?;
    let listener = TcpListener::from(stdin_fd()?);
    let keeper = Arc::new(Mutex::new(KeeperClient::new(
        UnixStream::from(stdout_fd()?),
    )));
    let active = Arc::new(AtomicUsize::new(0));
    let hub = Arc::new(tls::Hub::default());
    for conn in listener.incoming() {
        let Ok(tcp) = conn else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (cfg, keeper, slot, hub) = (cfg.clone(), keeper.clone(), active.clone(), hub.clone());
        let spawned = std::thread::Builder::new()
            .stack_size(THREAD_STACK)
            .spawn(move || connection(tcp, cfg, &keeper, &hub, &slot));
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
            eprintln!("vaultd[frontend]: cannot start a connection thread");
        }
    }
    Ok(())
}

fn connection(
    tcp: TcpStream,
    cfg: Arc<rustls::ServerConfig>,
    keeper: &Mutex<KeeperClient<UnixStream>>,
    hub: &tls::Hub,
    slot: &AtomicUsize,
) {
    let peer = tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let res = tls::serve(tcp, cfg, keeper, hub, now);
    slot.fetch_sub(1, Ordering::SeqCst);
    if let Err(e) = res {
        eprintln!("vaultd[frontend]: {peer}: {e}");
        if e.kind() == std::io::ErrorKind::Other {
            // The keeper is gone or halted: stop so the parent restarts the set.
            std::process::exit(1);
        }
    }
}

fn spawn(
    exe: &Path,
    args: &[String],
    stdin: OwnedFd,
    stdout: Stdio,
    extra: Vec<OwnedFd>,
) -> Result<Child, String> {
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::from(stdin)).stdout(stdout);
    sandbox::pass_fds(&mut cmd, extra).map_err(|e| format!("spawn {args:?}: {e}"))?;
    cmd.spawn().map_err(|e| format!("spawn {args:?}: {e}"))
}

/// How `vaultd serve` runs, passed on to the children that need it.
#[derive(Debug, Clone, Default)]
pub struct ServeOpts {
    /// `-D`: development, no sandbox or memory lock where unavailable.
    pub dev: bool,
    /// `-g`: admins may read secret values.
    pub admin_get: bool,
    /// `-L HOST:PORT`: the audit collector, also a rollback witness.
    pub collector: Option<String>,
    /// `-N`: serve with no rollback witness configured (N49).
    pub no_witness: bool,
    /// Replication (M6 piece 3).
    pub node: Node,
    /// `-H FILE` (with `-D` only): a simulated HSM, for `hsm-pin` unseal
    /// without a device (M8 drills).
    pub hsm_sim: Option<std::path::PathBuf>,
    /// `-T SECONDS` (with `-D` only): restart this long after unseal
    /// instead of daily (N60; drills).
    pub restart_every: Option<u64>,
    /// The unprivileged user and group the children run as (`-u`; N64).
    /// `None`: they stay root (`-u root`, or `-D` without root).
    pub user: Option<(u32, u32)>,
}

/// A vault's part in replication.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Node {
    /// No standby.
    #[default]
    Alone,
    /// `-R HOST:PORT`: a primary; every write goes to this standby.
    Primary(String),
    /// `--standby`: applies a primary's replication, serves no secrets.
    Standby,
}

impl ServeOpts {
    fn replica(&self) -> Option<&str> {
        match &self.node {
            Node::Primary(r) => Some(r),
            _ => None,
        }
    }
}

/// The keeper's arguments: what it needs to know of `serve`'s options.
fn keeper_args(o: &ServeOpts, with: &dyn Fn(&[&str]) -> Vec<String>) -> Vec<String> {
    let mut keeper_args = with(&["role", "keeper"]);
    if o.admin_get {
        keeper_args.push("-g".to_owned());
    }
    if o.no_witness {
        keeper_args.push("-N".to_owned());
    }
    if let Some(c) = &o.collector {
        keeper_args.extend(["-L".to_owned(), c.clone()]);
    }
    if let Some(r) = o.replica() {
        keeper_args.extend(["-R".to_owned(), r.to_owned()]);
    }
    if o.node == Node::Standby {
        keeper_args.push("--standby".to_owned());
    }
    if let Some(h) = &o.hsm_sim {
        keeper_args.extend(["-H".to_owned(), h.display().to_string()]);
    }
    if let Some(t) = o.restart_every {
        keeper_args.extend(["-T".to_owned(), t.to_string()]);
    }
    keeper_args
}

fn start_set(
    exe: &Path,
    dir: &str,
    listener: &TcpListener,
    devnull: &std::fs::File,
    o: &ServeOpts,
) -> Result<Vec<Child>, String> {
    let dev = o.dev;
    let io = |e: std::io::Error| e.to_string();
    let (front_k, keeper_f) = UnixStream::pair().map_err(io)?;
    let (keeper_s, store_k) = UnixStream::pair().map_err(io)?;
    let (keeper_a, attest_k) = UnixStream::pair().map_err(io)?;
    let (keeper_p, policy_k) = UnixStream::pair().map_err(io)?;
    let (keeper_l, logger_k) = UnixStream::pair().map_err(io)?;
    let dev_flag: &[&str] = if dev { &["-D"] } else { &[] };
    let user_flag: Vec<String> = o
        .user
        .map(|(u, g)| vec!["-U".to_owned(), format!("{u}:{g}")])
        .unwrap_or_default();
    let with = |base: &[&str]| -> Vec<String> {
        base.iter()
            .chain(dev_flag)
            .map(|s| (*s).to_owned())
            .chain(user_flag.iter().cloned())
            .collect()
    };
    let store_args = with(&["role", "store", "-d", dir]);
    let keeper_args = keeper_args(o, &with);
    let front_args = with(&["role", "frontend", "-d", dir]);
    let attest_args = with(&["role", "attest"]);
    let policy_args = with(&["role", "policy"]);
    let mut logger_args = with(&["role", "logger", "-d", dir]);
    if let Some(c) = &o.collector {
        logger_args.extend(["-L".to_owned(), c.clone()]);
    }
    let mut kids = Vec::new();
    let null = Stdio::from(devnull.try_clone().map_err(io)?);
    let null2 = Stdio::from(devnull.try_clone().map_err(io)?);
    let null3 = Stdio::from(devnull.try_clone().map_err(io)?);
    let null4 = Stdio::from(devnull.try_clone().map_err(io)?);
    // Order matches roles().
    kids.push(spawn(
        exe,
        &store_args,
        OwnedFd::from(store_k),
        null,
        Vec::new(),
    )?);
    kids.push(spawn(
        exe,
        &attest_args,
        OwnedFd::from(attest_k),
        null2,
        Vec::new(),
    )?);
    kids.push(spawn(
        exe,
        &policy_args,
        OwnedFd::from(policy_k),
        null3,
        Vec::new(),
    )?);
    kids.push(spawn(
        exe,
        &logger_args,
        OwnedFd::from(logger_k),
        null4,
        Vec::new(),
    )?);
    let mut keeper_fds = vec![
        OwnedFd::from(keeper_a),
        OwnedFd::from(keeper_p),
        OwnedFd::from(keeper_l),
    ];
    if let Some(r) = o.replica() {
        let (keeper_r, replica_k) = UnixStream::pair().map_err(io)?;
        let args = with(&["role", "replica", "-d", dir, "-R", r]);
        let null5 = Stdio::from(devnull.try_clone().map_err(io)?);
        kids.push(spawn(
            exe,
            &args,
            OwnedFd::from(replica_k),
            null5,
            Vec::new(),
        )?);
        keeper_fds.push(OwnedFd::from(keeper_r));
    }
    kids.push(spawn(
        exe,
        &keeper_args,
        OwnedFd::from(keeper_f),
        Stdio::from(OwnedFd::from(keeper_s)),
        keeper_fds,
    )?);
    let lfd = OwnedFd::from(listener.try_clone().map_err(io)?);
    kids.push(spawn(
        exe,
        &front_args,
        lfd,
        Stdio::from(OwnedFd::from(front_k)),
        Vec::new(),
    )?);
    Ok(kids)
}

fn stop_set(kids: &mut [Child]) {
    for c in kids.iter_mut() {
        let _ = c.kill();
    }
    for c in kids.iter_mut() {
        let _ = c.wait();
    }
}

/// Resolve `HOST:PORT` now, while the parent may still: `HOST:PORT@ADDR`.
/// The children's filters then need no resolver (glibc's opens netlink
/// and Unix sockets), and every restart reaches the same address.
fn pin(target: &str) -> Result<String, String> {
    use std::net::ToSocketAddrs;
    let addr = target
        .to_socket_addrs()
        .map_err(|e| format!("{target}: {e}"))?
        .next()
        .ok_or_else(|| format!("{target}: no address"))?;
    Ok(format!("{target}@{addr}"))
}

/// The parent: start the children and restart the set when any exits.
///
/// # Errors
/// Startup failures (bind, spawn).
pub fn run_parent(dir: &Path, listen: &str, o: &ServeOpts) -> Res {
    let dev = o.dev;
    harden("parent", dev)?;
    let mut o = o.clone();
    if let Some(c) = &o.collector {
        o.collector = Some(pin(c)?);
    }
    if let Node::Primary(r) = &o.node {
        o.node = Node::Primary(pin(r)?);
    }
    let o = &o;
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let dir_s = dir.to_str().ok_or("data directory path is not UTF-8")?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    // The store's stdout. Opened now: after the pledge, opening /dev/null
    // for writing needs "wpath", which the parent does not keep.
    let devnull = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .map_err(|e| format!("/dev/null: {e}"))?;
    // Before any spawn: std's exec-error pipe must not take a number
    // pass_fds overwrites in the child.
    sandbox::reserve_fds().map_err(|e| format!("reserve descriptors: {e}"))?;
    // Held until the parent exits: no ceremony runs beside this vault,
    // nor a second vault on the same directory.
    let _lock = lock_dir(dir)?;
    if let Some((uid, gid)) = o.user {
        give_dir(dir, uid, gid)?;
    }
    // Before the pledge: on SIGTERM (rcctl stop), SIGINT or SIGHUP, stop
    // the children and wait for them, so the port and the lock are free
    // when the parent is gone (a restart right after must not find them
    // held).
    sandbox::catch_termination().map_err(|e| format!("signals: {e}"))?;
    restrict("parent", dev, confine("parent", dir_s))?;
    eprintln!(
        "vaultd: listening on {listen}; starting {} (sealed)",
        roles(o).join(", ")
    );
    loop {
        let mut kids = start_set(&exe, dir_s, &listener, &devnull, o)?;
        loop {
            if sandbox::terminated() {
                stop_set(&mut kids);
                let _ = writeln!(
                    std::io::stderr(),
                    "vaultd: stopped by signal; children stopped"
                );
                return Ok(());
            }
            if kids
                .iter_mut()
                .any(|c| c.try_wait().map_or(true, |s| s.is_some()))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        // Let a cascade settle so the log names everything that went down.
        std::thread::sleep(Duration::from_millis(200));
        let gone: Vec<String> = roles(o)
            .iter()
            .zip(kids.iter_mut())
            .filter_map(|(role, c)| match c.try_wait() {
                Ok(Some(st)) => Some(format!("{role} ({st})")),
                Ok(None) => None,
                Err(_) => Some(format!("{role} (unknown)")),
            })
            .collect();
        eprintln!(
            "vaultd: exited: {}; restarting all children (vault will be sealed)",
            gone.join(", ")
        );
        stop_set(&mut kids);
        if sandbox::terminated() {
            return Ok(());
        }
        std::thread::sleep(RESTART_DELAY);
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod sandbox_tests;

#[cfg(test)]
mod size_tests {
    #[test]
    fn the_store_warns_past_70_percent_of_its_data_limit() {
        let n = super::size_note(1_000_000, None);
        assert!(n.contains("1000000 versions held, about 488 MiB") && !n.contains("WARNING"));
        assert!(super::size_note(1, None).contains(": 1 version held"));
        assert!(!super::size_note(1_000_000, Some(1 << 30)).contains("WARNING"));
        let w = super::size_note(1_500_000, Some(1 << 30));
        assert!(w.contains("WARNING") && w.contains("1024 MiB") && w.contains("datasize"));
    }
}
