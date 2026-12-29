//! vault-agent (spec § vault-agent).
//!
//! ```text
//! vault-agent [conn] enroll ID         # reads the one-time code from stdin;
//!                                       # prints the key fingerprint for the admin
//! vault-agent [conn] run [-D]           # serve the local socket
//!
//! conn: -H HOST:PORT -N SERVERNAME -c CA.crt -d STATEDIR -s SOCKET
//!       -g GROUP -u USER (macOS: clients' group, and the account to run as)
//!       (defaults: -d /var/db/vault-agent, -s /run/vault-agent/agent.sock on
//!       Linux, /var/run/vault-agent/agent.sock elsewhere)
//! ```
//!
//! `run` hardens the process first (no core dumps, all memory locked); `-D`
//! carries on with a warning where that fails (development only). On
//! OpenBSD it then drops all filesystem access (`unveil`) and pledges
//! `stdio inet dns unix getpw`.
//!
//! On macOS `run` starts as root: it opens the Secure Enclave helper (which
//! stays a root child behind its pipe, the only part that can use the keys)
//! and binds the socket, then drops to `-u` (`_vaultagent`) for good.
//! After that the agent needs no file: it reads nothing and writes nothing.

use crate::cli::{Opts, enroll, server};
use openvault_agent::identity::Identity;
use openvault_agent::{Agent, local};
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: vault-agent [-H addr] [-N name] [-c ca] [-d statedir] [-s socket] [-t tcti | -e se-helper] [-g group] [-u user] enroll ID < CODE | run [-D]"
    );
    ExitCode::from(2)
}

fn run_agent(o: &Opts, dev: bool) -> Result<(), String> {
    // macOS has no mlockall (DECISIONS N72): core dumps off, and every
    // key and secret buffer stays locked one by one (`memlock`).
    #[cfg(target_os = "macos")]
    let res = sandbox::disable_core_dumps().map(|()| false);
    #[cfg(not(target_os = "macos"))]
    let res = sandbox::harden().map(|()| true);
    let hardened = match res {
        Ok(all_locked) => {
            if all_locked {
                memlock::process_memory_locked();
            }
            true
        }
        Err(e) if dev => {
            eprintln!("vault-agent: WARNING: {e}; continuing without hardening (-D)");
            false
        }
        Err(e) => return Err(format!("{e} (run as root, or -D for development)")),
    };
    let ident = Identity::load(&o.dir).map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    watch_helper(&ident)?;
    let agent = Agent::new(server(o)?, ident).map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    {
        let gid = sandbox::group_id(&o.group).map_err(|_| format!("no group {}", o.group))?;
        openvault_agent::caller::set_clients_group(gid).map_err(|e| e.to_string())?;
        local::socket_dir(&o.sock, gid).map_err(|e| e.to_string())?;
    }
    let listener = local::bind(&o.sock).map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    drop_root(o, dev)?;
    #[cfg(target_os = "linux")]
    load_nss(o);
    restrict(hardened, dev)?;
    let sup = agent.clone();
    std::thread::Builder::new()
        .name("vault-supervisor".into())
        .spawn(move || sup.supervise())
        .map_err(|e| e.to_string())?;
    eprintln!("vault-agent: serving {}", o.sock.display());
    local::serve(&listener, &agent);
    Ok(())
}

/// macOS: stop when the Secure Enclave helper exits. Without it every
/// handshake fails, and once root is dropped the agent can't start another;
/// launchd (`KeepAlive`) restarts the agent, which opens a new one.
#[cfg(target_os = "macos")]
fn watch_helper(ident: &Identity) -> Result<(), String> {
    let openvault_agent::identity::IdentKey::Se(key) = &ident.ident else {
        return Ok(());
    };
    let key = std::sync::Arc::clone(key);
    std::thread::Builder::new()
        .name("se-helper-watch".into())
        .spawn(move || {
            while !key.helper_ended() {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            eprintln!("vault-agent: the Secure Enclave helper ended; stopping");
            std::process::exit(1);
        })
        .map(drop)
        .map_err(|e| e.to_string())
}

/// macOS: become `o.user` once the helper session and the socket are open
/// (docs/m7-plan.md, step 3). The helper stays root; the agent can't start
/// another, so if the helper ends the agent stops and launchd restarts it.
#[cfg(target_os = "macos")]
fn drop_root(o: &Opts, dev: bool) -> Result<(), String> {
    if sandbox::effective_uid() != 0 {
        if dev {
            eprintln!(
                "vault-agent: WARNING: not root, so not dropping to {} (-D)",
                o.user
            );
            return Ok(());
        }
        return Err(format!("run as root (it drops to {})", o.user));
    }
    let (uid, gid) = sandbox::lookup_user(&o.user).map_err(|_| format!("no user {}", o.user))?;
    sandbox::drop_privileges(uid, gid).map_err(|e| format!("drop to {}: {e}", o.user))?;
    eprintln!("vault-agent: running as {} ({uid}:{gid})", o.user);
    Ok(())
}

/// glibc loads the NSS modules `nsswitch.conf` names (Debian 13:
/// `mdns4_minimal` for hosts, `systemd` for passwd) with dlopen the first
/// time a lookup reaches them, mapping their code executable. Once
/// `restrict` has run, the filter kills any executable mapping, so the
/// agent died at its first connection to a vault named in mDNS or DNS.
/// Make one lookup of each kind the agent makes, before the filter, so
/// every module they reach is already loaded (glibc never unloads them).
/// Failures don't matter here: the real lookups report their own.
#[cfg(target_os = "linux")]
fn load_nss(o: &Opts) {
    use std::net::ToSocketAddrs;
    for addr in o.addr.split(',') {
        let _ = addr.trim().to_socket_addrs();
    }
    // A user ID no passwd file has, so every passwd module is tried.
    let _ = sandbox::user_name(0x7fff_fffe);
}

/// After setup the agent needs only: connect to the vault (`inet`, `dns`),
/// accept local clients and read their credentials (`unix`), and look up
/// account names (`getpw`). No other filesystem access (on Linux, no
/// writes: seccomp without Landlock, see below).
fn restrict(hardened: bool, dev: bool) -> Result<(), String> {
    if !hardened {
        // Without mlockall each locked buffer calls mlock(2), which no
        // pledge promise allows; development runs stay unrestricted.
        eprintln!("vault-agent: WARNING: not sandboxed (-D without hardening)");
        return Ok(());
    }
    let res = if cfg!(target_os = "linux") {
        // seccomp only: a Landlock domain would also stop the agent reading
        // a caller's /proc/PID/exe (Landlock scopes ptrace access), which
        // app rules need. The filter allows no writes, no exec and no
        // ptrace; reads are read-only (DECISIONS N25).
        sandbox::pledge("stdio inet dns unix getpw")
    } else {
        sandbox::unveil_lock().and_then(|()| sandbox::pledge("stdio inet dns unix getpw"))
    };
    match res {
        Ok(()) => Ok(()),
        Err(sandbox::Error::Unsupported) if !cfg!(target_os = "openbsd") => {
            // No seccomp or Landlock (Linux before 5.13), or another system.
            if !dev {
                eprintln!("vault-agent: WARNING: no sandbox on this system");
            }
            Ok(())
        }
        Err(e) => Err(format!("sandbox: {e}")),
    }
}

pub(crate) fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The spec's paths: /run on Linux, /var/run on macOS; the BSDs have
    // no /run. Must match openvault_client::DEFAULT_SOCKET.
    let sock = if cfg!(target_os = "linux") {
        "/run/vault-agent/agent.sock"
    } else {
        "/var/run/vault-agent/agent.sock"
    };
    let (o, rest) = Opts::parse(&args, "/var/db/vault-agent", sock, "");
    let res = match rest.as_slice() {
        [cmd, id] if cmd == "enroll" => enroll(&o, id),
        [cmd] if cmd == "run" => run_agent(&o, false),
        [cmd, d] if cmd == "run" && d == "-D" => run_agent(&o, true),
        _ => return usage(),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vault-agent: {e}");
            ExitCode::FAILURE
        }
    }
}
