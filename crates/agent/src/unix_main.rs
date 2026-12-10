//! vault-agent (spec § vault-agent).
//!
//! ```text
//! vault-agent [conn] enroll ID         # reads the one-time code from stdin;
//!                                       # prints the key fingerprint for the admin
//! vault-agent [conn] run [-D]           # serve the local socket
//!
//! conn: -H HOST:PORT -N SERVERNAME -c CA.crt -d STATEDIR -s SOCKET
//!       (defaults: -d /var/db/vault-agent, -s /run/vault-agent/agent.sock)
//! ```
//!
//! `run` hardens the process first (no core dumps, all memory locked); `-D`
//! carries on with a warning where that fails (development only). On
//! OpenBSD it then drops all filesystem access (`unveil`) and pledges
//! `stdio inet dns unix getpw`.

use openvault_agent::identity::Identity;
use openvault_agent::link::{self, Server};
use openvault_agent::{Agent, AgentError, local};
use proto::vault::ErrorCode;
use std::path::PathBuf;
use std::process::ExitCode;
use zeroize::Zeroizing;

struct Opts {
    addr: String,
    name: String,
    ca: String,
    dir: PathBuf,
    sock: PathBuf,
    /// TPM to enroll with (`device:/dev/tpmrm0`); none means software keys.
    tcti: Option<String>,
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: vault-agent [-H addr] [-N name] [-c ca] [-d statedir] [-s socket] [-t tcti] enroll ID < CODE | run [-D]"
    );
    ExitCode::from(2)
}

fn unhex(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2));
    for [h, l] in s.as_bytes().as_chunks::<2>().0 {
        let hi = char::from(*h).to_digit(16)?;
        let lo = char::from(*l).to_digit(16)?;
        out.push(u8::try_from(hi.checked_mul(16)?.checked_add(lo)?).ok()?);
    }
    Some(out)
}

fn server(o: &Opts) -> Result<Server, String> {
    Ok(Server {
        addr: o.addr.clone(),
        name: o.name.clone(),
        ca_der: std::fs::read(&o.ca).map_err(|e| format!("{}: {e}", o.ca))?,
    })
}

fn enroll(o: &Opts, id: &str) -> Result<(), String> {
    use std::io::Read;
    let id = vaultd::pki::parse_hex16(id).ok_or("bad enrollment ID")?;
    // From stdin, not argv: other local users can read process arguments.
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .take(1024)
        .read_to_string(&mut line)
        .map_err(|e| e.to_string())?;
    let code = unhex(&line).ok_or("bad code")?;
    let ident = match &o.tcti {
        Some(t) => Identity::generate_tpm(id, t),
        None => Identity::generate(id),
    }
    .map_err(|e| e.to_string())?;
    // Save first: if the vault accepts the keys, they must not be lost.
    ident.save(&o.dir).map_err(|e| e.to_string())?;
    match link::enroll(&server(o)?, &ident, &code) {
        Err(AgentError::Refused(ErrorCode::NEEDS_APPROVAL)) => {
            let fp = vaultd::adminsig::key_fingerprint(&ident.ident.public_key());
            println!(
                "submitted; waiting for an admin to approve {}",
                vaultd::pki::hex16(&id)
            );
            println!(
                "key fingerprint: {}   (the admin must see the same value)",
                vaultd::adminsig::short_fingerprint(&fp)
            );
            Ok(())
        }
        Err(e) => Err(e.to_string()),
        Ok(()) => Ok(()),
    }
}

fn run_agent(o: &Opts, dev: bool) -> Result<(), String> {
    let hardened = match sandbox::harden() {
        Ok(()) => {
            memlock::process_memory_locked();
            true
        }
        Err(e) if dev => {
            eprintln!("vault-agent: WARNING: {e}; continuing without hardening (-D)");
            false
        }
        Err(e) => return Err(format!("{e} (run as root, or -D for development)")),
    };
    let ident = Identity::load(&o.dir).map_err(|e| e.to_string())?;
    let agent = Agent::new(server(o)?, ident).map_err(|e| e.to_string())?;
    let listener = local::bind(&o.sock).map_err(|e| e.to_string())?;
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
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let mut o = Opts {
        addr: env("OPENVAULT_ADDR"),
        name: env("OPENVAULT_NAME"),
        ca: env("OPENVAULT_CA"),
        dir: PathBuf::from("/var/db/vault-agent"),
        sock: PathBuf::from("/run/vault-agent/agent.sock"),
        tcti: None,
    };
    let mut rest = args.as_slice();
    while let [flag, val, tail @ ..] = rest {
        match flag.as_str() {
            "-H" => val.clone_into(&mut o.addr),
            "-N" => val.clone_into(&mut o.name),
            "-c" => val.clone_into(&mut o.ca),
            "-d" => o.dir = PathBuf::from(val),
            "-s" => o.sock = PathBuf::from(val),
            "-t" => o.tcti = Some(val.clone()),
            _ => break,
        }
        rest = tail;
    }
    let res = match rest {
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
