//! vault-agent on Windows (docs/m5-service.md).
//!
//! ```text
//! vault-agent [conn] enroll ID          # code on stdin, as on Unix; -t pcp for the TPM
//! vault-agent [conn] install            # register the service with these options
//! vault-agent uninstall                 # stop and remove it (keys stay)
//! vault-agent [-d STATEDIR] uninstall --purge
//!                                       # also delete its TPM keys and state
//! vault-agent [conn] run [-D]           # serve in the console (testing)
//! vault-agent [conn] service            # what the Service Control Manager runs
//!
//! Order: `install` first (it creates `NT SERVICE\vault-agent`, which the
//! state files and keys are permissioned for), then `enroll`, then
//! `sc start vault-agent`. Keys are always in the Platform Crypto Provider.
//!
//! conn: -H HOST:PORT -N SERVERNAME -c CA.crt -d STATEDIR -s PIPE -g GROUP -t pcp
//!       (defaults: -d %ProgramData%\OpenVault\agent, -s \\.\pipe\vault-agent,
//!        -g vault-clients)
//! ```
//!
//! `run` and `service` are the TPM broker (DECISIONS N66): they load the
//! TPM keys, start the agent proper as `vault-agent [conn] child` under a
//! write-restricted token, and answer its TPM requests over its standard
//! input and output. Both processes turn on the process mitigations; `-D`
//! carries on with a warning where that fails (development only).

use crate::cli::{Opts, enroll, server};
use openvault_agent::identity::Identity;
use openvault_agent::{Agent, broker, local};
use platform_win::{mitigate, pipe, restricted, service};
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};

fn usage() -> ExitCode {
    eprintln!(
        "usage: vault-agent [-H addr] [-N name] [-c ca] [-d statedir] [-s pipe] [-g group] [-t pcp] enroll ID < CODE | install | uninstall [--purge] | run [-D] | service"
    );
    ExitCode::from(2)
}

/// Build the agent and its pipe; mitigations first. In the restricted
/// child, the TPM is the broker's.
fn start(o: &Opts, dev: bool) -> Result<(Arc<Agent>, pipe::PipeServer), String> {
    // Locked buffers may need a bigger working set; without the privilege
    // they fail closed later, so this only warns.
    if let Err(e) = mitigate::enable_working_set_privilege() {
        eprintln!("vault-agent: WARNING: SeIncreaseWorkingSetPrivilege: {e}");
    }
    harden(dev)?;
    let ident = Identity::load(&o.dir).map_err(|e| e.to_string())?;
    let agent = Agent::new(server(o)?, ident).map_err(|e| e.to_string())?;
    let name = o.sock.to_str().ok_or("pipe name is not UTF-8")?;
    let server = local::bind_pipe(name, &o.group).map_err(|e| e.to_string())?;
    let sup = agent.clone();
    std::thread::Builder::new()
        .name("vault-supervisor".into())
        .spawn(move || sup.supervise())
        .map_err(|e| e.to_string())?;
    Ok((agent, server))
}

fn harden(dev: bool) -> Result<(), String> {
    match mitigate::harden() {
        Ok(()) => Ok(()),
        Err(e) if dev => {
            eprintln!("vault-agent: WARNING: {e}; continuing (-D)");
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// `child`: the agent proper, under the broker's write-restricted token;
/// standard input and output are the broker (N66).
fn run_child(o: &Opts, dev: bool) -> Result<(), String> {
    use std::os::windows::io::AsHandle;
    let own = |h: std::os::windows::io::BorrowedHandle<'_>| {
        h.try_clone_to_owned()
            .map(std::fs::File::from)
            .map_err(|e| e.to_string())
    };
    // Fail closed: this process must be the restricted one.
    match restricted::is_restricted() {
        Ok(true) => {}
        Ok(false) if dev => eprintln!("vault-agent: WARNING: child token not restricted (-D)"),
        Ok(false) => return Err("child: the token is not restricted; refusing to serve".into()),
        Err(e) => return Err(format!("child: reading the token: {e}")),
    }
    let from_broker = own(std::io::stdin().as_handle())?;
    let to_broker = own(std::io::stdout().as_handle())?;
    broker::use_broker(broker::Client::new(from_broker, to_broker));
    let (agent, server) = start(o, dev)?;
    eprintln!(
        "vault-agent: serving {} (restricted, TPM through the broker)",
        o.sock.display()
    );
    local::serve_pipe(server, &agent);
    Err("the pipe server stopped".into())
}

/// The broker (N66): load the TPM keys, start the agent proper as a
/// write-restricted child, then answer its TPM requests until it exits.
/// `on_start` gets the child, so a service stop can end it.
fn run_broker(
    o: &Opts,
    dev: bool,
    on_start: impl FnOnce(Arc<restricted::Process>),
) -> Result<(), String> {
    let mut tpm = broker::open_keys(&o.dir).map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut args = conn_args(o)?;
    args.push("child".into());
    if dev {
        args.push("-D".into());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let child = restricted::spawn(&exe, &refs).map_err(|e| format!("starting the agent: {e}"))?;
    // After the spawn: the mitigations forbid child processes.
    harden(dev)?;
    let (to_child, from_child, proc_) = child.split();
    let proc_ = Arc::new(proc_);
    on_start(proc_.clone());
    let served = broker::serve(&mut tpm, &vaultd::tpm_attest::PCRS, from_child, to_child);
    // Whatever ended it, the child goes too.
    proc_.kill();
    let code = proc_.wait().map_err(|e| e.to_string())?;
    match served {
        Ok(()) => Err(format!("the agent exited (code {code})")),
        Err(e) => Err(format!(
            "the agent broke the broker protocol ({e}); stopped it"
        )),
    }
}

fn run_console(o: &Opts, dev: bool) -> Result<(), String> {
    run_broker(o, dev, |_| eprintln!("vault-agent: broker running"))
}

fn run_service(o: Opts) -> Result<(), String> {
    let slot: Arc<OnceLock<Arc<restricted::Process>>> = Arc::new(OnceLock::new());
    let stop_slot = slot.clone();
    service::dispatch(
        move || {
            run_broker(&o, false, |p| {
                let _ = slot.set(p);
            })
        },
        move || {
            if let Some(p) = stop_slot.get() {
                p.kill();
            }
        },
    )
    .map_err(|e| format!("not started by the Service Control Manager: {e}"))
}

/// The connection options, as arguments (for the child and the service).
fn conn_args(o: &Opts) -> Result<Vec<String>, String> {
    let dir = o.dir.to_str().ok_or("state directory is not UTF-8")?;
    let sock = o.sock.to_str().ok_or("pipe name is not UTF-8")?;
    let mut out = Vec::new();
    for (flag, val) in [
        ("-H", o.addr.as_str()),
        ("-N", &o.name),
        ("-c", &o.ca),
        ("-d", dir),
        ("-s", sock),
        ("-g", &o.group),
    ] {
        if !val.is_empty() {
            out.push(flag.to_owned());
            out.push(val.to_owned());
        }
    }
    Ok(out)
}

/// The options the service will run with, as one command-line tail.
fn service_args(o: &Opts) -> Result<String, String> {
    let args = conn_args(o)?;
    let mut out = Vec::new();
    for pair in args.chunks(2) {
        let [flag, val] = pair else { continue };
        // A trailing backslash would escape the closing quote.
        if val.contains('"') || val.ends_with('\\') {
            return Err(format!(
                "{flag}: quotes and a trailing backslash are not allowed"
            ));
        }
        out.push(format!("{flag} \"{val}\""));
    }
    Ok(out.join(" "))
}

fn install(o: &Opts) -> Result<(), String> {
    if o.addr.is_empty() || o.name.is_empty() || o.ca.is_empty() {
        return Err("install needs -H, -N and -c (the service has no environment)".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    service::install(&exe, &service_args(o)?).map_err(|e| e.to_string())?;
    println!(
        "installed {}; start it with: sc start {}",
        service::SERVICE_NAME,
        service::SERVICE_NAME
    );
    Ok(())
}

/// `uninstall --purge`: remove the service if it is there, then delete the
/// agent's keys from the Platform Crypto Provider and its state directory.
/// If the keys can't be opened, the directory stays, so the purge can be
/// run again (deleting it would leave the keys in the TPM, unnamed).
fn purge(o: &Opts) -> Result<(), String> {
    /// `ERROR_SERVICE_DOES_NOT_EXIST`.
    const NOT_INSTALLED: i32 = 1060;
    match service::uninstall() {
        Ok(()) => println!("removed the service {}", service::SERVICE_NAME),
        Err(e) if e.raw_os_error() == Some(NOT_INSTALLED) => {}
        Err(e) => return Err(format!("uninstall: {e}")),
    }
    if !o.dir.exists() {
        println!("no state in {}: nothing else to delete", o.dir.display());
        return Ok(());
    }
    if o.dir.join("tpm.blobs").exists() {
        let mut pcp = broker::open_keys(&o.dir)
            .map_err(|e| format!("keys not deleted ({e}); {} kept", o.dir.display()))?;
        pcp.delete_keys();
        println!("deleted the agent's keys from the Platform Crypto Provider");
    }
    std::fs::remove_dir_all(&o.dir).map_err(|e| format!("{}: {e}", o.dir.display()))?;
    println!(
        "deleted {}; revoke this host on the vault too (vaultctl revoke ID)",
        o.dir.display()
    );
    Ok(())
}

pub(crate) fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = std::env::var("ProgramData").map_or_else(
        |_| r"C:\ProgramData\OpenVault\agent".to_owned(),
        |p| format!(r"{p}\OpenVault\agent"),
    );
    let (mut o, rest) = Opts::parse(&args, &dir, pipe::DEFAULT_PIPE, pipe::DEFAULT_CLIENTS_GROUP);
    // Keys live in the Platform Crypto Provider only (spec: Windows
    // identity key in the PCP). No software keys on Windows: they'd be
    // files an administrator's every process could read.
    match o.tcti.as_deref() {
        None | Some("pcp") => o.tcti = Some("pcp".to_owned()),
        Some(other) => {
            eprintln!(
                "vault-agent: -t {other}: only the Platform Crypto Provider (pcp) on Windows"
            );
            return ExitCode::from(2);
        }
    }
    let res = match rest.as_slice() {
        [cmd, id] if cmd == "enroll" => enroll(&o, id),
        [cmd] if cmd == "install" => install(&o),
        [cmd] if cmd == "uninstall" => service::uninstall().map_err(|e| e.to_string()),
        [cmd, p] if cmd == "uninstall" && p == "--purge" => purge(&o),
        [cmd] if cmd == "run" => run_console(&o, false),
        [cmd, d] if cmd == "run" && d == "-D" => run_console(&o, true),
        [cmd] if cmd == "service" => run_service(o),
        [cmd] if cmd == "child" => run_child(&o, false),
        [cmd, d] if cmd == "child" && d == "-D" => run_child(&o, true),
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
