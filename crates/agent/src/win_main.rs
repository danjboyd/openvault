//! vault-agent on Windows (docs/m5-service.md).
//!
//! ```text
//! vault-agent [conn] enroll ID          # code on stdin, as on Unix; -t pcp for the TPM
//! vault-agent [conn] install            # register the service with these options
//! vault-agent uninstall                 # stop and remove it (keys stay)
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
//! `run` and `service` turn on the process mitigations first; `-D` carries
//! on with a warning where that fails (development only).

use crate::cli::{Opts, enroll, server};
use openvault_agent::identity::Identity;
use openvault_agent::{Agent, local};
use platform_win::{mitigate, pipe, service};
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};

fn usage() -> ExitCode {
    eprintln!(
        "usage: vault-agent [-H addr] [-N name] [-c ca] [-d statedir] [-s pipe] [-g group] [-t pcp] enroll ID < CODE | install | uninstall | run [-D] | service"
    );
    ExitCode::from(2)
}

/// Build the agent and its pipe; mitigations first.
fn start(o: &Opts, dev: bool) -> Result<(Arc<Agent>, pipe::PipeServer), String> {
    // Locked buffers may need a bigger working set; without the privilege
    // they fail closed later, so this only warns.
    if let Err(e) = mitigate::enable_working_set_privilege() {
        eprintln!("vault-agent: WARNING: SeIncreaseWorkingSetPrivilege: {e}");
    }
    match mitigate::harden() {
        Ok(()) => {}
        Err(e) if dev => eprintln!("vault-agent: WARNING: {e}; continuing (-D)"),
        Err(e) => return Err(e.to_string()),
    }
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

fn run_console(o: &Opts, dev: bool) -> Result<(), String> {
    let (agent, server) = start(o, dev)?;
    eprintln!("vault-agent: serving {}", o.sock.display());
    local::serve_pipe(server, &agent);
    Ok(())
}

fn run_service(o: Opts) -> Result<(), String> {
    let slot: Arc<OnceLock<Arc<Agent>>> = Arc::new(OnceLock::new());
    let stop_slot = slot.clone();
    service::dispatch(
        move || {
            let (agent, server) = start(&o, false)?;
            let _ = slot.set(agent.clone());
            local::serve_pipe(server, &agent);
            Err("the pipe server stopped".into())
        },
        move || {
            if let Some(a) = stop_slot.get() {
                a.stop();
            }
        },
    )
    .map_err(|e| format!("not started by the Service Control Manager: {e}"))
}

/// The options the service will run with, as one command-line tail.
fn service_args(o: &Opts) -> Result<String, String> {
    let mut out = Vec::new();
    let dir = o.dir.to_str().ok_or("state directory is not UTF-8")?;
    let sock = o.sock.to_str().ok_or("pipe name is not UTF-8")?;
    for (flag, val) in [
        ("-H", o.addr.as_str()),
        ("-N", &o.name),
        ("-c", &o.ca),
        ("-d", dir),
        ("-s", sock),
        ("-g", &o.group),
    ] {
        if val.is_empty() {
            continue;
        }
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
        [cmd] if cmd == "run" => run_console(&o, false),
        [cmd, d] if cmd == "run" && d == "-D" => run_console(&o, true),
        [cmd] if cmd == "service" => run_service(o),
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
