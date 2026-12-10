//! `vault-fake-agent SOCKET CASES`: serve the shared test cases on SOCKET
//! until killed. Test tool only (docs/m4-plan.md step 1).
#![forbid(unsafe_code)]

#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::process::ExitCode;

/// Windows: serve on a named pipe made by the agent's own code, for the
/// members of `$OPENVAULT_CLIENTS_GROUP` (default `vault-clients`; the
/// Windows runs use `BUILTIN\Users`). Clients check the pipe's owner, so
/// they set `OPENVAULT_AGENT_ACCOUNT` to the account running this.
#[cfg(windows)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, pipe, cases] = args.as_slice() else {
        eprintln!("usage: vault-fake-agent PIPE CASES");
        return ExitCode::from(2);
    };
    let cases = match load(cases) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vault-fake-agent: {e}");
            return ExitCode::FAILURE;
        }
    };
    let group = std::env::var("OPENVAULT_CLIENTS_GROUP")
        .unwrap_or_else(|_| platform_win::pipe::DEFAULT_CLIENTS_GROUP.to_owned());
    let mut server = match platform_win::pipe::PipeServer::bind(pipe, &group) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("vault-fake-agent: {pipe}: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("ready {pipe} ({} cases)", cases.len());
    let table = std::sync::Arc::new(fake_agent::table(&cases));
    while let Ok(conn) = server.accept() {
        let table = table.clone();
        std::thread::spawn(move || {
            let _ = fake_agent::serve_conn(conn, &table);
        });
    }
    ExitCode::FAILURE
}

#[cfg(not(any(unix, windows)))]
fn main() -> ExitCode {
    eprintln!("vault-fake-agent: no local transport on this system");
    ExitCode::from(2)
}

fn load(path: &str) -> Result<Vec<fake_agent::Case>, String> {
    std::fs::read_to_string(path)
        .map_err(|e| format!("{path}: {e}"))
        .and_then(|t| fake_agent::parse(&t))
}

#[cfg(unix)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, sock, cases] = args.as_slice() else {
        eprintln!("usage: vault-fake-agent SOCKET CASES");
        return ExitCode::from(2);
    };
    let cases = match load(cases) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vault-fake-agent: {e}");
            return ExitCode::FAILURE;
        }
    };
    let _ = std::fs::remove_file(sock);
    let listener = match UnixListener::bind(sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("vault-fake-agent: {sock}: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("ready {sock} ({} cases)", cases.len());
    fake_agent::serve(&listener, &cases);
    ExitCode::FAILURE
}
