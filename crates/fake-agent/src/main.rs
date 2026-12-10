//! `vault-fake-agent SOCKET CASES`: serve the shared test cases on SOCKET
//! until killed. Test tool only (docs/m4-plan.md step 1).
#![forbid(unsafe_code)]

#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::process::ExitCode;

/// Windows: the named-pipe server arrives with the agent's own
/// (docs/m5-plan.md step 3).
#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("vault-fake-agent: no named-pipe server yet");
    ExitCode::from(2)
}

#[cfg(unix)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, sock, cases] = args.as_slice() else {
        eprintln!("usage: vault-fake-agent SOCKET CASES");
        return ExitCode::from(2);
    };
    let cases = match std::fs::read_to_string(cases)
        .map_err(|e| format!("{cases}: {e}"))
        .and_then(|t| fake_agent::parse(&t))
    {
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
