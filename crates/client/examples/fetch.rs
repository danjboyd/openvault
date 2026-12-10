//! Fetch one secret through the local agent and print its version and
//! length, never the value: `fetch NAME`. Used by the host tests
//! (docs/m5-plan.md W4). The socket or pipe comes from
//! `$OPENVAULT_AGENT_SOCKET`, else the platform default.
#![allow(clippy::print_stdout, clippy::print_stderr, reason = "example")]

fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(name), None) = (args.next(), args.next()) else {
        eprintln!("usage: fetch NAME");
        return std::process::ExitCode::from(2);
    };
    match vault_client::fetch(&name) {
        Ok(s) => {
            println!("{name}: version {} ({} bytes)", s.version(), s.len());
            s.wipe();
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("fetch {name}: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
