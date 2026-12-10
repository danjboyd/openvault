//! vault-agent's entry point: `unix_main.rs` on Unix, `win_main.rs` (the
//! service) on Windows; `cli.rs` holds what they share.

use std::process::ExitCode;

#[cfg(any(unix, windows))]
mod cli;
#[cfg(unix)]
mod unix_main;
#[cfg(windows)]
mod win_main;

#[cfg(unix)]
fn main() -> ExitCode {
    unix_main::main()
}

#[cfg(windows)]
fn main() -> ExitCode {
    win_main::main()
}

#[cfg(not(any(unix, windows)))]
fn main() -> ExitCode {
    eprintln!("vault-agent: unsupported system");
    ExitCode::from(2)
}
