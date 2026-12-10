//! vaultd's entry point. The program is in `unix_main.rs`: the vault runs
//! on OpenBSD (and Linux for development), never on Windows.

use std::process::ExitCode;

#[cfg(unix)]
mod unix_main;

#[cfg(unix)]
fn main() -> ExitCode {
    unix_main::main()
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("vaultd: runs on OpenBSD and Linux only");
    ExitCode::from(2)
}
