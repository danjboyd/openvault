//! `vault-collect`'s entry point; the program is in `collect_main.rs`.

use std::process::ExitCode;

#[cfg(unix)]
mod collect_main;

#[cfg(unix)]
fn main() -> ExitCode {
    collect_main::main()
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("vault-collect: runs on OpenBSD and Linux only");
    ExitCode::from(2)
}
