//! vault-agent's entry point. The program is in `unix_main.rs`; on Windows
//! the service entry point arrives with docs/m5-plan.md step 5.

use std::process::ExitCode;

#[cfg(unix)]
mod unix_main;

#[cfg(unix)]
fn main() -> ExitCode {
    unix_main::main()
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("vault-agent: the Windows service is not built yet (docs/m5-plan.md)");
    ExitCode::from(2)
}
