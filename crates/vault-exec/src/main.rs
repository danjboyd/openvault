//! vault-exec: start a program with secrets from the local vault-agent in
//! its environment, for programs that read a credential from a variable
//! (`CLAUDE_CODE_OAUTH_TOKEN`, `GH_TOKEN`) and can't link a client library.
//!
//! ```text
//! vault-exec -e VAR=NAME [-e VAR=NAME ...] [--] COMMAND [ARG ...]
//! vault-exec --check NAME [NAME ...]
//! ```
//!
//! - Every secret is fetched before the program starts; any failure stops
//!   it with the vault's code as the exit status (2 denied, 3 not found,
//!   4 sealed, 5 revoked, 6 unavailable, 7 internal; 1 for anything else,
//!   125 for bad usage) and nothing is started.
//! - A value must be UTF-8 without NUL, as an environment variable must; one
//!   trailing line break (`vaultctl put` from a terminal keeps it) is dropped.
//! - Nothing secret is printed. `--check` fetches each name, discards it and
//!   prints nothing on success: a check is a real read (audited by the vault
//!   unless the agent served it from its cache).
//! - On Unix the program replaces vault-exec (exec), so the agent sees
//!   vault-exec as the caller and the program keeps vault-exec's process.
//!   On Windows it runs as a child and vault-exec exits with its status.
//! - The copy in the environment can't be wiped: it lives as long as the
//!   program does, like any variable. vault-exec wipes its own copies.

use std::ffi::OsString;
use std::process::{Command, ExitCode};
use zeroize::Zeroizing;

const USAGE: &str = "usage: vault-exec -e VAR=NAME [-e VAR=NAME ...] [--] COMMAND [ARG ...]
       vault-exec --check NAME [NAME ...]";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Check(Vec<String>),
    Exec {
        vars: Vec<(String, String)>,
        argv: Vec<OsString>,
    },
}

fn parse(args: Vec<OsString>) -> Result<Plan, String> {
    let mut it = args.into_iter();
    let mut vars = Vec::new();
    let utf8 = |a: OsString| {
        a.into_string()
            .map_err(|_| "arguments must be UTF-8".to_owned())
    };
    match it.next() {
        None => return Err(USAGE.to_owned()),
        Some(a) if a == "--check" => {
            let names = it.map(utf8).collect::<Result<Vec<_>, _>>()?;
            if names.is_empty() {
                return Err(USAGE.to_owned());
            }
            return Ok(Plan::Check(names));
        }
        Some(first) => {
            let mut next = Some(first);
            while let Some(a) = next.take() {
                if a == "-e" {
                    let spec = utf8(it.next().ok_or("-e needs VAR=NAME")?)?;
                    let (var, name) = spec.split_once('=').ok_or("-e needs VAR=NAME")?;
                    if var.is_empty()
                        || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        || var.starts_with(|c: char| c.is_ascii_digit())
                    {
                        return Err(format!("bad variable name: {var}"));
                    }
                    vars.push((var.to_owned(), name.to_owned()));
                    next = it.next();
                } else if a == "--" {
                    break;
                } else {
                    // The command itself.
                    let mut command = vec![a];
                    command.extend(it);
                    return finish(vars, command);
                }
            }
        }
    }
    finish(vars, it.collect())
}

fn finish(vars: Vec<(String, String)>, argv: Vec<OsString>) -> Result<Plan, String> {
    if vars.is_empty() || argv.is_empty() {
        return Err(USAGE.to_owned());
    }
    Ok(Plan::Exec { vars, argv })
}

/// The exit status for a failed fetch: the vault's code where there is one.
fn status(e: &vault_client::Error) -> u8 {
    match e {
        vault_client::Error::Refused(c) => u8::try_from(*c)
            .ok()
            .filter(|c| (2..=7).contains(c))
            .unwrap_or(1),
        _ => 1,
    }
}

/// Fetch one secret as an environment value.
fn value(name: &str) -> Result<Zeroizing<String>, (u8, String)> {
    let s = vault_client::fetch(name).map_err(|e| (status(&e), format!("{name}: {e}")))?;
    let v = s.expose(|b| {
        let b = b.strip_suffix(b"\n").unwrap_or(b);
        let b = b.strip_suffix(b"\r").unwrap_or(b);
        if b.contains(&0) {
            return Err("contains a NUL byte");
        }
        std::str::from_utf8(b)
            .map(|t| Zeroizing::new(t.to_owned()))
            .map_err(|_| "is not UTF-8")
    });
    v.map_err(|why| {
        (
            1,
            format!("{name}: the value {why}, so it can't be an environment variable"),
        )
    })
}

fn check(names: &[String]) -> ExitCode {
    for n in names {
        if let Err(e) = vault_client::fetch(n) {
            eprintln!("vault-exec: {n}: {e}");
            return ExitCode::from(status(&e));
        }
    }
    ExitCode::SUCCESS
}

fn run(vars: &[(String, String)], argv: &[OsString]) -> ExitCode {
    let Some((prog, rest)) = argv.split_first() else {
        return ExitCode::from(125);
    };
    let mut cmd = Command::new(prog);
    cmd.args(rest);
    let mut held = Vec::new();
    for (var, name) in vars {
        match value(name) {
            Ok(v) => {
                cmd.env(var, v.as_str());
                held.push(v);
            }
            Err((code, msg)) => {
                eprintln!("vault-exec: {msg}");
                return ExitCode::from(code);
            }
        }
    }
    drop(held);
    start(cmd, prog)
}

#[cfg(unix)]
fn start(mut cmd: Command, prog: &OsString) -> ExitCode {
    use std::os::unix::process::CommandExt;
    let e = cmd.exec();
    eprintln!("vault-exec: {}: {e}", prog.to_string_lossy());
    ExitCode::from(if e.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

#[cfg(not(unix))]
fn start(mut cmd: Command, prog: &OsString) -> ExitCode {
    match cmd.status() {
        Ok(s) => s
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from),
        Err(e) => {
            eprintln!("vault-exec: {}: {e}", prog.to_string_lossy());
            ExitCode::from(if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            })
        }
    }
}

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1).collect()) {
        Ok(Plan::Check(names)) => check(&names),
        Ok(Plan::Exec { vars, argv }) => run(&vars, &argv),
        Err(e) => {
            eprintln!("vault-exec: {e}");
            ExitCode::from(125)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Plan, parse};
    use std::ffi::OsString;

    fn p(a: &[&str]) -> Result<Plan, String> {
        parse(a.iter().map(OsString::from).collect())
    }

    #[test]
    fn exec_forms() {
        let want = Plan::Exec {
            vars: vec![("T".into(), "ai/x".into()), ("G".into(), "ai/y".into())],
            argv: vec!["claude".into(), "-p".into()],
        };
        assert_eq!(
            p(&["-e", "T=ai/x", "-e", "G=ai/y", "claude", "-p"]),
            Ok(want)
        );
        let want = Plan::Exec {
            vars: vec![("T".into(), "a".into())],
            argv: vec!["-e".into()],
        };
        assert_eq!(p(&["-e", "T=a", "--", "-e"]), Ok(want));
    }

    #[test]
    fn check_form() {
        assert_eq!(
            p(&["--check", "a", "b"]),
            Ok(Plan::Check(vec!["a".into(), "b".into()]))
        );
        assert!(p(&["--check"]).is_err());
    }

    #[test]
    fn refused() {
        for bad in [
            &[][..],
            &["claude"],
            &["-e", "T=a"],
            &["-e", "T"],
            &["-e", "1T=a", "x"],
            &["-e", "A-B=a", "x"],
            &["-e", "=a", "x"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }
}
