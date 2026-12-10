//! The Rust runner of the shared client suite: every case in
//! `tests/shared/cases.txt`, through `vault_client`, against the real
//! `vault-fake-agent` binary. The other languages run the same file.
#![allow(clippy::unwrap_used, reason = "test helpers")]

use fake_agent::Expect;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use vault_client::{Client, Error};

struct Agent {
    child: Child,
    sock: PathBuf,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// Connect to the test agent. On Windows the pipe is owned by the account
/// running the tests, not the agent's service account.
fn connect(sock: &Path) -> Result<Client, Error> {
    #[cfg(windows)]
    {
        let me = format!(
            "{}\\{}",
            // A local account; ssh sessions set USERDOMAIN to WORKGROUP.
            std::env::var("COMPUTERNAME").unwrap(),
            std::env::var("USERNAME").unwrap()
        );
        Client::connect_owned_by(sock, &me)
    }
    #[cfg(not(windows))]
    Client::connect(sock)
}

fn cases_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/shared/cases.txt")
}

fn start() -> Agent {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    #[cfg(unix)]
    let sock = std::env::temp_dir().join(format!("ov-fake-{}-{n}.sock", std::process::id()));
    #[cfg(windows)]
    let sock = PathBuf::from(format!(r"\\.\pipe\ov-fake-{}-{n}", std::process::id()));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vault-fake-agent"));
    cmd.arg(&sock).arg(cases_path()).stdout(Stdio::piped());
    // Windows: clients are the machine's users (a local group that
    // always exists), not the service's vault-clients group.
    #[cfg(windows)]
    cmd.env("OPENVAULT_CLIENTS_GROUP", r"BUILTIN\Users");
    let mut child = cmd.spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.starts_with("ready "), "fake agent said: {line:?}");
    Agent { child, sock }
}

#[test]
fn shared_cases() {
    let agent = start();
    let cases = fake_agent::parse(&std::fs::read_to_string(cases_path()).unwrap()).unwrap();
    assert!(cases.len() >= 20, "cases file looks short");
    let mut failures = Vec::new();
    for c in &cases {
        // A fresh connection per case: after an error the client must
        // reconnect (its documented contract).
        let got = connect(&agent.sock).and_then(|cl| cl.fetch(&c.name));
        let ok = match (&c.expect, &got) {
            (Expect::Ok(want), Ok(s)) => {
                let dbg = format!("{s:?}");
                s.len() == want.len()
                    && s.expose(|b| b == want.as_slice())
                    && !dbg.contains("hunter")
                    && dbg.contains("redacted")
            }
            (Expect::OkInverted(inv), Ok(s)) => {
                s.len() == inv.len() && s.expose(|b| b.iter().zip(inv).all(|(x, y)| *x == !*y))
            }
            (Expect::Refused(want), Err(Error::Refused(code))) => want == code,
            (Expect::Error(k), Err(e)) => matches!(
                (k.as_str(), e),
                ("bad-name", Error::BadName)
                    | ("agent", Error::Agent(_))
                    | ("protocol", Error::Protocol)
            ),
            _ => false,
        };
        if !ok {
            failures.push(format!("{:?}: want {:?}, got {:?}", c.name, c.expect, got));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// One connection serves many fetches, from several threads in turn.
#[test]
fn one_client_many_threads() {
    let agent = start();
    let cl = connect(&agent.sock).unwrap();
    std::thread::scope(|sc| {
        for _ in 0..4 {
            sc.spawn(|| {
                for _ in 0..50 {
                    let s = cl.fetch("app/simple").unwrap();
                    assert!(s.expose(|b| b == b"hunter2"));
                    assert_eq!(cl.fetch("app/denied").unwrap_err(), Error::Refused(2));
                }
            });
        }
    });
    cl.ping().unwrap();
}
