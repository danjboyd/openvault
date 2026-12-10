//! Each process's restriction ([`confine`]) on Linux: a re-executed copy
//! of this test binary confines itself as that role and makes one call
//! the role doesn't need, and must be killed with `SIGSYS`
//! (docs/m3-plan.md step 9).

use super::confine;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Command, ExitStatus, Stdio};

const ROLE: &str = "OPENVAULT_CONFINE_ROLE";
const DIR: &str = "OPENVAULT_CONFINE_DIR";
const SIGSYS: i32 = 31;

fn as_role(role: &str, dir: &std::path::Path) -> ExitStatus {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "privsep::sandbox_tests::child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE, role)
        .env(DIR, dir)
        .stdout(Stdio::null())
        .status()
        .unwrap()
}

fn tmp() -> std::path::PathBuf {
    let r: [u8; 8] = crypto::rng::array();
    let d = std::env::temp_dir().join(format!("ov-confine-{}", u64::from_be_bytes(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Not a test of its own: the body of each re-executed role.
#[test]
fn child() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let dir = std::env::var(DIR).unwrap();
    sandbox::disable_core_dumps().unwrap();
    confine(&role, &dir).unwrap();
    // What the role may do still works ...
    let fine = match role.as_str() {
        "store" => {
            std::fs::write(format!("{dir}/f"), b"x").is_ok()
            // ... and Landlock keeps it in its directory.
            && std::fs::read("/etc/hostname").is_err()
        }
        "frontend" => std::fs::read("/etc/hostname").is_err(),
        _ => std::thread::spawn(|| 1).join().is_ok(),
    };
    if !fine {
        std::process::exit(2);
    }
    // ... and one call it never needs kills it: a socket (no process but
    // the frontend has network promises, and it only `inet`).
    let _ = std::os::unix::net::UnixDatagram::unbound();
    std::process::exit(9);
}

#[test]
fn every_process_is_killed_for_a_call_outside_its_promises() {
    let dir = tmp();
    for role in ["store", "keeper", "attest", "policy", "frontend", "parent"] {
        let st = as_role(role, &dir);
        assert_eq!(st.signal(), Some(SIGSYS), "{role}: {st:?}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
