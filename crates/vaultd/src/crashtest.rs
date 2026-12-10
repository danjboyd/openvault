//! Crash tests (docs/m1-plan.md step 7): kill the process with `abort()` at
//! every write-path step, reopen, and check the vault is consistent: the
//! interrupted write is either fully committed or gone, nothing earlier is
//! lost, and the next write succeeds.
//!
//! The parent test re-runs this test binary as a child (the ignored `child`
//! test) with `OPENVAULT_FAILPOINT` set; the child crashes mid-write.
//!
//! Every run has a standby (M6 piece 3), its store in the same process:
//! after the crash both are reopened, the next write must succeed, and
//! the standby must then hold exactly the primary's root.

use crate::service::{self, SealedVault, Vault};
use proto::SecretName;
use std::path::{Path, PathBuf};
use std::process::Command;

const CHILD_DIR: &str = "OPENVAULT_CRASH_DIR";

fn name() -> SecretName {
    SecretName::new("crash/test").unwrap()
}

/// The standby's store, linked in-process.
#[derive(Debug)]
struct StoreLink(crate::store::Store);

impl crate::replica::Link for StoreLink {
    fn call(
        &mut self,
        req: &proto::vault::VaultMsg,
    ) -> Result<proto::vault::VaultMsg, crate::replica::LinkDown> {
        Ok(crate::replica::apply(&mut self.0, req).0)
    }
}

fn standby(dir: &Path, v: &Vault) -> crate::store::Store {
    crate::store::Store::open(&dir.join("standby"), v.root_public()).unwrap()
}

fn unseal(dir: &Path) -> Vault {
    let shares = std::fs::read(dir.join("shares")).unwrap();
    let mut s = SealedVault::open(&dir.join("data")).unwrap();
    for share in shares.chunks(crypto::shamir::SHARE_LEN).take(2) {
        s.submit(share).unwrap();
    }
    let mut v = s.unseal().map_err(|b| b.1).unwrap();
    let sb = standby(dir, &v);
    v.set_link(Box::new(StoreLink(sb)));
    v
}

/// Runs only as the crashing child.
#[test]
#[ignore = "run by crash_at_every_write_step as a child process"]
fn child() {
    let Ok(dir) = std::env::var(CHILD_DIR) else {
        return;
    };
    let mut v = unseal(Path::new(&dir));
    let _ = v.put(&name(), b"two", [0; 32], 3);
    let _ = v.compact();
    // Reaching here means the failpoint never fired.
    std::process::exit(42);
}

fn setup() -> PathBuf {
    let r: [u8; 8] = crypto::rng::array();
    let dir = std::env::temp_dir().join(format!("ov-crash-{}", u64::from_be_bytes(r)));
    std::fs::create_dir_all(&dir).unwrap();
    let (shares, mut v) =
        service::initialise(&dir.join("data"), 2, 3, 1, &["vault.test".to_string()]).unwrap();
    // The standby is a copy of the initialised directory.
    std::fs::create_dir_all(dir.join("standby")).unwrap();
    for e in std::fs::read_dir(dir.join("data")).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), dir.join("standby").join(e.file_name())).unwrap();
        }
    }
    let sb = standby(&dir, &v);
    v.set_link(Box::new(StoreLink(sb)));
    v.put(&name(), b"one", [0; 32], 2).unwrap();
    let all: Vec<u8> = shares.iter().flat_map(|s| s.as_slice().to_vec()).collect();
    std::fs::write(dir.join("shares"), all).unwrap();
    dir
}

#[test]
fn crash_at_every_write_step() {
    // (failpoint, is the interrupted write committed afterwards?)
    let points = [
        ("log.torn", false),
        ("log.before_sync", false),
        ("write.after_append", false),
        ("write.after_readback", false),
        ("write.after_standby", false),
        ("write.after_sign", false),
        ("replace.root.before_rename", false),
        ("write.after_commit", true),
        ("replace.snapshot.before_rename", true),
        ("replace.log.before_rename", true),
    ];
    let exe = std::env::current_exe().unwrap();
    for (point, committed) in points {
        let dir = setup();
        let status = Command::new(&exe)
            .args([
                "crashtest::child",
                "--exact",
                "--ignored",
                "--test-threads=1",
                "-q",
            ])
            .env(CHILD_DIR, &dir)
            .env("OPENVAULT_FAILPOINT", point)
            .status()
            .unwrap();
        assert!(
            !status.success() && status.code() != Some(42),
            "{point}: child did not crash ({status})"
        );

        let mut v = unseal(&dir);
        let got = v.get(&name(), None).unwrap();
        let (want_ver, want_val): (u64, &[u8]) = if committed { (2, b"two") } else { (1, b"one") };
        assert_eq!(
            (got.version, got.value.as_slice()),
            (want_ver, want_val),
            "{point}"
        );
        assert_eq!(
            v.get(&name(), Some(1)).unwrap().value.as_slice(),
            b"one",
            "{point}"
        );
        // The vault keeps working: the next write takes the next version.
        let next = v.put(&name(), b"after", [0; 32], 4).unwrap();
        assert_eq!(next, want_ver + 1, "{point}");
        drop(v);
        let mut v = unseal(&dir);
        assert_eq!(
            v.get(&name(), None).unwrap().value.as_slice(),
            b"after",
            "{point}"
        );
        // The standby holds exactly what the primary does.
        let ours = v.root().unwrap();
        let theirs = standby(&dir, &v);
        drop(v);
        assert_eq!(theirs.root().cloned(), ours, "{point}: standby root");
        assert_eq!(
            theirs.tree_size(),
            ours.map_or(0, |r| r.body.tree_size),
            "{point}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
