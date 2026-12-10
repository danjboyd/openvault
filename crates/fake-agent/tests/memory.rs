//! M4 step 2 for Rust: the memory scan and the fork test (spec M4 "memory
//! scan and fork tests pass"). Its own test binary, with one test, so no
//! other test's copies of secrets share the process, and the fork happens
//! with no sibling test threads running.
//!
//! The marker is `scan/marker` in `tests/shared/cases.txt`, stored inverted.
//! This process only ever holds the inverted form; the plain bytes exist
//! only in the library's locked buffer (and wherever a leak puts them).
// fork(2) and /proc: Unix only (Windows has neither).
#![cfg(unix)]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test: fork(2), and scanning our own memory"
)]

use std::io::{BufRead, BufReader};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// Count copies of the marker whose inverse is `inv` in this process's
/// readable memory (the Rust twin of tests/shared/scan.c).
#[cfg(target_os = "linux")]
fn scan(inv: &[u8]) -> usize {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mem = std::fs::File::open("/proc/self/mem").unwrap();
    let n = inv.len();
    let mut buf = vec![0u8; (1 << 20) + n];
    let mut found = 0;
    for line in maps.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(range), Some(perms)) = (f.first(), f.get(1)) else {
            continue;
        };
        let path = f.get(5).copied().unwrap_or("");
        if !perms.starts_with('r') || path.starts_with("[vvar") || path == "[vsyscall]" {
            continue;
        }
        let (lo, hi) = range.split_once('-').unwrap();
        let (lo, hi) = (
            u64::from_str_radix(lo, 16).unwrap(),
            u64::from_str_radix(hi, 16).unwrap(),
        );
        let mut at = lo;
        let mut carry = 0usize;
        while at < hi {
            let want = usize::try_from((hi - at).min(1 << 20)).unwrap();
            let Ok(got) = mem.read_at(&mut buf[carry..carry + want], at) else {
                break;
            };
            if got == 0 {
                break;
            }
            let len = carry + got;
            found += buf[..len]
                .windows(n)
                .filter(|w| w.iter().zip(inv).all(|(a, b)| !*a == *b))
                .count();
            carry = (n - 1).min(len);
            buf.copy_within(len - carry..len, 0);
            at += got as u64;
        }
    }
    buf.fill(0);
    // Keep the wipe: a dead store before the free could be optimised out,
    // leaving a marker copy in freed heap for the next scan to count.
    std::hint::black_box(&buf);
    found
}

fn inverted_marker(cases: &Path) -> Vec<u8> {
    let text = std::fs::read_to_string(cases).unwrap();
    let line = text
        .lines()
        .find(|l| l.starts_with("scan/marker\t"))
        .unwrap();
    let hex = line.split_whitespace().nth(2).unwrap();
    fake_agent::from_hex(hex).unwrap()
}

fn child_ok(pid: libc::pid_t) -> bool {
    let mut status = 0;
    // SAFETY: waiting for our own child.
    let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    rc == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

/// C callback: records that it was called.
unsafe extern "C" fn mark(_p: *const u8, _len: usize, ctx: *mut core::ffi::c_void) {
    // SAFETY: ctx is a &mut bool, as passed by the test.
    unsafe { *ctx.cast::<bool>() = true };
}

#[test]
fn memory_scan_and_fork() {
    let cases = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/shared/cases.txt");
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "the scan needs /proc")
    )]
    let inv = inverted_marker(&cases);
    let sock = std::env::temp_dir().join(format!("ov-mem-{}.sock", std::process::id()));
    let mut agent = Command::new(env!("CARGO_BIN_EXE_vault-fake-agent"))
        .arg(&sock)
        .arg(&cases)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(agent.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.starts_with("ready "));
    // SAFETY: set before any other thread of this binary reads it (this is
    // its only test).
    unsafe { std::env::set_var(vault_client::SOCKET_ENV, &sock) };

    let client = vault_client::Client::connect(&sock).unwrap();

    // Memory scan (Linux: /proc).
    #[cfg(target_os = "linux")]
    {
        assert_eq!(scan(&inv), 0, "marker present before the fetch");
        let s = client.fetch("scan/marker").unwrap();
        let during = s.expose(|_| scan(&inv));
        assert!(during >= 1, "scanner can't see the locked buffer");
        drop(s);
        assert_eq!(scan(&inv), 0, "marker left in memory after release");

        // Control: the escape hatch leaves a copy the scan must find.
        let s = client.fetch("scan/marker").unwrap();
        let copy = s.expose_as_str_unsafe().unwrap();
        s.wipe();
        assert!(scan(&inv) >= 1, "scanner missed the unsafe copy");
        drop(copy);
    }

    // Fork, through the Rust core: the child's copy reads as zeros.
    let s = client.fetch("app/simple").unwrap();
    // SAFETY: the child reads memory and calls _exit only.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let zeros = s.expose(|b| b.iter().all(|x| *x == 0));
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(i32::from(!zeros)) };
    }
    assert!(child_ok(pid), "forked child saw the secret (Rust core)");
    assert!(s.expose(|b| b == b"hunter2"), "parent lost its copy");

    // Fork, through the C ABI: the child gets an error, never the bytes.
    let mut h: *mut vaultclient::VaultSecret = core::ptr::null_mut();
    // SAFETY: valid name, out pointer; no error buffer.
    let rc = unsafe {
        vaultclient::vault_fetch(c"app/simple".as_ptr(), &raw mut h, core::ptr::null_mut(), 0)
    };
    assert_eq!(rc, 0);
    // SAFETY: as above.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let mut called = false;
        // SAFETY: h is live in this process image too.
        let rc = unsafe { vaultclient::vault_with_bytes(h, Some(mark), (&raw mut called).cast()) };
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(i32::from(rc != -1 || called)) };
    }
    assert!(child_ok(pid), "forked child got the bytes (C ABI)");
    let mut called = false;
    // SAFETY: h is live.
    assert_eq!(
        unsafe { vaultclient::vault_with_bytes(h, Some(mark), (&raw mut called).cast()) },
        0
    );
    assert!(called);
    // SAFETY: freed once.
    unsafe { vaultclient::vault_secret_free(h) };

    let _ = agent.kill();
    let _ = agent.wait();
    let _ = std::fs::remove_file(&sock);
}
