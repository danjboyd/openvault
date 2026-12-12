//! Each case runs in a fresh copy of this test binary (the filter can't be
//! removed once installed), restricts itself, and makes one call. A call
//! no promise allows must kill the process with `SIGSYS`.

use super::*;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Command, ExitStatus, Stdio};

const CASE: &str = "OPENVAULT_SANDBOX_CASE";
const DIR: &str = "OPENVAULT_SANDBOX_DIR";

fn run(case: &str, dir: Option<&std::path::Path>) -> ExitStatus {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args([
        "--exact",
        "linux::tests::child",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(CASE, case)
    .stdout(Stdio::null());
    if let Some(d) = dir {
        c.env(DIR, d);
    }
    c.status().unwrap()
}

fn killed(s: ExitStatus) -> bool {
    s.signal() == Some(libc::SIGSYS)
}

fn ok(s: ExitStatus) -> bool {
    s.code() == Some(0)
}

/// Not a test of its own: the body of each re-executed case.
#[test]
fn child() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    crate::disable_core_dumps().unwrap();
    std::process::exit(run_case(&case));
}

fn eacces(r: std::io::Result<std::fs::File>) -> bool {
    r.err().and_then(|e| e.raw_os_error()) == Some(libc::EACCES)
}

#[allow(clippy::too_many_lines, reason = "one arm per case")]
fn run_case(case: &str) -> i32 {
    match case {
        "stdio-ok" => {
            pledge("stdio").unwrap();
            let t = std::thread::spawn(|| 2 + 2);
            let mut b = [0u8; 8];
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), 8, 0) };
            eprintln!("still here");
            i32::from(t.join().unwrap() != 4 || n != 8)
        }
        "stdio-socket" => {
            pledge("stdio").unwrap();
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            9
        }
        "stdio-fork" => {
            pledge("stdio").unwrap();
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            unsafe { libc::fork() };
            9
        }
        "stdio-exec-map" => {
            pledge("stdio").unwrap();
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            9
        }
        "stdio-open" => {
            pledge("stdio").unwrap();
            i32::from(!eacces(std::fs::File::open("/etc/hostname")))
        }
        "rpath-write" => {
            pledge("stdio rpath").unwrap();
            if std::fs::File::open("/etc/hostname").is_err() {
                return 2;
            }
            i32::from(!eacces(
                std::fs::OpenOptions::new().write(true).open("/dev/null"),
            ))
        }
        "inet-unix" => {
            pledge("stdio inet").unwrap();
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            if unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) } < 0 {
                return 2;
            }
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            9
        }
        "inet-raw" => {
            pledge("stdio inet").unwrap();
            // TCP and UDP, with the flags std uses, pass...
            for kind in [
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            ] {
                // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
                if unsafe { libc::socket(libc::AF_INET, kind, 0) } < 0 {
                    return 2;
                }
            }
            // ... a raw socket does not (it would fail anyway without
            // CAP_NET_RAW; the filter must kill before that).
            // SAFETY: as above.
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
            9
        }
        "getpw-dns" => {
            pledge("stdio inet dns unix getpw").unwrap();
            // Reads the passwd file, may ask the kernel for addresses, but
            // can't write.
            let read = std::fs::read("/etc/passwd").is_ok();
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            let nl = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, 0) };
            let wrote = eacces(std::fs::OpenOptions::new().write(true).open("/dev/null"));
            if !read || nl < 0 || !wrote {
                return 2;
            }
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            9
        }
        "unveil" => {
            let dir = std::env::var(DIR).unwrap();
            unveil(&dir, "rwc").unwrap();
            unveil_lock().unwrap();
            pledge("stdio rpath wpath cpath").unwrap();
            let inside = std::fs::write(format!("{dir}/f"), b"x").is_ok()
                && std::fs::rename(format!("{dir}/f"), format!("{dir}/g")).is_ok();
            i32::from(!inside || !eacces(std::fs::File::open("/etc/hostname")))
        }
        "parent" => {
            pledge_parent(
                "stdio rpath proc exec",
                "stdio rpath wpath cpath flock inet",
            )
            .unwrap();
            // Children start (the loader runs under this filter) ...
            let st = Command::new("/bin/sh").args(["-c", "exit 7"]).status();
            if st.map(|s| s.code()).ok().flatten() != Some(7) {
                return 2;
            }
            // ... but the parent can't trace one.
            // SAFETY: a plain syscall with valid arguments; the test is whether the filter lets it through.
            unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            9
        }
        _ => 3,
    }
}

#[test]
fn stdio_allows_threads_randomness_and_output() {
    assert!(ok(run("stdio-ok", None)));
}

#[test]
fn stdio_kills_sockets_processes_and_executable_memory() {
    for case in ["stdio-socket", "stdio-fork", "stdio-exec-map"] {
        assert!(killed(run(case, None)), "{case}");
    }
}

#[test]
fn paths_without_a_promise_fail_quietly() {
    assert!(ok(run("stdio-open", None)));
}

#[test]
fn rpath_reads_but_does_not_write() {
    assert!(ok(run("rpath-write", None)));
}

#[test]
fn inet_is_not_unix() {
    assert!(killed(run("inet-unix", None)));
}

#[test]
fn inet_is_tcp_and_udp_only() {
    assert!(killed(run("inet-raw", None)));
}

#[test]
fn the_agents_promises_read_names_but_cannot_write_or_trace() {
    assert!(killed(run("getpw-dns", None)));
}

#[test]
fn unveil_confines_files_to_the_directory() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let dir = std::env::temp_dir().join(format!("ov-sbx-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let st = run("unveil", Some(&dir));
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(ok(st), "{st:?}");
}

#[test]
fn a_parent_can_start_children_but_not_trace_them() {
    assert!(killed(run("parent", None)));
}

#[test]
fn unknown_promises_and_parents_without_exec_are_refused() {
    assert_eq!(rules_for(&["stdio", "tty"]).err(), Some(Error::Pledge));
    assert_eq!(rules_for(&["inet"]).err(), Some(Error::Pledge));
    assert_eq!(pledge_parent("stdio", "stdio inet"), Err(Error::Pledge));
}

#[test]
fn filters_fit() {
    let all = [
        "stdio", "rpath", "wpath", "cpath", "flock", "inet", "unix", "proc", "exec",
    ];
    let f = compile(&rules_for(&all).unwrap()).unwrap();
    assert!(f.len() < 1024, "{}", f.len());
}
