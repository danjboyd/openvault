//! Process hardening for vaultd's processes (spec § Process separation,
//! § Platform rules).
//!
//! - [`harden`]: core dumps off (`RLIMIT_CORE = 0`, and on Linux
//!   `PR_SET_DUMPABLE = 0`) and all memory locked (`mlockall`). Every vaultd
//!   process calls it first.
//! - [`unveil`] / [`unveil_lock`] / [`pledge`]: OpenBSD's filesystem and
//!   syscall restriction. On other systems these return
//!   [`Error::Unsupported`] so callers decide explicitly; vaultd treats that
//!   as fatal on OpenBSD and as a logged warning elsewhere until the Linux
//!   seccomp and Landlock layers arrive (docs/m1-plan.md).
//!
//! Every function fails closed: an error means the restriction is not in
//! place, and the caller must not continue as if it were.
#![allow(
    unsafe_code,
    reason = "FFI to setrlimit, prctl, mlockall, pledge, unveil, SO_PEERCRED, getpwuid_r, dup2, fcntl"
)]

use core::fmt;

/// Hardening failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// `setrlimit(RLIMIT_CORE)` failed.
    CoreLimit,
    /// `prctl(PR_SET_DUMPABLE)` failed.
    Dumpable,
    /// `mlockall` failed (often `RLIMIT_MEMLOCK` for an unprivileged user).
    MemLock,
    /// `pledge` failed.
    Pledge,
    /// `unveil` failed.
    Unveil,
    /// A promise or path contained a NUL byte.
    BadArgument,
    /// Not available on this operating system.
    Unsupported,
    /// The kernel would not report a socket peer's credentials, or a user
    /// ID has no account name.
    PeerCred,
    /// Descriptor 3 is not open, or was already taken.
    NoFd3,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CoreLimit => "cannot disable core dumps",
            Self::Dumpable => "cannot clear the dumpable flag",
            Self::MemLock => "cannot lock memory",
            Self::Pledge => "pledge failed",
            Self::Unveil => "unveil failed",
            Self::BadArgument => "argument contains NUL",
            Self::Unsupported => "not supported on this system",
            Self::PeerCred => "cannot identify the socket peer",
            Self::NoFd3 => "descriptor 3 is not open or already taken",
        })
    }
}

impl std::error::Error for Error {}

/// Disable core dumps. Safe to call repeatedly.
///
/// # Errors
/// [`Error::CoreLimit`], [`Error::Dumpable`].
#[cfg(unix)]
pub fn disable_core_dumps() -> Result<(), Error> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `zero` is a valid, initialised rlimit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const zero) } != 0 {
        return Err(Error::CoreLimit);
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes one integer argument; the rest are unused.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(Error::Dumpable);
        }
    }
    Ok(())
}

/// Lock all current and future pages in memory.
///
/// # Errors
/// [`Error::MemLock`].
///
/// On Linux an unprivileged process under a finite `RLIMIT_MEMLOCK` is
/// refused up front: `mlockall` would succeed while the process is small,
/// and every later allocation past the limit (a thread stack, a buffer)
/// would then fail with `EAGAIN`. Root (`CAP_IPC_LOCK`) is not bound by the
/// limit; anyone else needs `LimitMEMLOCK=infinity`.
#[cfg(unix)]
pub fn lock_all_memory() -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `lim` is a valid rlimit the kernel writes into; geteuid
        // has no arguments.
        let (rc, euid) = unsafe {
            (
                libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut lim),
                libc::geteuid(),
            )
        };
        if rc != 0 || (euid != 0 && lim.rlim_cur != libc::RLIM_INFINITY) {
            return Err(Error::MemLock);
        }
    }
    // SAFETY: mlockall takes flags only and touches no Rust-managed memory.
    if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
        return Err(Error::MemLock);
    }
    Ok(())
}

/// [`disable_core_dumps`] then [`lock_all_memory`].
///
/// # Errors
/// The first failure.
#[cfg(unix)]
pub fn harden() -> Result<(), Error> {
    disable_core_dumps()?;
    lock_all_memory()
}

/// Restrict this process's view of the filesystem to `path` with
/// `permissions` (a combination of `r`, `w`, `x`, `c`). Call once per path,
/// then [`unveil_lock`].
///
/// # Errors
/// [`Error::Unveil`], [`Error::BadArgument`], [`Error::Unsupported`].
pub fn unveil(path: &str, permissions: &str) -> Result<(), Error> {
    #[cfg(target_os = "openbsd")]
    {
        let p = std::ffi::CString::new(path).map_err(|_| Error::BadArgument)?;
        let m = std::ffi::CString::new(permissions).map_err(|_| Error::BadArgument)?;
        // SAFETY: both pointers are valid NUL-terminated strings for the call.
        if unsafe { libc::unveil(p.as_ptr(), m.as_ptr()) } != 0 {
            return Err(Error::Unveil);
        }
        Ok(())
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        let _ = (path, permissions);
        Err(Error::Unsupported)
    }
}

/// Forbid further `unveil` calls.
///
/// # Errors
/// [`Error::Unveil`], [`Error::Unsupported`].
pub fn unveil_lock() -> Result<(), Error> {
    #[cfg(target_os = "openbsd")]
    {
        // SAFETY: two NULLs is the documented way to lock the unveil list.
        if unsafe { libc::unveil(core::ptr::null(), core::ptr::null()) } != 0 {
            return Err(Error::Unveil);
        }
        Ok(())
    }
    #[cfg(not(target_os = "openbsd"))]
    Err(Error::Unsupported)
}

/// Restrict this process to the system-call groups in `promises`
/// (space-separated, e.g. `"stdio inet"`). `execpromises` stays unchanged.
///
/// # Errors
/// [`Error::Pledge`], [`Error::BadArgument`], [`Error::Unsupported`].
pub fn pledge(promises: &str) -> Result<(), Error> {
    #[cfg(target_os = "openbsd")]
    {
        let p = std::ffi::CString::new(promises).map_err(|_| Error::BadArgument)?;
        // SAFETY: `p` is a valid NUL-terminated string; NULL leaves execpromises as is.
        if unsafe { libc::pledge(p.as_ptr(), core::ptr::null()) } != 0 {
            return Err(Error::Pledge);
        }
        Ok(())
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        let _ = promises;
        Err(Error::Unsupported)
    }
}

/// A local socket peer, as the kernel reports it (spec § Local protocol,
/// "Caller identity").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// Effective user ID.
    pub uid: u32,
    /// Process ID at connect time.
    pub pid: u32,
}

/// The credentials of the process on the other end of a connected Unix
/// socket: `SO_PEERCRED` on Linux and OpenBSD.
///
/// # Errors
/// [`Error::PeerCred`]; [`Error::Unsupported`] elsewhere.
#[cfg(any(target_os = "linux", target_os = "openbsd"))]
pub fn peer_cred(fd: &impl std::os::fd::AsRawFd) -> Result<PeerCred, Error> {
    #[cfg(target_os = "linux")]
    type Cred = libc::ucred;
    #[cfg(target_os = "openbsd")]
    type Cred = libc::sockpeercred;
    // SAFETY: all-zero is a valid value of this plain C struct.
    let mut c: Cred = unsafe { core::mem::zeroed() };
    let mut len =
        libc::socklen_t::try_from(core::mem::size_of::<Cred>()).map_err(|_| Error::PeerCred)?;
    // SAFETY: `c` and `len` describe a writable buffer of the size the
    // option returns; the descriptor is borrowed for the call only.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut c).cast(),
            &raw mut len,
        )
    };
    if rc != 0 || usize::try_from(len).ok() != Some(core::mem::size_of::<Cred>()) {
        return Err(Error::PeerCred);
    }
    Ok(PeerCred {
        uid: c.uid,
        pid: u32::try_from(c.pid).map_err(|_| Error::PeerCred)?,
    })
}

/// See the Linux and OpenBSD version.
///
/// # Errors
/// Always [`Error::Unsupported`].
#[cfg(all(unix, not(any(target_os = "linux", target_os = "openbsd"))))]
pub fn peer_cred(_fd: &impl std::os::fd::AsRawFd) -> Result<PeerCred, Error> {
    Err(Error::Unsupported)
}

/// The account name for a user ID (`getpwuid_r`).
///
/// # Errors
/// [`Error::PeerCred`] if the ID has no passwd entry.
#[cfg(unix)]
pub fn user_name(uid: u32) -> Result<String, Error> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: all-zero is a valid value of this plain C struct.
    let mut pw: libc::passwd = unsafe { core::mem::zeroed() };
    let mut out: *mut libc::passwd = core::ptr::null_mut();
    // SAFETY: `pw`, `buf` and `out` are valid for the call; on success
    // `pw.pw_name` points into `buf`, which outlives its use below.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &raw mut pw,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &raw mut out,
        )
    };
    if rc != 0 || out.is_null() || pw.pw_name.is_null() {
        return Err(Error::PeerCred);
    }
    // SAFETY: getpwuid_r succeeded, so `pw_name` is a NUL-terminated
    // string inside `buf`.
    let name = unsafe { core::ffi::CStr::from_ptr(pw.pw_name) };
    name.to_str()
        .map(str::to_owned)
        .map_err(|_| Error::PeerCred)
}

/// Arrange for `fd` to be descriptor 3 in the process `cmd` starts (a third
/// privsep channel, after standard input and output). The parent's copy
/// closes when `cmd` is dropped.
pub fn pass_as_fd3(cmd: &mut std::process::Command, fd: std::os::fd::OwnedFd) {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let raw = fd.as_raw_fd();
    // SAFETY: the hook runs in the child between fork and exec and calls
    // only async-signal-safe functions (dup2, fcntl). `fd` is moved into
    // the hook so `raw` stays open until then.
    unsafe {
        cmd.pre_exec(move || {
            let _keep = &fd;
            let ok = if raw == 3 {
                // dup2 onto itself would keep close-on-exec set.
                let fl = libc::fcntl(3, libc::F_GETFD);
                fl >= 0 && libc::fcntl(3, libc::F_SETFD, fl & !libc::FD_CLOEXEC) >= 0
            } else {
                libc::dup2(raw, 3) == 3
            };
            if ok {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
}

/// Take ownership of descriptor 3 (see [`pass_as_fd3`]); marks it
/// close-on-exec. Succeeds once per process.
///
/// # Errors
/// [`Error::NoFd3`] if it is not open or was already taken.
pub fn take_fd3() -> Result<std::os::fd::OwnedFd, Error> {
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::os::fd::FromRawFd as _;
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(Error::NoFd3);
    }
    // SAFETY: fcntl on a descriptor number has no memory effects.
    if unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(Error::NoFd3);
    }
    // SAFETY: descriptor 3 is open (fcntl succeeded), and TAKEN ensures
    // nothing else in this process owns it.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(3) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn core_dumps_can_be_disabled() {
        disable_core_dumps().unwrap();
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `lim` is a valid rlimit for getrlimit to fill.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut lim) };
        assert_eq!(rc, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
    }

    #[test]
    #[cfg(not(target_os = "openbsd"))]
    fn openbsd_calls_report_unsupported_elsewhere() {
        assert_eq!(pledge("stdio"), Err(Error::Unsupported));
        assert_eq!(unveil("/", "r"), Err(Error::Unsupported));
        assert_eq!(unveil_lock(), Err(Error::Unsupported));
    }

    #[test]
    #[cfg(target_os = "openbsd")]
    fn nul_bytes_are_rejected() {
        assert_eq!(pledge("std\0io"), Err(Error::BadArgument));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "openbsd"))]
    fn peer_cred_names_this_process() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = peer_cred(&a).unwrap();
        assert_eq!(c.pid, std::process::id());
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        assert_eq!(c.uid, uid);
        assert!(!user_name(uid).unwrap().is_empty());
    }
}
