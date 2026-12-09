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
    reason = "FFI to setrlimit, prctl, mlockall, pledge, unveil"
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
#[cfg(unix)]
pub fn lock_all_memory() -> Result<(), Error> {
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
}
