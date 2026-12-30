//! Process hardening for vaultd's processes (spec § Process separation,
//! § Platform rules).
//!
//! - [`harden`]: core dumps off (`RLIMIT_CORE = 0`, and on Linux
//!   `PR_SET_DUMPABLE = 0`) and all memory locked (`mlockall`). Every vaultd
//!   process calls it first.
//! - [`unveil`] / [`unveil_lock`] / [`pledge`] / [`pledge_parent`]:
//!   filesystem and syscall restriction. OpenBSD's own calls there; on
//!   Linux a Landlock ruleset and a seccomp filter built from the same
//!   promise names (`linux.rs`, DECISIONS N25). Elsewhere they return
//!   [`Error::Unsupported`], and vaultd refuses to serve without `-D`.
//!
//! Every function fails closed: an error means the restriction is not in
//! place, and the caller must not continue as if it were.
#![allow(
    unsafe_code,
    reason = "FFI to setrlimit, prctl, mlockall, pledge, unveil, seccomp, Landlock, SO_PEERCRED, getpwuid_r, dup2, fcntl"
)]

use core::fmt;

#[cfg(target_os = "linux")]
mod linux;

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
    /// An extra descriptor is not open, was already taken, or is out of
    /// range (see [`pass_fds`]).
    NoFd,
    /// No such user account ([`lookup_user`]).
    NoUser,
    /// Changing to an unprivileged user failed, or root could be regained
    /// afterwards ([`drop_privileges`]).
    Credentials,
    /// `sigaction` failed ([`catch_termination`]).
    Signal,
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
            Self::NoFd => "extra descriptor not open, already taken, or out of range",
            Self::NoUser => "no such user",
            Self::Credentials => "cannot drop to the unprivileged user",
            Self::Signal => "cannot install a signal handler",
        })
    }
}

impl std::error::Error for Error {}

#[cfg(unix)]
static TERMINATED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn note_termination(_sig: libc::c_int) {
    // Async-signal-safe: one atomic store.
    TERMINATED.store(true, core::sync::atomic::Ordering::SeqCst);
}

/// Note `SIGTERM`, `SIGINT` and `SIGHUP` instead of dying of them, so a
/// supervising process can stop its children before it exits;
/// [`terminated`] says whether one has arrived. Call it before
/// [`pledge`]/seccomp. Handlers reset to the default at `exec`, so
/// children are unaffected.
///
/// # Errors
/// [`Error::Signal`].
#[cfg(unix)]
pub fn catch_termination() -> Result<(), Error> {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: an all-zero sigaction is a valid starting value; the
        // handler only does an atomic store; `sa` outlives the call.
        let ok = unsafe {
            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = note_termination as extern "C" fn(libc::c_int) as libc::sighandler_t;
            libc::sigemptyset(&raw mut sa.sa_mask);
            libc::sigaction(sig, &raw const sa, core::ptr::null_mut()) == 0
        };
        if !ok {
            return Err(Error::Signal);
        }
    }
    Ok(())
}

/// Whether a signal [`catch_termination`] watches for has arrived.
#[cfg(unix)]
#[must_use]
pub fn terminated() -> bool {
    TERMINATED.load(core::sync::atomic::Ordering::SeqCst)
}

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

/// This process's data-size limit (`RLIMIT_DATA`, soft) in bytes, or
/// `None` when it is unlimited or can't be read. Pledge's `stdio` and the
/// seccomp filter (a `prlimit64` that sets nothing) both allow it.
#[cfg(unix)]
#[must_use]
pub fn data_limit() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid rlimit the kernel writes into.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_DATA, &raw mut lim) };
    if rc != 0 || lim.rlim_cur == libc::RLIM_INFINITY {
        return None;
    }
    Some(lim.rlim_cur)
}

/// This process's effective user ID.
#[cfg(unix)]
#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// The user and primary group IDs of account `name`. Call before any
/// sandbox: it reads the password database.
///
/// # Errors
/// [`Error::NoUser`], [`Error::BadArgument`].
#[cfg(unix)]
pub fn lookup_user(name: &str) -> Result<(u32, u32), Error> {
    let c = std::ffi::CString::new(name).map_err(|_| Error::BadArgument)?;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: an all-zero passwd is a valid value for the kernel/libc to
    // overwrite (pointers null, integers zero).
    let mut pw: libc::passwd = unsafe { core::mem::zeroed() };
    let mut out: *mut libc::passwd = core::ptr::null_mut();
    // SAFETY: every pointer is valid for the call; `buf` outlives it and
    // its length is passed; `out` is set to `&pw` or null.
    let rc = unsafe {
        libc::getpwnam_r(
            c.as_ptr(),
            &raw mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut out,
        )
    };
    if rc != 0 || out.is_null() {
        return Err(Error::NoUser);
    }
    Ok((pw.pw_uid, pw.pw_gid))
}

/// Become `uid`/`gid` for good: raise `RLIMIT_MEMLOCK` to unlimited (so
/// memory locked with `MCL_FUTURE` can still grow once unprivileged),
/// set the group list to `gid` alone, then the real, effective and saved
/// group and user IDs; check they took and that root can't be regained;
/// and disable core dumps again (Linux resets the dumpable flag when the
/// IDs change). Call as root, after [`harden`] and before any sandbox.
///
/// # Errors
/// [`Error::Credentials`], or [`disable_core_dumps`]'s.
#[cfg(any(target_os = "linux", target_os = "openbsd"))]
pub fn drop_privileges(uid: u32, gid: u32) -> Result<(), Error> {
    if uid == 0 {
        return Err(Error::Credentials);
    }
    let inf = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let groups = [gid as libc::gid_t];
    // SAFETY: plain system calls with valid arguments; `inf` and `groups`
    // outlive them.
    let ok = unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const inf) == 0
            && libc::setgroups(1, groups.as_ptr()) == 0
            && libc::setresgid(gid, gid, gid) == 0
            && libc::setresuid(uid, uid, uid) == 0
    };
    if !ok {
        return Err(Error::Credentials);
    }
    // SAFETY: getters with no arguments; setuid(0) must fail here.
    let held = unsafe {
        libc::getuid() == uid
            && libc::geteuid() == uid
            && libc::getgid() == gid
            && libc::getegid() == gid
            && libc::setuid(0) != 0
            && libc::seteuid(0) != 0
    };
    if !held {
        return Err(Error::Credentials);
    }
    disable_core_dumps()
}

/// macOS: as the Linux and OpenBSD version, with `setgid`/`setuid`
/// (which, run as root, set the real, effective and saved IDs; macOS has
/// no `setres*id`), and the same checks that they took and that root
/// can't be regained.
///
/// # Errors
/// [`Error::Credentials`], or [`disable_core_dumps`]'s.
#[cfg(target_os = "macos")]
pub fn drop_privileges(uid: u32, gid: u32) -> Result<(), Error> {
    if uid == 0 {
        return Err(Error::Credentials);
    }
    let inf = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let groups = [gid as libc::gid_t];
    // SAFETY: plain system calls with valid arguments; `inf` and `groups`
    // outlive them.
    let ok = unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const inf) == 0
            && libc::setgroups(1, groups.as_ptr()) == 0
            && libc::setgid(gid) == 0
            && libc::setuid(uid) == 0
    };
    if !ok {
        return Err(Error::Credentials);
    }
    // SAFETY: getters with no arguments; regaining root must fail here.
    let held = unsafe {
        libc::getuid() == uid
            && libc::geteuid() == uid
            && libc::getgid() == gid
            && libc::getegid() == gid
            && libc::setuid(0) != 0
            && libc::seteuid(0) != 0
            && libc::setgid(0) != 0
    };
    if !held {
        return Err(Error::Credentials);
    }
    disable_core_dumps()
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
    #[cfg(target_os = "linux")]
    {
        linux::unveil(path, permissions)
    }
    #[cfg(not(any(target_os = "openbsd", target_os = "linux")))]
    {
        let _ = (path, permissions);
        Err(Error::Unsupported)
    }
}

/// Forbid further `unveil` calls. On Linux this applies the Landlock
/// ruleset, which binds only the calling thread: call it before starting
/// any thread.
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
    #[cfg(target_os = "linux")]
    {
        linux::unveil_lock()
    }
    #[cfg(not(any(target_os = "openbsd", target_os = "linux")))]
    Err(Error::Unsupported)
}

/// Restrict this process to the system-call groups in `promises`
/// (space-separated, e.g. `"stdio inet"`). `execpromises` stays unchanged.
///
/// On Linux: `stdio rpath wpath cpath flock inet unix dns getpw proc exec
/// sendfd recvfd` (others are refused), as a seccomp filter on every
/// thread. `dns` and `getpw` allow read-only path calls (unveil narrows
/// them). A process with no filesystem promise also gets an empty Landlock
/// ruleset.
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
    #[cfg(target_os = "linux")]
    {
        linux::pledge(promises)
    }
    #[cfg(not(any(target_os = "openbsd", target_os = "linux")))]
    {
        let _ = promises;
        Err(Error::Unsupported)
    }
}

/// [`pledge`] for a process that starts others, which restrict
/// themselves. On OpenBSD, `pledge(promises, NULL)`: children start
/// unrestricted. On Linux the filter outlives `exec`, so it also allows
/// `children` (the union of the children's promises) and what a starting
/// process needs (loader, hardening, installing its own filter); each
/// child's filter then narrows it. `promises` must include `exec`.
///
/// # Errors
/// As [`pledge`].
pub fn pledge_parent(promises: &str, children: &str) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        linux::pledge_parent(promises, children)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = children;
        pledge(promises)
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

/// macOS: `LOCAL_PEERCRED` (the peer's effective user) and
/// `LOCAL_PEERPID`, both taken at connect time.
///
/// # Errors
/// [`Error::PeerCred`].
#[cfg(target_os = "macos")]
pub fn peer_cred(fd: &impl std::os::fd::AsRawFd) -> Result<PeerCred, Error> {
    let (uid, _) = xucred(fd)?;
    let mut pid: libc::pid_t = 0;
    let mut len = libc::socklen_t::try_from(core::mem::size_of::<libc::pid_t>())
        .map_err(|_| Error::PeerCred)?;
    // SAFETY: `pid` and `len` describe a writable buffer of the option's
    // size; the descriptor is borrowed for the call only.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(Error::PeerCred);
    }
    Ok(PeerCred {
        uid,
        pid: u32::try_from(pid).map_err(|_| Error::PeerCred)?,
    })
}

#[cfg(target_os = "macos")]
fn xucred(fd: &impl std::os::fd::AsRawFd) -> Result<(u32, Vec<u32>), Error> {
    // SAFETY: all-zero is a valid value of this plain C struct.
    let mut c: libc::xucred = unsafe { core::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(core::mem::size_of::<libc::xucred>())
        .map_err(|_| Error::PeerCred)?;
    // SAFETY: as above.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            (&raw mut c).cast(),
            &raw mut len,
        )
    };
    if rc != 0 || c.cr_version != libc::XUCRED_VERSION {
        return Err(Error::PeerCred);
    }
    let n = usize::try_from(c.cr_ngroups).map_err(|_| Error::PeerCred)?;
    let groups = c.cr_groups.get(..n).ok_or(Error::PeerCred)?.to_vec();
    Ok((c.cr_uid, groups))
}

/// macOS: the peer's groups as the kernel holds them (`LOCAL_PEERCRED`,
/// at most 16: the effective group and the first supplementary ones).
///
/// # Errors
/// [`Error::PeerCred`].
#[cfg(target_os = "macos")]
pub fn peer_groups(fd: &impl std::os::fd::AsRawFd) -> Result<Vec<u32>, Error> {
    xucred(fd).map(|(_, g)| g)
}

/// The executable of process `pid` (`proc_pidpath`), empty if the kernel
/// won't say.
#[cfg(target_os = "macos")]
#[must_use]
pub fn pid_path(pid: u32) -> String {
    let Ok(pid) = libc::c_int::try_from(pid) else {
        return String::new();
    };
    let mut buf = vec![0u8; 4096];
    let Ok(size) = u32::try_from(buf.len()) else {
        return String::new();
    };
    // SAFETY: `buf` is writable for `size` bytes for the call.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), size) };
    let Ok(n) = usize::try_from(n) else {
        return String::new();
    };
    buf.truncate(n);
    String::from_utf8(buf).unwrap_or_default()
}

/// See the Linux and OpenBSD version.
///
/// # Errors
/// Always [`Error::Unsupported`].
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "openbsd", target_os = "macos"))
))]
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

/// The group ID for a group name (`getgrnam_r`).
///
/// # Errors
/// [`Error::PeerCred`] if there is no such group.
#[cfg(unix)]
pub fn group_id(name: &str) -> Result<u32, Error> {
    let cname = std::ffi::CString::new(name).map_err(|_| Error::PeerCred)?;
    let mut buf = vec![0u8; 16384];
    // SAFETY: all-zero is a valid value of this plain C struct.
    let mut gr: libc::group = unsafe { core::mem::zeroed() };
    let mut out: *mut libc::group = core::ptr::null_mut();
    // SAFETY: `cname`, `gr`, `buf` and `out` are valid for the call.
    let rc = unsafe {
        libc::getgrnam_r(
            cname.as_ptr(),
            &raw mut gr,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &raw mut out,
        )
    };
    if rc != 0 || out.is_null() {
        return Err(Error::PeerCred);
    }
    Ok(gr.gr_gid)
}

/// Most extra descriptors [`pass_fds`] passes.
pub const MAX_EXTRA_FDS: usize = 4;

/// Keep descriptors 3 to `3 + MAX_EXTRA_FDS - 1` open in this process
/// (on `/dev/null`, close-on-exec, where nothing else holds them), so
/// that nothing `Command::spawn` creates, such as its exec-error pipe,
/// can land on a number [`pass_fds`] overwrites in the child. Call once,
/// before the first spawn, in a process that uses [`pass_fds`].
///
/// # Errors
/// [`Error::NoFd`] if `/dev/null` can't be opened.
#[cfg(unix)]
pub fn reserve_fds() -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;
    let top = 3 + i32::try_from(MAX_EXTRA_FDS).map_err(|_| Error::NoFd)?;
    loop {
        // open() returns the lowest free number: once it is past the
        // range, every number in it is taken.
        let f = std::fs::File::open("/dev/null").map_err(|_| Error::NoFd)?;
        if f.as_raw_fd() >= top {
            return Ok(());
        }
        // Held for the life of the process (std opens it close-on-exec).
        std::mem::forget(f);
    }
}

/// Arrange for `fds` to be descriptors 3, 4, … in the process `cmd`
/// starts (privsep channels after standard input and output). The
/// parent's copies close when `cmd` is dropped. Call [`reserve_fds`] once
/// first.
///
/// # Errors
/// [`Error::NoFd`] for more than [`MAX_EXTRA_FDS`].
#[cfg(unix)]
pub fn pass_fds(
    cmd: &mut std::process::Command,
    fds: Vec<std::os::fd::OwnedFd>,
) -> Result<(), Error> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    if fds.len() > MAX_EXTRA_FDS {
        return Err(Error::NoFd);
    }
    if fds.is_empty() {
        return Ok(());
    }
    // Fixed-size, filled before fork: the hook must not allocate.
    let mut raw = [-1; MAX_EXTRA_FDS];
    for (slot, fd) in raw.iter_mut().zip(&fds) {
        *slot = fd.as_raw_fd();
    }
    let n = fds.len();
    // Temporaries go above every target.
    let base = libc::c_int::try_from(MAX_EXTRA_FDS)
        .ok()
        .and_then(|m| m.checked_add(3))
        .ok_or(Error::NoFd)?;
    // SAFETY: the hook runs in the child between fork and exec and calls
    // only async-signal-safe functions (fcntl, dup2, close). `fds` is
    // moved into the hook so every `raw` stays open until then.
    unsafe {
        cmd.pre_exec(move || {
            let _keep = &fds;
            // First move every source above the targets, so no dup2 below
            // overwrites a source not yet placed. F_DUPFD_CLOEXEC returns
            // an unused descriptor, so it never clobbers one either.
            let mut tmp = [-1; MAX_EXTRA_FDS];
            for (t, r) in tmp.iter_mut().zip(raw.iter()).take(n) {
                *t = libc::fcntl(*r, libc::F_DUPFD_CLOEXEC, base);
                if *t < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // dup2 clears close-on-exec on the target; the temporaries
            // keep it and vanish at exec.
            for (t, target) in tmp.iter().take(n).zip(3..) {
                if libc::dup2(*t, target) != target {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(*t);
            }
            Ok(())
        });
    }
    Ok(())
}

/// Wait up to `timeout` for `fd` to have input (or be closed). `false`
/// when the time ran out or a signal came; `true` otherwise, also on a
/// `poll` error, so the caller's next read reports it. Allowed under
/// `pledge("stdio")` and the seccomp base set.
#[cfg(unix)]
#[must_use]
pub fn wait_readable(fd: &impl std::os::fd::AsRawFd, timeout: core::time::Duration) -> bool {
    let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, count 1; poll writes only its revents.
    let n = unsafe { libc::poll(&raw mut p, 1, ms) };
    if n == 0 {
        return false;
    }
    if n < 0 {
        return std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted;
    }
    true
}

/// Take ownership of extra descriptor `fd` (3, 4, …; see [`pass_fds`]);
/// marks it close-on-exec. Succeeds once per descriptor per process.
///
/// # Errors
/// [`Error::NoFd`] if it is out of range, not open, or already taken.
#[cfg(unix)]
pub fn take_fd(fd: i32) -> Result<std::os::fd::OwnedFd, Error> {
    use core::sync::atomic::{AtomicU8, Ordering};
    use std::os::fd::FromRawFd as _;
    static TAKEN: AtomicU8 = AtomicU8::new(0);
    let bit = fd
        .checked_sub(3)
        .and_then(|i| u32::try_from(i).ok())
        .filter(|i| usize::try_from(*i).is_ok_and(|i| i < MAX_EXTRA_FDS))
        .and_then(|i| 1u8.checked_shl(i))
        .ok_or(Error::NoFd)?;
    if TAKEN.fetch_or(bit, Ordering::SeqCst) & bit != 0 {
        return Err(Error::NoFd);
    }
    // SAFETY: fcntl on a descriptor number has no memory effects.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(Error::NoFd);
    }
    // SAFETY: `fd` is open (fcntl succeeded), and TAKEN ensures nothing
    // else in this process owns it.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The data limit as the shell's `ulimit -d` gives it (KiB, soft),
    /// so the units agree on every system (run under a low `ulimit -d`
    /// to see a real number).
    #[test]
    #[cfg(unix)]
    fn data_limit_agrees_with_the_shell() {
        let out = std::process::Command::new("sh")
            .args(["-c", "ulimit -d"])
            .output()
            .unwrap();
        let shell = String::from_utf8(out.stdout).unwrap();
        let want = match shell.trim() {
            "unlimited" => None,
            k => Some(k.parse::<u64>().unwrap() * 1024),
        };
        assert_eq!(data_limit(), want, "ulimit -d says {shell:?}");
    }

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
    #[cfg(not(any(target_os = "openbsd", target_os = "linux")))]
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
