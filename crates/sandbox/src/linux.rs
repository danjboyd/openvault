//! Linux: `pledge` as a seccomp filter and `unveil` as a Landlock ruleset
//! (docs/m3-plan.md step 9, DECISIONS N25).
//!
//! The promise names are OpenBSD's, so callers restrict each process once
//! for both systems. This approximates pledge; it is not a port. Syscall
//! numbers are allowed per promise, with argument checks only where they
//! matter (thread-only `clone`, no executable mappings, socket families,
//! `openat` modes, signals only to ourselves). Paths are Landlock's job.
//!
//! Unlike pledge, a seccomp filter survives `exec` and stacks: a parent's
//! filter must also allow everything its children do until they install
//! their own. [`pledge_parent`] takes those needs as a second promise
//! string.

use crate::Error;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

// --- classic BPF, as seccomp runs it --------------------------------------

/// `BPF_LD | BPF_W | BPF_ABS` (the first two are zero).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x05 | 0x10;
const BPF_JMP_JGE_K: u16 = 0x05 | 0x30;
const BPF_JMP_JSET_K: u16 = 0x05 | 0x40;
const BPF_RET_K: u16 = 0x06;

const RET_KILL: u32 = 0x8000_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;

// struct seccomp_data: nr (u32), arch (u32), ip (u64), args[6] (u64).
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
#[allow(clippy::cast_lossless, reason = "u32::from is not const")]
const fn off_arg_lo(i: u8) -> u32 {
    16 + 8 * (i as u32)
}
const fn off_arg_hi(i: u8) -> u32 {
    off_arg_lo(i) + 4
}

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;
/// x32 syscalls on `x86_64` carry this bit; we never make them.
#[cfg(target_arch = "x86_64")]
const X32_BIT: u32 = 0x4000_0000;

/// A C `int` constant as the 32-bit value BPF compares.
const fn u(x: i32) -> u32 {
    x.cast_unsigned()
}

const fn insn(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// A condition on one argument (all of a rule's must hold).
#[derive(Clone, Copy, Debug)]
enum Cond {
    /// Low 32 bits equal (for `int` arguments).
    Eq32(u8, u32),
    /// The whole 64-bit argument is zero (a null pointer).
    Zero64(u8),
    /// None of these bits set.
    Clear(u8, u32),
    /// All of these bits set.
    Set(u8, u32),
}

#[derive(Clone, Debug)]
struct Rule {
    nr: i64,
    conds: Vec<Cond>,
    action: u32,
}

/// Compile rules, in order, into a filter: the first rule whose syscall
/// number and conditions match decides; nothing matching kills.
fn compile(rules: &[Rule]) -> Result<Vec<libc::sock_filter>, Error> {
    let mut f = vec![
        insn(BPF_LD_W_ABS, 0, 0, OFF_ARCH),
        insn(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH),
        insn(BPF_RET_K, 0, 0, RET_KILL),
        insn(BPF_LD_W_ABS, 0, 0, OFF_NR),
    ];
    #[cfg(target_arch = "x86_64")]
    {
        f.push(insn(BPF_JMP_JGE_K, 0, 1, X32_BIT));
        f.push(insn(BPF_RET_K, 0, 0, RET_KILL));
    }
    for r in rules {
        let nr = u32::try_from(r.nr).map_err(|_| Error::Pledge)?;
        // Instructions per condition: a load, a jump, and for Zero64 a
        // second load and jump.
        let cond_len = |c: &Cond| if matches!(c, Cond::Zero64(_)) { 4 } else { 2 };
        let body: usize = r.conds.iter().map(cond_len).sum::<usize>() + 1;
        let skip = |left: usize| u8::try_from(left).map_err(|_| Error::Pledge);
        f.push(insn(BPF_LD_W_ABS, 0, 0, OFF_NR));
        f.push(insn(BPF_JMP_JEQ_K, 0, skip(body)?, nr));
        let mut left = body;
        for c in &r.conds {
            match *c {
                Cond::Eq32(a, v) => {
                    f.push(insn(BPF_LD_W_ABS, 0, 0, off_arg_lo(a)));
                    left -= 2;
                    f.push(insn(BPF_JMP_JEQ_K, 0, skip(left)?, v));
                }
                Cond::Clear(a, m) => {
                    f.push(insn(BPF_LD_W_ABS, 0, 0, off_arg_lo(a)));
                    left -= 2;
                    f.push(insn(BPF_JMP_JSET_K, skip(left)?, 0, m));
                }
                Cond::Set(a, m) => {
                    // All bits: jump past unless (arg & m) == m, done as
                    // one JSET per bit to stay in classic BPF.
                    if m.count_ones() != 1 {
                        return Err(Error::Pledge);
                    }
                    f.push(insn(BPF_LD_W_ABS, 0, 0, off_arg_lo(a)));
                    left -= 2;
                    f.push(insn(BPF_JMP_JSET_K, 0, skip(left)?, m));
                }
                Cond::Zero64(a) => {
                    f.push(insn(BPF_LD_W_ABS, 0, 0, off_arg_lo(a)));
                    left -= 2;
                    f.push(insn(BPF_JMP_JEQ_K, 0, skip(left)?, 0));
                    f.push(insn(BPF_LD_W_ABS, 0, 0, off_arg_hi(a)));
                    left -= 2;
                    f.push(insn(BPF_JMP_JEQ_K, 0, skip(left)?, 0));
                }
            }
        }
        f.push(insn(BPF_RET_K, 0, 0, r.action));
    }
    f.push(insn(BPF_RET_K, 0, 0, RET_KILL));
    if f.len() > 4096 {
        return Err(Error::Pledge);
    }
    Ok(f)
}

// --- promises ---------------------------------------------------------------

fn allow(nrs: &[i64], out: &mut Vec<Rule>) {
    out.extend(nrs.iter().map(|&nr| Rule {
        nr,
        conds: Vec::new(),
        action: RET_ALLOW,
    }));
}

fn allow_if(nr: i64, conds: &[Cond], out: &mut Vec<Rule>) {
    out.push(Rule {
        nr,
        conds: conds.to_vec(),
        action: RET_ALLOW,
    });
}

/// Calls every process makes on its own descriptors and memory.
fn stdio(out: &mut Vec<Rule>, exec: bool) {
    #[allow(clippy::wildcard_imports, reason = "libc's SYS_ and flag names")]
    use libc::*;
    allow(
        &[
            SYS_read,
            SYS_write,
            SYS_readv,
            SYS_writev,
            SYS_pread64,
            SYS_pwrite64,
            SYS_close,
            SYS_fstat,
            SYS_lseek,
            SYS_dup,
            SYS_dup3,
            SYS_fcntl,
            SYS_recvfrom,
            SYS_sendto,
            SYS_recvmsg,
            SYS_sendmsg,
            SYS_shutdown,
            SYS_ppoll,
            SYS_pselect6,
            SYS_munmap,
            SYS_madvise,
            SYS_mremap,
            SYS_brk,
            SYS_futex,
            SYS_clock_gettime,
            SYS_clock_getres,
            SYS_clock_nanosleep,
            SYS_nanosleep,
            SYS_gettimeofday,
            SYS_getrandom,
            SYS_getpid,
            SYS_gettid,
            SYS_getppid,
            SYS_getuid,
            SYS_geteuid,
            SYS_getgid,
            SYS_getegid,
            SYS_exit,
            SYS_exit_group,
            SYS_rt_sigreturn,
            SYS_rt_sigaction,
            SYS_rt_sigprocmask,
            SYS_sigaltstack,
            SYS_sched_yield,
            SYS_sched_getaffinity,
            SYS_set_robust_list,
            SYS_rseq,
            SYS_restart_syscall,
            SYS_pipe2,
            SYS_socketpair,
            SYS_getsockopt,
        ],
        out,
    );
    #[cfg(target_arch = "x86_64")]
    allow(&[SYS_poll, SYS_dup2, SYS_pipe], out);
    // Threads only (glibc falls back from clone3, below, to clone).
    allow_if(SYS_clone, &[Cond::Set(0, u(CLONE_THREAD))], out);
    // Signals only to this process (abort). A parent's filter outlives
    // exec into children with other PIDs, so there the check is theirs.
    if exec {
        allow(&[SYS_tgkill], out);
    } else {
        // SAFETY: getpid has no preconditions.
        let pid = unsafe { getpid() };
        allow_if(SYS_tgkill, &[Cond::Eq32(0, u(pid))], out);
    }
    // Thread names only.
    allow_if(SYS_prctl, &[Cond::Eq32(0, u(PR_SET_NAME))], out);
    // getrlimit, never setting one.
    allow_if(SYS_prlimit64, &[Cond::Zero64(2)], out);
    if exec {
        allow(&[SYS_mmap, SYS_mprotect], out);
    } else {
        // No executable memory after this point.
        allow_if(SYS_mmap, &[Cond::Clear(2, u(PROT_EXEC))], out);
        allow_if(SYS_mprotect, &[Cond::Clear(2, u(PROT_EXEC))], out);
    }
}

/// Calls a process starting under an inherited filter makes before it
/// installs its own: the dynamic loader, std's runtime set-up, vaultd's
/// hardening, and installing the next filter and Landlock ruleset.
fn starting(out: &mut Vec<Rule>) {
    #[allow(clippy::wildcard_imports, reason = "libc's SYS_ and flag names")]
    use libc::*;
    allow(
        &[
            SYS_execve,
            SYS_getcwd,
            SYS_uname,
            SYS_set_tid_address,
            SYS_faccessat,
            SYS_faccessat2,
            SYS_newfstatat,
            SYS_statx,
            SYS_readlinkat,
            SYS_mlockall,
            SYS_prctl,
            SYS_prlimit64,
            SYS_setrlimit,
            // Dropping to the unprivileged user (drop_privileges).
            SYS_setgroups,
            SYS_setresgid,
            SYS_setresuid,
            SYS_setuid,
            SYS_setreuid,
            SYS_seccomp,
            SYS_landlock_create_ruleset,
            SYS_landlock_add_rule,
            SYS_landlock_restrict_self,
            SYS_openat,
            SYS_clone3,
        ],
        out,
    );
    #[cfg(target_arch = "x86_64")]
    allow(&[SYS_arch_prctl, SYS_access, SYS_readlink], out);
}

fn has(promises: &[&str], p: &str) -> bool {
    promises.contains(&p)
}

/// `rpath`, `wpath`, `cpath`: path calls, and `openat` by mode.
fn fs(promises: &[&str], r: &mut Vec<Rule>) {
    #[allow(clippy::wildcard_imports, reason = "libc's SYS_ and flag names")]
    use libc::*;
    // dns and getpw read their files (resolv.conf, passwd, ...): read-only
    // path calls here, and the caller unveils exactly those files.
    let (rp, wp, cp) = (
        has(promises, "rpath") || has(promises, "dns") || has(promises, "getpw"),
        has(promises, "wpath"),
        has(promises, "cpath"),
    );
    if rp || wp || cp {
        allow(
            &[
                SYS_newfstatat,
                SYS_statx,
                SYS_faccessat,
                SYS_readlinkat,
                SYS_getdents64,
                SYS_getcwd,
            ],
            r,
        );
        #[cfg(target_arch = "x86_64")]
        allow(&[SYS_readlink, SYS_stat, SYS_lstat, SYS_access], r);
    }
    let acc = u(O_ACCMODE);
    match (rp, wp, cp) {
        (_, true, true) => allow(&[SYS_openat], r),
        (_, true, false) => allow_if(SYS_openat, &[Cond::Clear(2, u(O_CREAT))], r),
        (true, false, c) => {
            let mut deny = acc | u(O_TRUNC);
            if !c {
                deny |= u(O_CREAT);
            }
            allow_if(SYS_openat, &[Cond::Clear(2, deny)], r);
        }
        _ => {}
    }
    if wp {
        allow(&[SYS_fsync, SYS_fdatasync, SYS_ftruncate], r);
    }
    if cp {
        allow(&[SYS_mkdirat, SYS_renameat, SYS_renameat2, SYS_unlinkat], r);
        #[cfg(target_arch = "x86_64")]
        allow(&[SYS_mkdir, SYS_rename, SYS_unlink], r);
    }
}

/// Path calls no promise allowed: `EACCES`, not death.
fn quiet(r: &mut Vec<Rule>) {
    #[allow(clippy::wildcard_imports, reason = "libc's SYS_ and flag names")]
    use libc::*;
    // Path calls no promise allowed fail as Landlock would, so library
    // probes (aws-lc's /dev/sysgenid) don't kill the process.
    let mut quiet = vec![
        SYS_openat,
        SYS_newfstatat,
        SYS_statx,
        SYS_faccessat,
        SYS_faccessat2,
        SYS_readlinkat,
        SYS_getdents64,
        SYS_mkdirat,
        SYS_unlinkat,
        SYS_renameat,
        SYS_renameat2,
    ];
    #[cfg(target_arch = "x86_64")]
    quiet.extend([
        SYS_open,
        SYS_stat,
        SYS_lstat,
        SYS_access,
        SYS_readlink,
        SYS_mkdir,
        SYS_rename,
        SYS_unlink,
    ]);
    for nr in quiet {
        r.push(Rule {
            nr,
            conds: Vec::new(),
            action: RET_ERRNO | u(EACCES),
        });
    }
}

/// The rules for a set of promises, most specific first.
fn rules_for(promises: &[&str]) -> Result<Vec<Rule>, Error> {
    #[allow(clippy::wildcard_imports, reason = "libc's SYS_ and flag names")]
    use libc::*;
    // Any other OpenBSD promise is refused.
    let known = [
        "stdio", "rpath", "wpath", "cpath", "flock", "inet", "unix", "dns", "getpw", "proc",
        "exec", "sendfd", "recvfd",
    ];
    if !promises.iter().all(|p| known.contains(p)) || !has(promises, "stdio") {
        return Err(Error::Pledge);
    }
    let exec = has(promises, "exec");
    let mut r = Vec::new();
    stdio(&mut r, exec);
    if exec {
        starting(&mut r);
    }
    fs(promises, &mut r);
    if has(promises, "flock") {
        allow(&[SYS_flock], &mut r);
    }
    let dns = has(promises, "dns");
    let inet = has(promises, "inet") || dns;
    let unix = has(promises, "unix");
    if inet || unix {
        allow(
            &[
                SYS_accept4,
                SYS_bind,
                SYS_listen,
                SYS_connect,
                SYS_getsockname,
                SYS_getpeername,
                SYS_setsockopt,
            ],
            &mut r,
        );
    }
    if inet {
        // TCP and UDP sockets only: not SOCK_RAW or SOCK_PACKET, which
        // a root child could use to sniff or spoof the host's traffic.
        for family in [AF_INET, AF_INET6] {
            for kind in [SOCK_STREAM, SOCK_DGRAM] {
                for flags in [0, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_CLOEXEC | SOCK_NONBLOCK] {
                    allow_if(
                        SYS_socket,
                        &[Cond::Eq32(0, u(family)), Cond::Eq32(1, u(kind | flags))],
                        &mut r,
                    );
                }
            }
        }
    }
    if dns {
        // getaddrinfo asks the kernel for local addresses (AI_ADDRCONFIG).
        allow_if(SYS_socket, &[Cond::Eq32(0, u(AF_NETLINK))], &mut r);
        // glibc's stub resolver sends the A and AAAA queries together.
        allow(&[SYS_sendmmsg], &mut r);
        // ...and sizes each reply before reading it (FIONREAD, 0x541B on
        // every Linux architecture we build for; libc types it per target).
        allow_if(SYS_ioctl, &[Cond::Eq32(1, 0x541B)], &mut r);
    }
    if unix {
        allow_if(SYS_socket, &[Cond::Eq32(0, u(AF_UNIX))], &mut r);
    }
    if has(promises, "proc") {
        allow(
            &[SYS_clone, SYS_wait4, SYS_kill, SYS_setpgid, SYS_getpgid],
            &mut r,
        );
        #[cfg(target_arch = "x86_64")]
        allow(&[SYS_fork, SYS_vfork], &mut r);
    }
    // clone3's flags are in memory BPF can't read: say it doesn't exist,
    // and glibc uses clone, whose flags are checked above.
    r.push(Rule {
        nr: SYS_clone3,
        conds: Vec::new(),
        action: RET_ERRNO | u(ENOSYS),
    });
    quiet(&mut r);
    Ok(r)
}

fn install(promises: &[&str]) -> Result<(), Error> {
    let filter = compile(&rules_for(promises)?)?;
    // SAFETY: prctl with integer arguments only.
    if unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } < 0 {
        return Err(Error::Unsupported);
    }
    // SAFETY: prctl with integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(Error::Pledge);
    }
    if !has(promises, "exec") {
        // Refuse executable memory where the kernel can (6.3+); the filter
        // already refuses PROT_EXEC, so failure here is fine.
        // SAFETY: prctl with integer arguments only.
        let _ = unsafe { libc::prctl(libc::PR_SET_MDWE, 1, 0, 0, 0) };
    }
    let prog = libc::sock_fprog {
        len: u16::try_from(filter.len()).map_err(|_| Error::Pledge)?,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: `prog` points at `filter`, which outlives the call; the
    // kernel copies it. TSYNC applies it to every thread of the process.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &raw const prog,
        )
    };
    if rc == 0 { Ok(()) } else { Err(Error::Pledge) }
}

/// See [`crate::pledge`].
pub fn pledge(promises: &str) -> Result<(), Error> {
    let p: Vec<&str> = promises.split_whitespace().collect();
    // No filesystem promise: no filesystem at all, by Landlock too.
    let fs = ["rpath", "wpath", "cpath", "exec", "dns", "getpw"];
    if !p.iter().any(|x| fs.contains(x)) && !LANDLOCKED.load(Ordering::SeqCst) {
        match landlock(&[]) {
            Ok(()) | Err(Error::Unsupported) => {}
            Err(e) => return Err(e),
        }
    }
    install(&p)
}

/// See [`crate::pledge_parent`].
pub fn pledge_parent(promises: &str, children: &str) -> Result<(), Error> {
    let mut p: Vec<&str> = promises.split_whitespace().collect();
    for c in children.split_whitespace() {
        if !p.contains(&c) {
            p.push(c);
        }
    }
    if !p.contains(&"exec") {
        return Err(Error::Pledge);
    }
    install(&p)
}

// --- Landlock -----------------------------------------------------------------

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const CREATE_REMOVE: u64 = 0b1_1111_1111 << 4; // REMOVE_DIR .. MAKE_SYM
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
const FILE_ONLY: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

static UNVEILED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
static LANDLOCKED: AtomicBool = AtomicBool::new(false);

/// Everything this kernel's Landlock ABI can restrict.
fn handled(abi: i64) -> u64 {
    let mut h = EXECUTE | WRITE_FILE | READ_FILE | READ_DIR | CREATE_REMOVE;
    if abi >= 2 {
        h |= REFER;
    }
    if abi >= 3 {
        h |= TRUNCATE;
    }
    if abi >= 5 {
        h |= IOCTL_DEV;
    }
    h
}

fn access_for(perms: &str, all: u64) -> Result<u64, Error> {
    let mut a = 0;
    for c in perms.chars() {
        a |= match c {
            'r' => READ_FILE | READ_DIR,
            'w' => WRITE_FILE | TRUNCATE,
            'x' => EXECUTE,
            'c' => CREATE_REMOVE | REFER,
            _ => return Err(Error::BadArgument),
        };
    }
    Ok(a & all)
}

/// Apply a ruleset allowing only `paths` (path, unveil permissions).
fn landlock(paths: &[(String, String)]) -> Result<(), Error> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    // SAFETY: the version query takes no attribute.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            core::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 1 {
        return Err(Error::Unsupported);
    }
    let all = handled(abi);
    let attr = RulesetAttr {
        handled_access_fs: all,
    };
    // SAFETY: `attr` is a valid ruleset attribute of the size given.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            core::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    let fd = i32::try_from(fd).map_err(|_| Error::Unveil)?;
    if fd < 0 {
        return Err(Error::Unveil);
    }
    // SAFETY: the kernel just returned this descriptor to us.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
    for (path, perms) in paths {
        let dir = std::fs::File::open(path).map_err(|_| Error::Unveil)?;
        let is_dir = dir.metadata().map_err(|_| Error::Unveil)?.is_dir();
        let mut allowed = access_for(perms, all)?;
        if !is_dir {
            allowed &= FILE_ONLY;
        }
        let rule = PathBeneath {
            allowed_access: allowed,
            parent_fd: dir.as_raw_fd(),
        };
        // SAFETY: `rule` is a valid, packed path-beneath attribute and
        // both descriptors are open for the call.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const rule,
                0u32,
            )
        };
        if rc != 0 {
            return Err(Error::Unveil);
        }
    }
    // SAFETY: prctl with integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(Error::Unveil);
    }
    // SAFETY: a valid ruleset descriptor and no flags.
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) } != 0 {
        return Err(Error::Unveil);
    }
    LANDLOCKED.store(true, Ordering::SeqCst);
    Ok(())
}

/// See [`crate::unveil`].
pub fn unveil(path: &str, permissions: &str) -> Result<(), Error> {
    access_for(permissions, u64::MAX)?;
    if path.contains('\0') {
        return Err(Error::BadArgument);
    }
    UNVEILED
        .lock()
        .map_err(|_| Error::Unveil)?
        .push((path.to_owned(), permissions.to_owned()));
    Ok(())
}

/// See [`crate::unveil_lock`]. Landlock binds only the calling thread:
/// call it before starting any.
pub fn unveil_lock() -> Result<(), Error> {
    let paths = std::mem::take(&mut *UNVEILED.lock().map_err(|_| Error::Unveil)?);
    landlock(&paths)
}

#[cfg(test)]
mod tests;
