//! Page-aligned, memory-locked buffers for key material and secret plaintext.
//!
//! This is the one audited module the spec allows to use `unsafe` for memory
//! locking (spec § Coding standards). Every buffer:
//!
//! - lives in its own anonymous mapping, rounded up to whole pages, so no other
//!   data shares its pages;
//! - is locked into RAM (`mlock`), so it is never written to swap;
//! - is excluded from core dumps (`MADV_DONTDUMP` on Linux, `MAP_CONCEAL` on
//!   OpenBSD; on macOS, which has no per-range exclusion, only by the
//!   process-wide `RLIMIT_CORE` 0 that the agent sets (DECISIONS N72); on Windows from Windows Error Reporting dumps, which is all
//!   Windows offers: a debugger or `MiniDumpWriteDump` by an administrator
//!   still reads it);
//! - reads as zeros in a forked child (`MADV_WIPEONFORK` on Linux,
//!   `minherit(MAP_INHERIT_ZERO)` on OpenBSD, `minherit(VM_INHERIT_NONE)`
//!   on macOS, where the child gets no mapping at all; Windows has no fork);
//! - is wiped with a non-elidable zeroize before it is unlocked and unmapped.
//!
//! Fail closed: if any of those steps fails, construction returns an error
//! rather than handing out a weaker buffer.
//!
//! On Windows a process can keep at most 512 blocks out of error reports
//! (`WerRegisterExcludedMemoryBlock`), so at most about 500 buffers can be
//! live at once there; the next one is refused. The agent's cache holds one
//! buffer per cached secret (up to 4,096 elsewhere), so a Windows agent
//! caches about 500 secrets before a fetch fails (DECISIONS N38).
//!
//! A process that has locked all its memory (`mlockall(MCL_CURRENT |
//! MCL_FUTURE)`) calls [`process_memory_locked`]: buffers then skip their own
//! `mlock`/`munlock`. Those are redundant then, and OpenBSD's `pledge(2)`
//! allows them under no promise, so a pledged process must not call them.

#![cfg_attr(not(any(unix, windows)), forbid(unsafe_code))]

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

static PROCESS_LOCKED: AtomicBool = AtomicBool::new(false);

/// Declare that this process's memory is locked as a whole (`mlockall`
/// with `MCL_FUTURE` succeeded), or that the operator explicitly accepted
/// unlocked memory (a development flag). From then on, buffers do not call
/// `mlock`/`munlock` themselves. It cannot be undone.
pub fn process_memory_locked() {
    PROCESS_LOCKED.store(true, Ordering::SeqCst);
}

#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn per_buffer_lock() -> bool {
    !PROCESS_LOCKED.load(Ordering::SeqCst)
}

/// Why a locked buffer could not be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Zero-length buffers are refused: they have nothing to protect and
    /// usually indicate a caller bug.
    Empty,
    /// The requested size overflowed when rounded up to whole pages.
    TooLarge,
    /// `mmap` failed.
    Map,
    /// `mlock` failed (often `RLIMIT_MEMLOCK` is too low).
    Lock,
    /// `madvise` or `minherit` for core-dump or fork exclusion failed.
    Advise,
    /// This platform has no implementation yet (fail closed).
    Unsupported,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "zero-length locked buffer",
            Self::TooLarge => "locked buffer size overflow",
            Self::Map => "mmap failed",
            Self::Lock => "mlock failed",
            Self::Advise => "madvise/minherit failed",
            Self::Unsupported => "memory locking not supported on this platform",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for Error {}

/// A heap buffer of fixed length in locked, dump-excluded memory.
///
/// It never implements `Clone`, and `Debug` never prints contents.
pub struct LockedBuf {
    inner: sys::Mapping,
    len: usize,
}

impl LockedBuf {
    /// Allocate `len` zeroed bytes in locked memory.
    ///
    /// # Errors
    /// Returns an error if the size is zero or overflows, or if any OS
    /// protection step fails.
    pub fn new(len: usize) -> Result<Self, Error> {
        if len == 0 {
            return Err(Error::Empty);
        }
        let inner = sys::Mapping::new(len)?;
        Ok(Self { inner, len })
    }

    /// Allocate a locked buffer and copy `src` into it.
    ///
    /// The caller remains responsible for wiping `src`.
    ///
    /// # Errors
    /// As for [`LockedBuf::new`].
    pub fn from_slice(src: &[u8]) -> Result<Self, Error> {
        let mut buf = Self::new(src.len())?;
        buf.as_mut_slice().copy_from_slice(src);
        Ok(buf)
    }

    /// Length in bytes (not the mapped size).
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Always false: empty buffers cannot be constructed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Borrow the contents.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.inner.slice(self.len)
    }

    /// Borrow the contents mutably.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.inner.slice_mut(self.len)
    }
}

impl fmt::Debug for LockedBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedBuf(<{} bytes redacted>)", self.len)
    }
}

impl Drop for LockedBuf {
    fn drop(&mut self) {
        // Wipe the whole mapping, not just `len`, before it is released.
        zeroize::Zeroize::zeroize(self.inner.whole_mut());
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod sys {
    use super::Error;
    use core::ptr::NonNull;

    pub(super) struct Mapping {
        ptr: NonNull<u8>,
        map_len: usize,
        /// Locked by this buffer (not by a process-wide `mlockall`).
        locked: bool,
    }

    // SAFETY: the mapping is exclusively owned by this value; the raw pointer
    // is never shared, so moving it to another thread is sound.
    unsafe impl Send for Mapping {}
    // SAFETY: shared access only hands out `&[u8]`; mutation needs `&mut self`.
    unsafe impl Sync for Mapping {}

    fn page_size() -> Result<usize, Error> {
        // SAFETY: sysconf has no preconditions.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(ps)
            .ok()
            .filter(|p| *p > 0)
            .ok_or(Error::Map)
    }

    impl Mapping {
        pub(super) fn new(len: usize) -> Result<Self, Error> {
            let ps = page_size()?;
            let map_len = len
                .checked_add(ps - 1)
                .map(|n| n / ps * ps)
                .ok_or(Error::TooLarge)?;

            #[cfg(target_os = "openbsd")]
            let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_CONCEAL;
            #[cfg(not(target_os = "openbsd"))]
            let flags = libc::MAP_PRIVATE | libc::MAP_ANON;

            // SAFETY: anonymous private mapping with no address hint; the
            // result is checked against MAP_FAILED before use.
            let raw = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                return Err(Error::Map);
            }
            let ptr = NonNull::new(raw.cast::<u8>()).ok_or(Error::Map)?;
            let locked = super::per_buffer_lock();
            // From here on, Drop unmaps on any early return.
            let mapping = Self {
                ptr,
                map_len,
                locked,
            };

            // SAFETY: the range is exactly the mapping created above.
            if locked && unsafe { libc::mlock(raw, map_len) } != 0 {
                return Err(Error::Lock);
            }
            mapping.advise()?;
            Ok(mapping)
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn advise(&self) -> Result<(), Error> {
            for advice in [libc::MADV_DONTDUMP, libc::MADV_WIPEONFORK] {
                // SAFETY: the range is exactly our own mapping.
                let rc = unsafe { libc::madvise(self.ptr.as_ptr().cast(), self.map_len, advice) };
                if rc != 0 {
                    return Err(Error::Advise);
                }
            }
            Ok(())
        }

        #[cfg(target_os = "openbsd")]
        fn advise(&self) -> Result<(), Error> {
            // MAP_CONCEAL at mmap time already excludes the pages from core
            // dumps. MAP_INHERIT_ZERO is OpenBSD's wipe-on-fork: a forked
            // child gets fresh zero pages here (spec rule 1).
            // SAFETY: the range is exactly our own mapping.
            let rc = unsafe {
                libc::minherit(
                    self.ptr.as_ptr().cast(),
                    self.map_len,
                    libc::MAP_INHERIT_ZERO,
                )
            };
            if rc != 0 {
                return Err(Error::Advise);
            }
            Ok(())
        }

        #[cfg(any(target_os = "macos", target_os = "ios"))]
        fn advise(&self) -> Result<(), Error> {
            // macOS has neither wipe-on-fork nor a per-range core-dump
            // exclusion (DECISIONS N72). VM_INHERIT_NONE leaves a forked
            // child no mapping here at all: reading it faults instead of
            // reading zeros, so the secret still never reaches the child.
            // Core dumps are off for the whole process instead
            // (`sandbox::harden`, RLIMIT_CORE 0). An iPhone app can't fork,
            // and iOS writes no core dumps (DECISIONS N77).
            // SAFETY: the range is exactly our own mapping.
            let rc = unsafe {
                libc::minherit(
                    self.ptr.as_ptr().cast(),
                    self.map_len,
                    libc::VM_INHERIT_NONE,
                )
            };
            if rc != 0 {
                return Err(Error::Advise);
            }
            Ok(())
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "openbsd",
            target_os = "macos",
            target_os = "ios"
        )))]
        #[allow(clippy::unused_self)]
        fn advise(&self) -> Result<(), Error> {
            // Other Unixes: no core-dump exclusion implemented. Fail closed.
            Err(Error::Unsupported)
        }

        pub(super) fn slice(&self, len: usize) -> &[u8] {
            let len = len.min(self.map_len);
            // SAFETY: ptr is valid for map_len bytes, initialised (anonymous
            // mappings are zero-filled), and len <= map_len.
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), len) }
        }

        pub(super) fn slice_mut(&mut self, len: usize) -> &mut [u8] {
            let len = len.min(self.map_len);
            // SAFETY: as for `slice`, and `&mut self` guarantees exclusivity.
            unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), len) }
        }

        pub(super) fn whole_mut(&mut self) -> &mut [u8] {
            self.slice_mut(self.map_len)
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            let raw = self.ptr.as_ptr().cast::<libc::c_void>();
            // SAFETY: unlocking and unmapping our own mapping exactly once.
            // Failures cannot be meaningfully handled in Drop; munlock on a
            // never-locked range is harmless.
            unsafe {
                if self.locked {
                    libc::munlock(raw, self.map_len);
                }
                libc::munmap(raw, self.map_len);
            }
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    //! Windows (docs/m5-plan.md step 4): `VirtualAlloc` + `VirtualLock`,
    //! the working set raised when the lock needs it, and the block
    //! excluded from Windows Error Reporting dumps. No fork on Windows, so
    //! no wipe-on-fork.
    use super::Error;
    use core::ptr::NonNull;
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{
        ERROR_NO_SYSTEM_RESOURCES, ERROR_WORKING_SET_QUOTA, GetLastError,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WerRegisterExcludedMemoryBlock, WerUnregisterExcludedMemoryBlock,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualLock, VirtualUnlock,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
    };

    /// Serialises working-set growth between threads.
    static GROW: Mutex<()> = Mutex::new(());

    pub(super) struct Mapping {
        ptr: NonNull<u8>,
        map_len: usize,
        locked: bool,
        excluded: bool,
    }

    // SAFETY: the mapping is owned exclusively by this value; the raw
    // pointer is never shared outside the borrow rules enforced by the
    // slice accessors.
    unsafe impl Send for Mapping {}
    // SAFETY: shared access only hands out `&[u8]`; mutation needs `&mut self`.
    unsafe impl Sync for Mapping {}

    fn page_size() -> Result<usize, Error> {
        let mut si = SYSTEM_INFO::default();
        // SAFETY: fills the structure; no preconditions.
        unsafe { GetSystemInfo(&raw mut si) };
        usize::try_from(si.dwPageSize)
            .ok()
            .filter(|p| *p > 0)
            .ok_or(Error::Map)
    }

    /// How often to make room before giving up.
    const TRIES: usize = 16;

    /// Lock `[ptr, ptr+len)`, growing the working set if Windows says the
    /// quota is the problem. Another thread may take the new room before this
    /// one does, so it asks for more each time, and tries again.
    fn lock(ptr: *const core::ffi::c_void, len: usize) -> Result<(), Error> {
        let try_lock = || {
            // SAFETY: the range is our own committed allocation.
            if unsafe { VirtualLock(ptr, len) } != 0 {
                return Ok(true);
            }
            // SAFETY: reads this thread's last error.
            match unsafe { GetLastError() } {
                ERROR_WORKING_SET_QUOTA => Ok(false),
                // Seen for a moment while other threads lock and release.
                ERROR_NO_SYSTEM_RESOURCES => {
                    std::thread::sleep(core::time::Duration::from_millis(1));
                    Ok(false)
                }
                _ => Err(Error::Lock),
            }
        };
        if try_lock()? {
            return Ok(());
        }
        let _g = GROW.lock().map_err(|_| Error::Lock)?;
        for n in 1..=TRIES {
            let (mut min, mut max) = (0usize, 0usize);
            // SAFETY: the current-process pseudo-handle; out pointers.
            let p = unsafe { GetCurrentProcess() };
            // SAFETY: as above.
            if unsafe { GetProcessWorkingSetSize(p, &raw mut min, &raw mut max) } == 0 {
                return Err(Error::Lock);
            }
            let grow = len.checked_mul(2 * n).ok_or(Error::TooLarge)?;
            let (min, max) = (
                min.checked_add(grow).ok_or(Error::TooLarge)?,
                max.checked_add(grow).ok_or(Error::TooLarge)?,
            );
            // SAFETY: as above; only ever grows.
            if unsafe { SetProcessWorkingSetSize(p, min, max) } == 0 {
                return Err(Error::Lock);
            }
            if try_lock()? {
                return Ok(());
            }
        }
        Err(Error::Lock)
    }

    impl Mapping {
        pub(super) fn new(len: usize) -> Result<Self, Error> {
            let ps = page_size()?;
            let map_len = len
                .checked_add(ps - 1)
                .map(|n| n / ps * ps)
                .ok_or(Error::TooLarge)?;
            let wer_len = u32::try_from(map_len).map_err(|_| Error::TooLarge)?;
            // SAFETY: a fresh private allocation with no address hint; the
            // result is checked for null before use.
            let raw = unsafe {
                VirtualAlloc(
                    core::ptr::null(),
                    map_len,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            let ptr = NonNull::new(raw.cast::<u8>()).ok_or(Error::Map)?;
            // From here on, Drop releases on any early return.
            let mut mapping = Self {
                ptr,
                map_len,
                locked: false,
                excluded: false,
            };
            if super::per_buffer_lock() {
                lock(raw, map_len)?;
                mapping.locked = true;
            }
            // SAFETY: the range is exactly our allocation. WER keeps only
            // the address; Drop unregisters it before the release.
            if unsafe { WerRegisterExcludedMemoryBlock(raw, wer_len) } < 0 {
                return Err(Error::Advise);
            }
            mapping.excluded = true;
            Ok(mapping)
        }

        pub(super) fn slice(&self, len: usize) -> &[u8] {
            let len = len.min(self.map_len);
            // SAFETY: ptr is valid for map_len bytes, committed and
            // zero-filled by VirtualAlloc, and len <= map_len.
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), len) }
        }

        pub(super) fn slice_mut(&mut self, len: usize) -> &mut [u8] {
            let len = len.min(self.map_len);
            // SAFETY: as for `slice`, and `&mut self` guarantees exclusivity.
            unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), len) }
        }

        pub(super) fn whole_mut(&mut self) -> &mut [u8] {
            self.slice_mut(self.map_len)
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            let raw = self.ptr.as_ptr().cast::<core::ffi::c_void>();
            // SAFETY: our own allocation, released exactly once, after
            // LockedBuf's Drop has wiped it. Failures can't be handled
            // here.
            unsafe {
                if self.excluded {
                    WerUnregisterExcludedMemoryBlock(raw);
                }
                if self.locked {
                    VirtualUnlock(raw, self.map_len);
                }
                VirtualFree(raw, 0, MEM_RELEASE);
            }
        }
    }
}

/// A page in a browser has no way to lock memory, no core dumps of its own and
/// no fork. With `unlocked-browser`, buffers there are ordinary memory, wiped
/// like all others when dropped. That's only for clients that show a secret on
/// a screen anyway.
#[cfg(all(
    feature = "unlocked-browser",
    target_arch = "wasm32",
    target_os = "unknown"
))]
mod sys {
    use super::Error;

    pub(super) struct Mapping(Box<[u8]>);

    impl Mapping {
        pub(super) fn new(len: usize) -> Result<Self, Error> {
            Ok(Self(vec![0; len].into_boxed_slice()))
        }
        pub(super) fn slice(&self, len: usize) -> &[u8] {
            self.0.get(..len).unwrap_or_default()
        }
        pub(super) fn slice_mut(&mut self, len: usize) -> &mut [u8] {
            self.0.get_mut(..len).unwrap_or_default()
        }
        pub(super) fn whole_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }
}

#[cfg(not(any(
    unix,
    windows,
    all(
        feature = "unlocked-browser",
        target_arch = "wasm32",
        target_os = "unknown"
    )
)))]
mod sys {
    use super::Error;

    /// No implementation for this platform: construction fails closed.
    pub(super) struct Mapping;

    #[allow(clippy::unused_self, reason = "same signatures as the Unix mapping")]
    impl Mapping {
        pub(super) fn new(_len: usize) -> Result<Self, Error> {
            Err(Error::Unsupported)
        }
        pub(super) fn slice(&self, _len: usize) -> &[u8] {
            &[]
        }
        pub(super) fn slice_mut(&mut self, _len: usize) -> &mut [u8] {
            &mut []
        }
        pub(super) fn whole_mut(&mut self) -> &mut [u8] {
            &mut []
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_refused() {
        assert_eq!(LockedBuf::new(0).unwrap_err(), Error::Empty);
    }

    #[test]
    fn overflow_is_refused() {
        assert_eq!(LockedBuf::new(usize::MAX).unwrap_err(), Error::TooLarge);
    }

    #[test]
    fn starts_zeroed_and_round_trips() {
        let mut b = LockedBuf::new(33).unwrap();
        assert_eq!(b.len(), 33);
        assert!(b.as_slice().iter().all(|x| *x == 0));
        b.as_mut_slice().copy_from_slice(&[7u8; 33]);
        assert_eq!(b.as_slice(), &[7u8; 33]);
    }

    #[test]
    fn from_slice_copies() {
        let b = LockedBuf::from_slice(b"secret").unwrap();
        assert_eq!(b.as_slice(), b"secret");
    }

    #[test]
    fn debug_is_redacted() {
        let b = LockedBuf::from_slice(b"hunter2").unwrap();
        let s = format!("{b:?}");
        assert!(!s.contains("hunter2"));
        assert!(s.contains("redacted"));
    }

    #[test]
    fn large_multi_page_buffer() {
        let b = LockedBuf::new(3 * 4096 + 1).unwrap();
        assert_eq!(b.as_slice().len(), 3 * 4096 + 1);
    }

    /// Threads that all need more room at once must not take it from each
    /// other. Windows gives a process little to begin with, and keeps at most
    /// 512 blocks out of error reports. Elsewhere the limit is fixed, so this
    /// stays small.
    #[test]
    fn many_threads_lock_at_once() {
        let each = if cfg!(windows) { 25 } else { 4 };
        let start = std::sync::Barrier::new(16);
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    start.wait();
                    let held: Vec<_> = (0..each).map(|_| LockedBuf::new(32).unwrap()).collect();
                    assert_eq!(held.len(), each);
                });
            }
        });
    }

    /// Rule 1: the mapping is locked, dump-excluded and wipe-on-fork, as
    /// the kernel reports it in smaps (`dd` = dontdump, `wf` = wipeonfork).
    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_reports_lock_dontdump_wipeonfork() {
        let b = LockedBuf::from_slice(&[0x5a; 100]).unwrap();
        let addr = b.as_slice().as_ptr() as usize;
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut lines = smaps.lines();
        let mut found = false;
        let mut checked = false;
        while let Some(l) = lines.next() {
            let Some((range, _)) = l.split_once(' ') else {
                continue;
            };
            let Some((lo, hi)) = range.split_once('-') else {
                continue;
            };
            let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
            else {
                continue;
            };
            if !(lo..hi).contains(&addr) {
                continue;
            }
            found = true;
            let mut locked = None;
            for l in lines.by_ref() {
                if let Some(v) = l.strip_prefix("Locked:") {
                    locked = v
                        .split_whitespace()
                        .next()
                        .and_then(|k| k.parse::<u64>().ok());
                }
                if let Some(flags) = l.strip_prefix("VmFlags:") {
                    let flags: Vec<&str> = flags.split_whitespace().collect();
                    assert!(flags.contains(&"dd"), "not dontdump: {flags:?}");
                    assert!(flags.contains(&"wf"), "not wipeonfork: {flags:?}");
                    if per_buffer_lock() {
                        assert!(flags.contains(&"lo"), "not locked: {flags:?}");
                        assert!(locked.unwrap_or(0) >= 4, "Locked: {locked:?} kB");
                    }
                    checked = true;
                    break;
                }
            }
            break;
        }
        assert!(found, "mapping not in smaps");
        assert!(checked, "no VmFlags line for the mapping");
    }

    /// Rule 1: a forked child sees zeros where the parent's secret is.
    #[cfg(any(target_os = "linux", target_os = "openbsd"))]
    #[test]
    #[allow(unsafe_code)]
    fn forked_child_sees_zeros() {
        let b = LockedBuf::from_slice(&[0xa5; 64]).unwrap();
        let p = b.as_slice().as_ptr();
        // SAFETY: the child only reads memory and calls _exit: no
        // allocation, locks or unwinding after fork.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let mut all_zero = true;
            for i in 0..64 {
                // SAFETY: the mapping exists in the child (zero-filled).
                if unsafe { core::ptr::read_volatile(p.add(i)) } != 0 {
                    all_zero = false;
                }
            }
            // SAFETY: _exit is async-signal-safe.
            unsafe { libc::_exit(i32::from(!all_zero)) };
        }
        let mut status = 0;
        // SAFETY: waiting for our own child.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(rc, pid);
        assert!(libc::WIFEXITED(status), "child status {status}");
        assert_eq!(libc::WEXITSTATUS(status), 0, "child saw the secret");
        assert_eq!(b.as_slice(), &[0xa5; 64], "parent keeps its copy");
    }

    /// Rule 1 on macOS: a forked child has no mapping where the parent's
    /// secret is, so reading it kills the child with a fault; it never
    /// sees the bytes.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(unsafe_code)]
    fn forked_child_cannot_read_the_secret() {
        let b = LockedBuf::from_slice(&[0xa5; 64]).unwrap();
        let p = b.as_slice().as_ptr();
        // SAFETY: the child only reads memory and calls _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: deliberately touching the range; a fault ends the child.
            let v = unsafe { core::ptr::read_volatile(p) };
            // SAFETY: _exit is async-signal-safe.
            unsafe { libc::_exit(if v == 0xa5 { 2 } else { 3 }) };
        }
        let mut status = 0;
        // SAFETY: waiting for our own child.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(rc, pid);
        assert!(
            libc::WIFSIGNALED(status),
            "child was not stopped by a fault: status {status}"
        );
        assert_eq!(b.as_slice(), &[0xa5; 64], "parent keeps its copy");
    }
}
