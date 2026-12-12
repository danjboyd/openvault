//! Run a child under a write-restricted copy of this process's token
//! (DECISIONS N66; spec "restricted service token", N48).
//!
//! The service keeps the unrestricted service SID, which the Platform
//! Crypto Provider needs, and becomes the TPM broker; the agent proper
//! runs as this child. Its token is what the Service Control Manager
//! would give a `SERVICE_SID_TYPE_RESTRICTED` service: the same user,
//! groups and privileges, made write-restricted, with the restricting
//! SIDs the account itself, Everyone, `WRITE RESTRICTED` and the logon
//! SID. A write is then allowed only where the object's DACL grants it
//! to one of those as well (the agent writes nothing at run time).
//! `CreateProcessAsUserW` needs no privilege for a restricted copy of the
//! caller's own primary token.
//!
//! The child's standard input and output are an anonymous pipe pair to
//! the broker; standard error is the parent's, or `NUL`. Only those three
//! handles are inherited (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). The child
//! is in a job that kills it when the broker goes away.
#![allow(
    unsafe_code,
    reason = "FFI to the Win32 token, process and job APIs; each block is documented"
)]

use crate::sec::{Handle, Local, Sid, last, token_user, wide};
use core::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, GetTokenInformation, IsTokenRestricted, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_QUERY,
    TokenGroups, WRITE_RESTRICTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessAsUserW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};

/// `SE_GROUP_LOGON_ID` (winnt.h), as the flag it is; windows-sys has it
/// as an `i32` in a feature this crate doesn't otherwise need.
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// A running restricted child.
pub struct Child {
    /// Writes to the child's standard input.
    pub to_child: File,
    /// Reads the child's standard output.
    pub from_child: File,
    process: Handle,
    job: Handle,
}

impl core::fmt::Debug for Child {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Child").finish_non_exhaustive()
    }
}

/// The waitable part of a [`Child`], once its pipes are handed out.
pub struct Process {
    process: Handle,
    job: Handle,
}

impl core::fmt::Debug for Process {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Process").finish_non_exhaustive()
    }
}

// SAFETY: process and job handles may be used from any thread.
unsafe impl Send for Process {}
// SAFETY: as above; every call on them is thread-safe.
unsafe impl Sync for Process {}

impl Child {
    /// Split into the two pipe ends and the process.
    #[must_use]
    pub fn split(self) -> (File, File, Process) {
        (
            self.to_child,
            self.from_child,
            Process {
                process: self.process,
                job: self.job,
            },
        )
    }
}

impl Process {
    /// Wait for the child to exit; its exit code.
    ///
    /// # Errors
    /// If the wait fails.
    pub fn wait(&self) -> io::Result<u32> {
        // SAFETY: our process handle.
        if unsafe { WaitForSingleObject(self.process.0, INFINITE) } != WAIT_OBJECT_0 {
            return Err(last());
        }
        let mut code = 0u32;
        // SAFETY: as above; `code` is an out pointer.
        if unsafe { GetExitCodeProcess(self.process.0, &raw mut code) } == 0 {
            return Err(last());
        }
        Ok(code)
    }

    /// Stop the child (and anything it started).
    pub fn kill(&self) {
        // SAFETY: our job handle. Failure leaves KILL_ON_JOB_CLOSE.
        unsafe { TerminateJobObject(self.job.0, 1) };
    }
}

fn well_known(s: &str) -> io::Result<Sid> {
    let w = wide(s);
    let mut p: *mut c_void = core::ptr::null_mut();
    // SAFETY: a NUL-terminated string; Windows allocates `p`.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &raw mut p) } == 0 {
        return Err(last());
    }
    let p = Local(p);
    // SAFETY: a valid SID Windows just made.
    unsafe { Sid::copy(p.0) }
}

fn logon_sid(token: HANDLE) -> io::Result<Sid> {
    let mut len = 0u32;
    // SAFETY: a size query.
    unsafe { GetTokenInformation(token, TokenGroups, core::ptr::null_mut(), 0, &raw mut len) };
    if len == 0 {
        return Err(last());
    }
    let mut buf = vec![0u64; usize::try_from(len).unwrap_or(0).div_ceil(8)];
    // SAFETY: `buf` holds `len` bytes, 8-aligned.
    if unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            buf.as_mut_ptr().cast(),
            len,
            &raw mut len,
        )
    } == 0
    {
        return Err(last());
    }
    let groups = buf.as_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: TOKEN_GROUPS is a count and that many SID_AND_ATTRIBUTES,
    // all inside `buf`, which outlives this loop.
    unsafe {
        let n = usize::try_from((*groups).GroupCount).unwrap_or(0);
        let first = (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>();
        for i in 0..n {
            let g = first.add(i).read();
            if g.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID {
                return Sid::copy(g.Sid);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no logon SID in the token",
    ))
}

/// The write-restricted copy of this process's primary token.
fn restricted_token() -> io::Result<Handle> {
    let mut t: HANDLE = core::ptr::null_mut();
    // SAFETY: the current-process pseudo-handle; `t` is an out pointer.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
            &raw mut t,
        )
    } == 0
    {
        return Err(last());
    }
    let t = Handle(t);
    let sids = [
        token_user(t.0)?,
        well_known("S-1-1-0")?,  // Everyone
        well_known("S-1-5-33")?, // WRITE RESTRICTED
        logon_sid(t.0)?,
    ];
    let restrict: Vec<SID_AND_ATTRIBUTES> = sids
        .iter()
        .map(|s| SID_AND_ATTRIBUTES {
            Sid: s.as_psid(),
            Attributes: 0,
        })
        .collect();
    let mut r: HANDLE = core::ptr::null_mut();
    // SAFETY: `restrict` points at SIDs in `sids`, alive for the call.
    if unsafe {
        CreateRestrictedToken(
            t.0,
            WRITE_RESTRICTED,
            0,
            core::ptr::null(),
            0,
            core::ptr::null(),
            u32::try_from(restrict.len()).unwrap_or(0),
            restrict.as_ptr(),
            &raw mut r,
        )
    } == 0
    {
        return Err(last());
    }
    Ok(Handle(r))
}

/// Whether this process runs under a restricted token (one with
/// restricting SIDs, as [`spawn`] makes). The child checks it before it
/// serves, so a launch that went wrong can't run it unrestricted.
///
/// # Errors
/// If the token can't be opened.
pub fn is_restricted() -> io::Result<bool> {
    let mut t: HANDLE = core::ptr::null_mut();
    // SAFETY: the current-process pseudo-handle; `t` is an out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut t) } == 0 {
        return Err(last());
    }
    let t = Handle(t);
    // SAFETY: a token handle opened for query.
    Ok(unsafe { IsTokenRestricted(t.0) } != 0)
}

/// An anonymous pipe: `(read, write)`, both inheritable.
fn pipe() -> io::Result<(Handle, Handle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: core::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let (mut r, mut w): (HANDLE, HANDLE) = (core::ptr::null_mut(), core::ptr::null_mut());
    // SAFETY: out pointers and a valid SECURITY_ATTRIBUTES.
    if unsafe { CreatePipe(&raw mut r, &raw mut w, &raw const sa, 0) } == 0 {
        return Err(last());
    }
    Ok((Handle(r), Handle(w)))
}

fn no_inherit(h: &Handle) -> io::Result<()> {
    // SAFETY: a handle we own.
    if unsafe { SetHandleInformation(h.0, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(last());
    }
    Ok(())
}

/// An inheritable handle for the child's standard error: a copy of ours,
/// or `NUL` when we have none (a service).
fn child_stderr() -> io::Result<Handle> {
    // SAFETY: plain call.
    let ours = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if !ours.is_null() && ours != INVALID_HANDLE_VALUE {
        let mut dup: HANDLE = core::ptr::null_mut();
        // SAFETY: our own handle, duplicated into ourselves, inheritable.
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                ours,
                GetCurrentProcess(),
                &raw mut dup,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        } != 0
        {
            return Ok(Handle(dup));
        }
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: core::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let nul = wide("NUL");
    // SAFETY: a NUL-terminated name and a valid SECURITY_ATTRIBUTES.
    let h = unsafe {
        CreateFileW(
            nul.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &raw const sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(last());
    }
    Ok(Handle(h))
}

/// A job that kills its processes when its last handle closes.
fn job() -> io::Result<Handle> {
    // SAFETY: no name, default security.
    let j = Handle(unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) });
    if j.0.is_null() {
        return Err(last());
    }
    // SAFETY: an all-zero structure is valid; flags set below.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { core::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    // SAFETY: `info` is the structure the class names, read during the call.
    if unsafe {
        SetInformationJobObject(
            j.0,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
        )
    } == 0
    {
        return Err(last());
    }
    Ok(j)
}

/// A thread attribute list holding one handle list, freed on drop.
struct Attrs {
    buf: Vec<u64>,
    handles: Box<[HANDLE; 3]>,
}

impl Attrs {
    fn new(handles: [HANDLE; 3]) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a size query (it fails with ERROR_INSUFFICIENT_BUFFER).
        unsafe { InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &raw mut size) };
        if size == 0 {
            return Err(last());
        }
        let mut a = Self {
            buf: vec![0u64; size.div_ceil(8)],
            handles: Box::new(handles),
        };
        // SAFETY: `buf` holds `size` bytes, 8-aligned.
        if unsafe { InitializeProcThreadAttributeList(a.list(), 1, 0, &raw mut size) } == 0 {
            return Err(last());
        }
        // SAFETY: `handles` is boxed, so it stays put for as long as the
        // list (which points at it) lives.
        if unsafe {
            UpdateProcThreadAttribute(
                a.list(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                a.handles.as_ptr().cast(),
                size_of::<[HANDLE; 3]>(),
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        } == 0
        {
            let e = last();
            // SAFETY: initialised above.
            unsafe { DeleteProcThreadAttributeList(a.list()) };
            a.buf.clear();
            return Err(e);
        }
        Ok(a)
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }
}

impl Drop for Attrs {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            // SAFETY: initialised in `new`, deleted once.
            unsafe { DeleteProcThreadAttributeList(self.list()) };
        }
    }
}

/// Quote one argument for `CommandLineToArgvW` / the C runtime.
fn quote(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes = slashes.saturating_add(1),
            '"' => {
                out.extend(core::iter::repeat_n(
                    '\\',
                    slashes.saturating_mul(2).saturating_add(1),
                ));
                out.push('"');
                slashes = 0;
            }
            c => {
                out.extend(core::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(core::iter::repeat_n('\\', slashes.saturating_mul(2)));
    out.push('"');
}

/// Start `exe` with `args` under the restricted token, suspended until it
/// is in its job. See the module documentation.
///
/// # Errors
/// Any Win32 failure on the way; nothing is left running.
pub fn spawn(exe: &Path, args: &[&str]) -> io::Result<Child> {
    let exe_s = exe
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
    let mut cmd = String::new();
    quote(exe_s, &mut cmd);
    for a in args {
        cmd.push(' ');
        quote(a, &mut cmd);
    }
    let mut cmd_w = wide(&cmd);
    let exe_w = wide(exe_s);

    let token = restricted_token()?;
    let (child_in, to_child) = pipe()?;
    let (from_child, child_out) = pipe()?;
    no_inherit(&to_child)?;
    no_inherit(&from_child)?;
    let err = child_stderr()?;
    let job = job()?;
    let mut attrs = Attrs::new([child_in.0, child_out.0, err.0])?;

    // SAFETY: all-zero is a valid STARTUPINFOEXW; fields set below.
    let mut si: STARTUPINFOEXW = unsafe { core::mem::zeroed() };
    si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = child_in.0;
    si.StartupInfo.hStdOutput = child_out.0;
    si.StartupInfo.hStdError = err.0;
    si.lpAttributeList = attrs.list();
    // SAFETY: all-zero is a valid out structure.
    let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
    // SAFETY: NUL-terminated strings (`cmd_w` writable, as the API wants);
    // `si` and its attribute list live until the call returns; only the
    // three listed handles are inherited.
    if unsafe {
        CreateProcessAsUserW(
            token.0,
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
            core::ptr::null(),
            core::ptr::null(),
            (&raw const si).cast(),
            &raw mut pi,
        )
    } == 0
    {
        return Err(last());
    }
    let process = Handle(pi.hProcess);
    let thread = Handle(pi.hThread);
    // SAFETY: the job and the new, still suspended process are ours.
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
        let e = last();
        // SAFETY: as above; it never ran.
        unsafe { TerminateJobObject(job.0, 1) };
        // SAFETY: not in the job: stop it directly.
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess(process.0, 1) };
        return Err(e);
    }
    // SAFETY: the new process's main thread.
    if unsafe { ResumeThread(thread.0) } == u32::MAX {
        let e = last();
        // SAFETY: our job.
        unsafe { TerminateJobObject(job.0, 1) };
        return Err(e);
    }
    drop((child_in, child_out, err, attrs));
    // SAFETY: we own these pipe ends; each becomes one File.
    let (to_child, from_child) = unsafe {
        let t = File::from_raw_handle(to_child.0);
        let f = File::from_raw_handle(from_child.0);
        core::mem::forget((to_child, from_child));
        (t, f)
    };
    Ok(Child {
        to_child,
        from_child,
        process,
        job,
    })
}
