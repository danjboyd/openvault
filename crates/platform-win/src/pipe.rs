//! The local protocol's transport on Windows: the named pipe
//! `\\.\pipe\vault-agent` (docs/m5-service.md, "The pipe").
//!
//! * **Server** ([`PipeServer`]): every instance carries the same security
//!   descriptor: owner = the agent's own account; full control for `SYSTEM`
//!   and that account; read, write and read-control for `vault-clients`;
//!   network logons denied, and remote clients rejected by the pipe mode.
//!   Clients get no `FILE_APPEND_DATA`, which on a pipe means "create an
//!   instance", so they can't add instances of their own. The first
//!   instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the agent
//!   refuses to start if anyone already holds the name, and the server
//!   always keeps one unconnected instance, so the name is never free while
//!   it runs.
//! * **Caller** ([`client_identity`]): the account comes from the client's
//!   own token (`ImpersonateNamedPipeClient` at identification level, then
//!   back to ourselves); the executable, advisory as on Linux, from the
//!   client's process ID.
//! * **Client** ([`connect`]): opens at identification level only (a
//!   server can't act as the client), then checks that the pipe's owner is
//!   the agent's account before sending anything. A process that created
//!   the pipe first can only make itself the owner, so a squatter fails
//!   that check. This reads the pipe object's owner rather than opening the
//!   server's process, which an ordinary account can't do to a service.
//!
//! Not yet run on Windows (docs/m5-plan.md, W4).
#![allow(
    unsafe_code,
    reason = "FFI to the Win32 pipe and security APIs; each block is documented"
)]

use core::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountNameW, LookupAccountSidW,
    OWNER_SECURITY_INFORMATION, RevertToSelf, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
    SID_NAME_USE, TOKEN_QUERY, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// The agent's pipe.
pub const DEFAULT_PIPE: &str = r"\\.\pipe\vault-agent";
/// The account the agent service runs as (its virtual service account).
pub const DEFAULT_AGENT_ACCOUNT: &str = r"NT SERVICE\vault-agent";
/// The local group whose members may use the pipe.
pub const DEFAULT_CLIENTS_GROUP: &str = "vault-clients";

/// `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL |
/// SYNCHRONIZE`: no `FILE_APPEND_DATA` (create a pipe instance).
const CLIENT_ACCESS: &str = "0x120083";
/// Pipe buffer sizes; a frame is at most 64 KiB plus header.
const BUFFER: u32 = 1 << 16;

fn last() -> io::Error {
    io::Error::last_os_error()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Memory Windows allocated with `LocalAlloc`, freed on drop.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the API that returned it, freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// A Win32 handle, closed on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: an open handle we own, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// A SID, copied into memory we own (`u64`s, for alignment).
struct Sid(Vec<u64>);

impl Sid {
    fn as_psid(&self) -> *mut c_void {
        self.0.as_ptr().cast_mut().cast()
    }

    /// Copy the SID at `p`.
    ///
    /// # Safety
    /// `p` must point to a valid SID.
    unsafe fn copy(p: *mut c_void) -> io::Result<Self> {
        // SAFETY: the caller promises a valid SID.
        if unsafe { IsValidSid(p) } == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: as above.
        let len = usize::try_from(unsafe { GetLengthSid(p) })
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let mut v = vec![0u64; len.div_ceil(8)];
        // SAFETY: `p` has `len` readable bytes; `v` has at least `len`.
        unsafe { core::ptr::copy_nonoverlapping(p.cast::<u8>(), v.as_mut_ptr().cast::<u8>(), len) };
        Ok(Self(v))
    }

    fn equals(&self, other: *mut c_void) -> bool {
        // SAFETY: both are valid SIDs (ours checked at copy; `other` from
        // GetSecurityInfo).
        unsafe { EqualSid(self.as_psid(), other) != 0 }
    }
}

/// The SID of the account or group `name`.
fn account_sid(name: &str) -> io::Result<Sid> {
    let w = wide(name);
    let (mut cb_sid, mut cch_dom, mut use_) = (0u32, 0u32, 0 as SID_NAME_USE);
    // SAFETY: a size query: null buffers with zero sizes.
    unsafe {
        LookupAccountNameW(
            core::ptr::null(),
            w.as_ptr(),
            core::ptr::null_mut(),
            &raw mut cb_sid,
            core::ptr::null_mut(),
            &raw mut cch_dom,
            &raw mut use_,
        )
    };
    if cb_sid == 0 {
        return Err(last());
    }
    let mut sid = vec![0u64; usize::try_from(cb_sid).unwrap_or(0).div_ceil(8)];
    let mut dom = vec![0u16; usize::try_from(cch_dom).unwrap_or(0).max(1)];
    // SAFETY: buffers of the sizes the first call asked for.
    let ok = unsafe {
        LookupAccountNameW(
            core::ptr::null(),
            w.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut cb_sid,
            dom.as_mut_ptr(),
            &raw mut cch_dom,
            &raw mut use_,
        )
    };
    if ok == 0 {
        return Err(last());
    }
    Ok(Sid(sid))
}

/// A wide, NUL-terminated string at `p`, as UTF-8.
///
/// # Safety
/// `p` must point to a NUL-terminated UTF-16 string.
unsafe fn from_wide(p: *const u16) -> String {
    let mut n = 0usize;
    // SAFETY: the caller promises a terminator; we stop at it.
    while unsafe { *p.add(n) } != 0 {
        n = n.saturating_add(1);
    }
    // SAFETY: `n` u16s before the terminator are readable.
    String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, n) })
}

fn sid_string(sid: &Sid) -> io::Result<String> {
    let mut p: *mut u16 = core::ptr::null_mut();
    // SAFETY: a valid SID; Windows allocates the string.
    if unsafe { ConvertSidToStringSidW(sid.as_psid(), &raw mut p) } == 0 {
        return Err(last());
    }
    let _free = Local(p.cast());
    // SAFETY: a NUL-terminated string from ConvertSidToStringSidW.
    Ok(unsafe { from_wide(p) })
}

/// `DOMAIN\name` for a SID.
fn account_name(sid: &Sid) -> io::Result<String> {
    let (mut cch_name, mut cch_dom, mut use_) = (0u32, 0u32, 0 as SID_NAME_USE);
    // SAFETY: a size query.
    unsafe {
        LookupAccountSidW(
            core::ptr::null(),
            sid.as_psid(),
            core::ptr::null_mut(),
            &raw mut cch_name,
            core::ptr::null_mut(),
            &raw mut cch_dom,
            &raw mut use_,
        )
    };
    if cch_name == 0 {
        return Err(last());
    }
    let mut name = vec![0u16; usize::try_from(cch_name).unwrap_or(0)];
    let mut dom = vec![0u16; usize::try_from(cch_dom).unwrap_or(0).max(1)];
    // SAFETY: buffers of the sizes asked for.
    let ok = unsafe {
        LookupAccountSidW(
            core::ptr::null(),
            sid.as_psid(),
            name.as_mut_ptr(),
            &raw mut cch_name,
            dom.as_mut_ptr(),
            &raw mut cch_dom,
            &raw mut use_,
        )
    };
    if ok == 0 {
        return Err(last());
    }
    let take = |v: &[u16], n: u32| {
        String::from_utf16_lossy(v.get(..usize::try_from(n).unwrap_or(0)).unwrap_or(&[]))
    };
    let (name, dom) = (take(&name, cch_name), take(&dom, cch_dom));
    Ok(if dom.is_empty() {
        name
    } else {
        format!("{dom}\\{name}")
    })
}

/// The user SID of an access token.
fn token_user(token: &Handle) -> io::Result<Sid> {
    let mut len = 0u32;
    // SAFETY: a size query.
    unsafe { GetTokenInformation(token.0, TokenUser, core::ptr::null_mut(), 0, &raw mut len) };
    if len == 0 {
        return Err(last());
    }
    let mut buf = vec![0u64; usize::try_from(len).unwrap_or(0).div_ceil(8)];
    // SAFETY: `buf` holds `len` bytes, 8-aligned.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &raw mut len,
        )
    } == 0
    {
        return Err(last());
    }
    // SAFETY: TOKEN_USER starts with one SID_AND_ATTRIBUTES whose SID
    // points into `buf`, which is still alive.
    unsafe {
        let sa = buf.as_ptr().cast::<SID_AND_ATTRIBUTES>().read();
        Sid::copy(sa.Sid)
    }
}

/// This process's own account.
fn own_account() -> io::Result<Sid> {
    let mut t: HANDLE = core::ptr::null_mut();
    // SAFETY: the current-process pseudo-handle; `t` is an out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut t) } == 0 {
        return Err(last());
    }
    token_user(&Handle(t))
}

/// The server end: hands out one connected pipe instance per client.
pub struct PipeServer {
    name: Vec<u16>,
    sd: Local,
    pending: OwnedHandle,
}

impl core::fmt::Debug for PipeServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PipeServer").finish_non_exhaustive()
    }
}

impl PipeServer {
    /// Create the pipe `name` for members of `clients_group`.
    ///
    /// # Errors
    /// If the group doesn't exist, or the name is already taken (by an
    /// earlier agent, or a squatter).
    pub fn bind(name: &str, clients_group: &str) -> io::Result<Self> {
        let owner = sid_string(&own_account()?)?;
        let clients = sid_string(&account_sid(clients_group)?)?;
        // Deny first (canonical order); protected, so nothing inherits.
        let sddl = format!(
            "O:{owner}D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;{owner})(A;;{CLIENT_ACCESS};;;{clients})"
        );
        let w = wide(&sddl);
        let mut sd: *mut c_void = core::ptr::null_mut();
        // SAFETY: a NUL-terminated SDDL string; Windows allocates `sd`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last());
        }
        let sd = Local(sd);
        let name = wide(name);
        let pending = create(&name, &sd, true)?;
        Ok(Self { name, sd, pending })
    }

    /// Wait for the next client and return its connection.
    ///
    /// # Errors
    /// I/O errors; the server stays usable.
    pub fn accept(&mut self) -> io::Result<File> {
        let h = self.pending.as_raw_handle();
        // SAFETY: an unconnected pipe instance we own; synchronous wait.
        let ok = unsafe { ConnectNamedPipe(h, core::ptr::null_mut()) };
        // SAFETY: reads this thread's last error.
        let connected = ok != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        // A fresh instance first, so the name is never without one.
        let next = create(&self.name, &self.sd, false)?;
        let conn = core::mem::replace(&mut self.pending, next);
        if connected {
            Ok(File::from(conn))
        } else {
            Err(last())
        }
    }
}

fn create(name: &[u16], sd: &Local, first: bool) -> io::Result<OwnedHandle> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let open = PIPE_ACCESS_DUPLEX
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    // SAFETY: `name` is NUL-terminated; `sa` and the descriptor it points
    // to outlive the call.
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            &raw const sa,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(last());
    }
    // SAFETY: a fresh handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// Who is on the other end of a server-side pipe connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// `DOMAIN\name`, from the client's token.
    pub account: String,
    /// The client's process ID, as the pipe recorded it at connect.
    pub pid: u32,
    /// The client's executable path; empty if Windows won't say (a
    /// policy rule naming an executable then denies).
    pub exe: String,
}

/// Identify the client of a connection from [`PipeServer::accept`].
///
/// # Errors
/// If the client connected anonymously or its token can't be read.
pub fn client_identity(pipe: &File) -> io::Result<Peer> {
    let h = pipe.as_raw_handle();
    // SAFETY: a connected server-side pipe handle.
    if unsafe { ImpersonateNamedPipeClient(h) } == 0 {
        return Err(last());
    }
    let mut t: HANDLE = core::ptr::null_mut();
    // SAFETY: this thread is impersonating; open its token checked against
    // our own context (`openasself`).
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut t) };
    let err = last();
    // SAFETY: ends the impersonation. If it fails this thread would go on
    // as the client: stop the process instead (fail closed).
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    if opened == 0 {
        return Err(err);
    }
    let account = account_name(&token_user(&Handle(t))?)?;
    let mut pid = 0u32;
    // SAFETY: a connected server-side pipe handle; `pid` an out pointer.
    if unsafe { GetNamedPipeClientProcessId(h, &raw mut pid) } == 0 {
        return Err(last());
    }
    Ok(Peer {
        account,
        pid,
        exe: exe_path(pid),
    })
}

fn exe_path(pid: u32) -> String {
    // SAFETY: plain call; a null result is checked.
    let p = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
    if p.0.is_null() {
        return String::new();
    }
    let mut buf = vec![0u16; 32_768];
    let mut n = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` holds `n` u16s.
    if unsafe { QueryFullProcessImageNameW(p.0, 0, buf.as_mut_ptr(), &raw mut n) } == 0 {
        return String::new();
    }
    String::from_utf16_lossy(buf.get(..usize::try_from(n).unwrap_or(0)).unwrap_or(&[]))
}

/// Connect to the agent's pipe `name`, and check that it belongs to
/// `agent_account` before returning it.
///
/// # Errors
/// I/O errors; [`io::ErrorKind::PermissionDenied`] if someone else owns
/// the pipe.
pub fn connect(name: &str, agent_account: &str) -> io::Result<File> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name)?;
    let expected = account_sid(agent_account)?;
    let mut owner: *mut c_void = core::ptr::null_mut();
    let mut sd: *mut c_void = core::ptr::null_mut();
    // SAFETY: an open pipe handle (we hold READ_CONTROL); `owner` points
    // into `sd`, which Windows allocates and we free after the comparison.
    let rc = unsafe {
        GetSecurityInfo(
            f.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut sd,
        )
    };
    let _free = Local(sd);
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(i32::MAX),
        ));
    }
    if owner.is_null() || !expected.equals(owner) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{name} is not owned by {agent_account}"),
        ));
    }
    Ok(f)
}
