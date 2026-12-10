//! The local protocol's transport on Windows: the named pipe
//! `\\.\pipe\vault-agent` (docs/m5-service.md, "The pipe").
//!
//! * **Server** ([`PipeServer`]): every instance carries the same security
//!   descriptor: owner = the agent's own account; full control for `SYSTEM`
//!   and that account; read, write and read-control for `vault-clients`;
//!   remote clients rejected by the pipe mode. No deny for the `NETWORK`
//!   group: remote clients are already refused, and that deny only shut
//!   out local processes started over ssh or `WinRM` (DECISIONS N41).
//!   Clients get no `FILE_APPEND_DATA`, which on a pipe means "create an
//!   instance", so they can't add instances of their own. The first
//!   instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the agent
//!   refuses to start if anyone already holds the name, and the server
//!   always keeps one unconnected instance, so the name is never free while
//!   it runs.
//! * **Caller** ([`client_identity`]): the account comes from the client's
//!   own token (`ImpersonateNamedPipeClient` at identification level, read
//!   through the effective-token pseudo-handle, then back to ourselves).
//!   The executable comes from the client's process ID, recorded once at
//!   connect: the service account usually can't open another user's
//!   process, so it is often empty, and a policy rule naming an
//!   executable then denies. On Windows, write policy by account.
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

use crate::sec::{
    Handle, Local, account_name, account_sid, descriptor, last, local_group_sid, own_sid_string,
    sid_string, token_user, wide,
};
use core::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::{
    ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, RevertToSelf, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// The agent's pipe.
pub const DEFAULT_PIPE: &str = r"\\.\pipe\vault-agent";
/// The account the agent service runs as (its virtual service account).
pub const DEFAULT_AGENT_ACCOUNT: &str = r"NT SERVICE\vault-agent";
/// The local group whose members may use the pipe.
pub const DEFAULT_CLIENTS_GROUP: &str = "vault-clients";

/// `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL |
/// SYNCHRONIZE`: no `FILE_APPEND_DATA` (create a pipe instance). Granted
/// to clients, and exactly what [`connect`] asks for (`READ_CONTROL` for
/// the owner check).
const CLIENT_ACCESS_MASK: u32 = 0x0012_0083;
const CLIENT_ACCESS: &str = "0x120083";

/// Only local pipes: for `\\host\pipe\…` a remote administrator could
/// set any owner, and opening it would send our credentials over SMB.
fn check_local_name(name: &str) -> io::Result<()> {
    let prefix = r"\\.\pipe\";
    let ok = name.len() > prefix.len()
        && name
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix));
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name}: not a local pipe name (\\\\.\\pipe\\…)"),
        ))
    }
}
/// Pipe buffer sizes; a frame is at most 64 KiB plus header.
const BUFFER: u32 = 1 << 16;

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
        let owner = own_sid_string()?;
        check_local_name(name)?;
        let clients = sid_string(&local_group_sid(clients_group)?)?;
        // Deny first (canonical order); protected, so nothing inherits.
        let sd = descriptor(&format!(
            "O:{owner}D:P(A;;FA;;;SY)(A;;FA;;;{owner})(A;;{CLIENT_ACCESS};;;{clients})"
        ))?;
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
        // SAFETY: reads this thread's last error, before anything else.
        let err = unsafe { GetLastError() };
        let connected = ok != 0 || err == ERROR_PIPE_CONNECTED;
        // A fresh instance first, so the name is never without one.
        let next = create(&self.name, &self.sd, false)?;
        let conn = core::mem::replace(&mut self.pending, next);
        if connected {
            Ok(File::from(conn))
        } else {
            Err(io::Error::from_raw_os_error(
                i32::try_from(err).unwrap_or(i32::MAX),
            ))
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
    // GetCurrentThreadEffectiveToken() (an inline function in the SDK
    // headers): the pseudo-handle -6, which reads the impersonation token
    // without opening it, so no access check against the client token's
    // DACL (which usually doesn't name our service SID).
    let effective: HANDLE = core::ptr::without_provenance_mut(usize::MAX - 5);
    let user = token_user(effective);
    // SAFETY: ends the impersonation. If it fails this thread would go on
    // as the client: stop the process instead (fail closed).
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    let account = account_name(&user?)?;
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
    check_local_name(name)?;
    // Exactly the rights the pipe grants clients: `read(true)` and
    // `write(true)` would ask for GENERIC_READ | GENERIC_WRITE, which
    // includes rights clients don't have, and every open would fail.
    let f = std::fs::OpenOptions::new()
        .access_mode(CLIENT_ACCESS_MASK)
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
