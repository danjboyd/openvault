//! The agent's state directory and files on Windows (docs/m5-service.md,
//! "Files").
//!
//! Every object gets a protected DACL naming `SYSTEM`, Administrators and
//! the agent's service SID (`NT SERVICE\vault-agent`) explicitly, owned by
//! Administrators: never the account running the command, which during
//! `enroll` is an administrator's own user. The service must therefore be
//! installed before enrolling.
//!
//! Ordinary users can create folders under `%ProgramData%`, so the state
//! directory and its parent are opened without following reparse points
//! and must be owned by `SYSTEM`, Administrators or `TrustedInstaller`: a
//! folder or junction an attacker made first is refused, not adopted.
#![allow(
    unsafe_code,
    reason = "FFI to the Win32 file and security APIs; each block is documented"
)]

use crate::sec::{Handle, Local, Sid, account_sid, agent_object_sddl, descriptor, last, wide};
use core::ffi::c_void;
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    WRITE_OWNER,
};

fn path_wide(p: &Path) -> io::Result<Vec<u16>> {
    let s = p
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
    Ok(wide(s))
}

fn attributes(sd: &Local) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    }
}

/// A well-known SID from its SDDL alias (`SY`, `BA`).
fn well_known(alias: &str) -> io::Result<Local> {
    let w = wide(alias);
    let mut p: *mut c_void = core::ptr::null_mut();
    // SAFETY: a NUL-terminated string; Windows allocates the SID.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &raw mut p) } == 0 {
        return Err(last());
    }
    Ok(Local(p))
}

/// Open a directory without following a reparse point, and check it: a
/// real directory, owned by `SYSTEM`, Administrators or `TrustedInstaller`.
fn open_trusted_dir(dir: &Path, access: u32) -> io::Result<Handle> {
    let w = path_wide(dir)?;
    // SAFETY: `w` is NUL-terminated; no security attributes; the flags
    // open the directory itself, not a reparse target.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(last());
    }
    let h = Handle(h);
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: an open handle; `info` an out pointer.
    if unsafe { GetFileInformationByHandle(h.0, &raw mut info) } == 0 {
        return Err(last());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a reparse point or not a directory", dir.display()),
        ));
    }
    let mut owner: *mut c_void = core::ptr::null_mut();
    let mut sd: *mut c_void = core::ptr::null_mut();
    // SAFETY: an open handle with READ_CONTROL; `owner` points into `sd`,
    // freed after the comparison.
    let rc = unsafe {
        GetSecurityInfo(
            h.0,
            SE_FILE_OBJECT,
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
    let (sy, ba) = (well_known("SY")?, well_known("BA")?);
    let ti = account_sid(r"NT SERVICE\TrustedInstaller").ok();
    // SAFETY: valid SIDs from Windows.
    let trusted = !owner.is_null()
        && (unsafe { Sid::copy(sy.0) }?.equals(owner)
            || unsafe { Sid::copy(ba.0) }?.equals(owner)
            || ti.as_ref().is_some_and(|t| t.equals(owner)));
    if !trusted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not owned by SYSTEM, Administrators or TrustedInstaller",
                dir.display()
            ),
        ));
    }
    Ok(h)
}

/// Create `dir` with the agent's protected, inheritable DACL if it is new.
fn create_agent_dir(dir: &Path, sd: &Local) -> io::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    let w = path_wide(dir)?;
    let sa = attributes(sd);
    // SAFETY: `w` is NUL-terminated; `sa` and its descriptor outlive the call.
    if unsafe { CreateDirectoryW(w.as_ptr(), &raw const sa) } == 0 {
        return Err(last());
    }
    Ok(())
}

/// Create (or re-secure) the state directory `dir`.
///
/// The parent is created with the same DACL if missing, and otherwise
/// only checked (never re-permissioned: it might be `%ProgramData%`
/// itself). `dir` must be a real directory with a trusted owner; it then
/// gets owner Administrators and the agent's protected DACL.
///
/// # Errors
/// I/O errors; the service not installed; an untrusted or redirected
/// directory.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    let sd = descriptor(&agent_object_sddl(true)?)?;
    if let Some(parent) = dir.parent() {
        if let Some(grand) = parent.parent() {
            std::fs::create_dir_all(grand)?;
        }
        create_agent_dir(parent, &sd)?;
        drop(open_trusted_dir(parent, READ_CONTROL)?);
    }
    create_agent_dir(dir, &sd)?;
    let h = open_trusted_dir(dir, READ_CONTROL | WRITE_DAC | WRITE_OWNER)?;
    let ba = well_known("BA")?;
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = core::ptr::null_mut();
    // SAFETY: `sd` is a valid descriptor; `dacl` points into it and is used
    // only while `sd` lives.
    if unsafe {
        GetSecurityDescriptorDacl(sd.0, &raw mut present, &raw mut dacl, &raw mut defaulted)
    } == 0
        || present == 0
    {
        return Err(last());
    }
    // SAFETY: the handle we checked, opened with WRITE_DAC and WRITE_OWNER;
    // `ba` and `dacl` are valid for the call.
    let rc = unsafe {
        SetSecurityInfo(
            h.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            ba.0,
            core::ptr::null_mut(),
            dacl,
            core::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(i32::MAX),
        ));
    }
    Ok(())
}

/// Write `bytes` to `dir\name` through a new file with the agent's DACL,
/// then rename it into place (the DACL moves with it). `dir` must have
/// come from [`private_dir`].
///
/// # Errors
/// I/O errors, including an existing temporary file.
pub fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let sd = descriptor(&agent_object_sddl(false)?)?;
    let w = path_wide(&tmp)?;
    let sa = attributes(&sd);
    // SAFETY: `w` is NUL-terminated; `sa` and its descriptor outlive the
    // call; CREATE_NEW refuses an existing file.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_WRITE,
            0,
            &raw const sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(last());
    }
    // SAFETY: a fresh handle that nothing else owns.
    let mut f = unsafe { File::from_raw_handle(h) };
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(name))
}
