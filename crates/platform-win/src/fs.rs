//! The agent's state directory and files on Windows (docs/m5-service.md,
//! "Files"): a protected DACL (nothing inherited) granting full control to
//! `SYSTEM` and the agent's own account, and read to `Administrators`.
#![allow(
    unsafe_code,
    reason = "FFI to the Win32 file and security APIs; each block is documented"
)]

use crate::sec::{Local, descriptor, last, own_sid_string, wide};
use core::ffi::c_void;
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
};

/// SDDL for the directory (inherited by what's created in it) or a file.
fn sddl(dir: bool) -> io::Result<String> {
    let me = own_sid_string()?;
    let inherit = if dir { "OICI" } else { "" };
    Ok(format!(
        "D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;{me})(A;{inherit};FR;;;BA)"
    ))
}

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

/// Create `dir` (and its parents) with the private DACL. An existing
/// directory gets the DACL applied, replacing what it had.
///
/// # Errors
/// I/O errors.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let sd = descriptor(&sddl(true)?)?;
    let w = path_wide(dir)?;
    let sa = attributes(&sd);
    // SAFETY: `w` is NUL-terminated; `sa` and its descriptor outlive the call.
    if unsafe { CreateDirectoryW(w.as_ptr(), &raw const sa) } != 0 {
        return Ok(());
    }
    // SAFETY: reads this thread's last error.
    if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS || !dir.is_dir() {
        return Err(last());
    }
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
    // SAFETY: as above; no owner, group or SACL change.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            core::ptr::null_mut::<c_void>(),
            core::ptr::null_mut::<c_void>(),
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

/// Write `bytes` to `dir\name` through a new file with the private DACL,
/// then rename it into place (the DACL moves with it).
///
/// # Errors
/// I/O errors, including an existing temporary file.
pub fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let sd = descriptor(&sddl(false)?)?;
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
