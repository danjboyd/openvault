//! Process mitigations for the agent service (docs/m5-service.md,
//! "Service"). Applied at start, before any key is read; any failure stops
//! the agent.
#![allow(
    unsafe_code,
    reason = "FFI to SetProcessMitigationPolicy; each block is documented"
)]

use crate::sec::last;
use std::io;
use windows_sys::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessChildProcessPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessSignaturePolicy,
    ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
};

/// Each policy is one `DWORD` of flags (`PROCESS_MITIGATION_*_POLICY`).
const POLICIES: [(PROCESS_MITIGATION_POLICY, u32, &str); 6] = [
    // ProhibitDynamicCode: no new executable memory.
    (ProcessDynamicCodePolicy, 1, "dynamic code"),
    // NoChildProcessCreation.
    (ProcessChildProcessPolicy, 1, "child processes"),
    // DisableExtensionPoints: no AppInit DLLs, no legacy hooks.
    (ProcessExtensionPointDisablePolicy, 1, "extension points"),
    // RaiseExceptionOnInvalidHandleReference | HandleExceptionsPermanentlyEnabled.
    (ProcessStrictHandleCheckPolicy, 0b11, "strict handles"),
    // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images.
    (ProcessImageLoadPolicy, 0b111, "image loads"),
    // MicrosoftSignedOnly: DLLs loaded from here on must be Microsoft-signed.
    (ProcessSignaturePolicy, 1, "signed images"),
];

/// Turn every mitigation on.
///
/// # Errors
/// The first policy Windows refused, by name.
pub fn harden() -> io::Result<()> {
    for (policy, flags, what) in POLICIES {
        // SAFETY: `flags` is the policy's 4-byte structure, read during
        // the call only.
        let ok = unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), 4) };
        if ok == 0 {
            let e = last();
            return Err(io::Error::new(e.kind(), format!("mitigation {what}: {e}")));
        }
    }
    Ok(())
}

/// Enable `SeIncreaseWorkingSetPrivilege` in this process's token: the
/// service holds it (required privileges) but it may start disabled, and
/// `memlock` needs it to grow the working set for locked buffers.
///
/// # Errors
/// If the token doesn't hold it or can't be adjusted.
pub fn enable_working_set_privilege() -> io::Result<()> {
    use crate::sec::{Handle, wide};
    use windows_sys::Win32::Foundation::{ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let name = wide("SeIncreaseWorkingSetPrivilege");
    let mut luid = LUID::default();
    // SAFETY: local system; a NUL-terminated name; `luid` an out pointer.
    if unsafe { LookupPrivilegeValueW(core::ptr::null(), name.as_ptr(), &raw mut luid) } == 0 {
        return Err(last());
    }
    let mut t: HANDLE = core::ptr::null_mut();
    // SAFETY: the current-process pseudo-handle; `t` an out pointer.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut t,
        )
    } == 0
    {
        return Err(last());
    }
    let t = Handle(t);
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: an open token with TOKEN_ADJUST_PRIVILEGES; `tp` alive for
    // the call; no previous state wanted.
    let ok = unsafe {
        AdjustTokenPrivileges(
            t.0,
            0,
            &raw const tp,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    // SAFETY: reads this thread's last error, right after the call.
    let err = unsafe { GetLastError() };
    if ok == 0 || err == ERROR_NOT_ALL_ASSIGNED {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(err).unwrap_or(i32::MAX),
        ));
    }
    Ok(())
}
