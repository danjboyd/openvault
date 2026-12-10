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
