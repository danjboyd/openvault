//! Security helpers shared by the pipe and the state files: SIDs,
//! accounts, tokens and Windows-allocated memory.
#![allow(
    unsafe_code,
    reason = "FFI to the Win32 security APIs; each block is documented"
)]

use core::ffi::c_void;
use std::io;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    EqualSid, GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountNameW, LookupAccountSidW,
    SID_AND_ATTRIBUTES, SID_NAME_USE, TOKEN_QUERY, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(crate) fn last() -> io::Error {
    io::Error::last_os_error()
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Memory Windows allocated with `LocalAlloc`, freed on drop.
pub(crate) struct Local(pub(crate) *mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the API that returned it, freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// A Win32 handle, closed on drop.
pub(crate) struct Handle(pub(crate) HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: an open handle we own, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// A SID, copied into memory we own (`u64`s, for alignment).
pub(crate) struct Sid(Vec<u64>);

impl Sid {
    pub(crate) fn as_psid(&self) -> *mut c_void {
        self.0.as_ptr().cast_mut().cast()
    }

    /// Copy the SID at `p`.
    ///
    /// # Safety
    /// `p` must point to a valid SID.
    pub(crate) unsafe fn copy(p: *mut c_void) -> io::Result<Self> {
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

    pub(crate) fn equals(&self, other: *mut c_void) -> bool {
        // SAFETY: both are valid SIDs (ours checked at copy; `other` from
        // GetSecurityInfo).
        unsafe { EqualSid(self.as_psid(), other) != 0 }
    }
}

/// The SID of the account or group `name`.
pub(crate) fn account_sid(name: &str) -> io::Result<Sid> {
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
pub(crate) unsafe fn from_wide(p: *const u16) -> String {
    let mut n = 0usize;
    // SAFETY: the caller promises a terminator; we stop at it.
    while unsafe { *p.add(n) } != 0 {
        n = n.saturating_add(1);
    }
    // SAFETY: `n` u16s before the terminator are readable.
    String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, n) })
}

pub(crate) fn sid_string(sid: &Sid) -> io::Result<String> {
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
pub(crate) fn account_name(sid: &Sid) -> io::Result<String> {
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
pub(crate) fn token_user(token: &Handle) -> io::Result<Sid> {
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
pub(crate) fn own_account() -> io::Result<Sid> {
    let mut t: HANDLE = core::ptr::null_mut();
    // SAFETY: the current-process pseudo-handle; `t` is an out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut t) } == 0 {
        return Err(last());
    }
    token_user(&Handle(t))
}

/// A security descriptor from SDDL, freed on drop.
pub(crate) fn descriptor(sddl: &str) -> io::Result<Local> {
    let w = wide(sddl);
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
    Ok(Local(sd))
}

/// This process's own account as an SDDL SID string.
pub(crate) fn own_sid_string() -> io::Result<String> {
    sid_string(&own_account()?)
}
