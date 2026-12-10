//! libvaultclient: the C ABI over [`vault_client`] (spec § Client libraries,
//! "C ABI core"). The header is `include/vaultclient.h`.
//!
//! - No function returns a pointer to the secret's bytes; they are lent to a
//!   callback by [`vault_with_bytes`].
//! - Every entry point catches panics, so none crosses the boundary.
//! - The secret object is reference-counted and holds a lock: a
//!   [`vault_with_bytes`] in progress keeps it alive, and
//!   [`vault_secret_free`] waits for it before wiping.
#![allow(unsafe_code, reason = "C ABI entry points")]

use core::ffi::{c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use vault_client::{Error, Secret};

/// The opaque secret handed to C.
pub struct VaultSecret {
    inner: Mutex<Option<Secret>>,
    /// The process that fetched it. A forked child sees only zeros (the
    /// buffer is wipe-on-fork) and gets an error instead of them.
    pid: u32,
}

impl core::fmt::Debug for VaultSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("vault_secret(redacted)")
    }
}

/// C callback type for [`vault_with_bytes`].
pub type BytesFn = Option<unsafe extern "C" fn(p: *const u8, len: usize, ctx: *mut c_void)>;

/// Write `msg` into the caller's buffer, truncated and NUL-terminated.
///
/// # Safety
/// `err` is null or valid for `errlen` writable bytes.
unsafe fn write_err(err: *mut c_char, errlen: usize, msg: &str) {
    if err.is_null() || errlen == 0 {
        return;
    }
    let n = msg.len().min(errlen.saturating_sub(1));
    // SAFETY: the caller guarantees `err` is valid for `errlen` bytes and
    // n + 1 <= errlen; source and destination can't overlap (msg is ours).
    unsafe {
        core::ptr::copy_nonoverlapping(msg.as_ptr().cast::<c_char>(), err, n);
        *err.add(n) = 0;
    }
}

fn code_of(e: &Error) -> c_int {
    match e {
        Error::Refused(c) => c_int::from(*c).max(1),
        _ => -1,
    }
}

/// Fetch a secret. See the header for the contract.
///
/// # Safety
/// `name` is a NUL-terminated string; `out` is valid for one pointer write;
/// `err` is null or valid for `errlen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vault_fetch(
    name: *const c_char,
    out: *mut *mut VaultSecret,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return Err((-1, "out is NULL".to_owned()));
        }
        // SAFETY: `out` is non-null and valid for writes per the contract.
        unsafe { out.write(core::ptr::null_mut()) };
        if name.is_null() {
            return Err((-1, "name is NULL".to_owned()));
        }
        // SAFETY: `name` is a NUL-terminated string per the contract.
        let name = unsafe { core::ffi::CStr::from_ptr(name) };
        let name = name
            .to_str()
            .map_err(|_| (-1, "name is not UTF-8".to_owned()))?;
        let secret = vault_client::fetch(name).map_err(|e| (code_of(&e), e.to_string()))?;
        let handle = Arc::new(VaultSecret {
            inner: Mutex::new(Some(secret)),
            pid: std::process::id(),
        });
        // SAFETY: as above.
        unsafe { out.write(Arc::into_raw(handle).cast_mut()) };
        Ok(())
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err((code, msg))) => {
            // SAFETY: per the contract.
            unsafe { write_err(err, errlen, &msg) };
            code
        }
        Err(_) => {
            // SAFETY: per the contract.
            unsafe { write_err(err, errlen, "internal error") };
            -1
        }
    }
}

/// Lend the secret's bytes to `f`. See the header.
///
/// # Safety
/// `s` is null or a live pointer from [`vault_fetch`]; `f` doesn't unwind
/// and doesn't keep the pointer past its return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vault_with_bytes(
    s: *mut VaultSecret,
    f: BytesFn,
    ctx: *mut c_void,
) -> c_int {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(f) = f else { return -1 };
        if s.is_null() {
            return -1;
        }
        // SAFETY: `s` came from vault_fetch (Arc::into_raw) and the caller's
        // reference hasn't been released. Taking our own reference first
        // keeps the object alive for this whole call, even if another
        // thread frees the caller's reference meanwhile.
        let s = unsafe {
            Arc::increment_strong_count(s.cast_const());
            Arc::from_raw(s.cast_const())
        };
        if s.pid != std::process::id() {
            return -1;
        }
        let guard = s
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(secret) = guard.as_ref() else {
            return -1;
        };
        secret.expose(|b| {
            // SAFETY: the bytes stay valid and locked for the call; the
            // lock keeps vault_secret_free from releasing them meanwhile.
            unsafe { f(b.as_ptr(), b.len(), ctx) };
        });
        0
    }));
    res.unwrap_or(-1)
}

/// Wipe and free `s`. See the header.
///
/// # Safety
/// `s` is null or a live pointer from [`vault_fetch`], freed only once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vault_secret_free(s: *mut VaultSecret) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if s.is_null() {
            return;
        }
        // SAFETY: `s` came from Arc::into_raw in vault_fetch; this releases
        // the caller's one reference.
        let handle = unsafe { Arc::from_raw(s.cast_const()) };
        // Waits for a vault_with_bytes in progress, then wipes at once
        // (that call's own reference keeps the memory valid until it ends).
        handle
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_codes_match_the_protocol() {
        use proto::vault::ErrorCode as E;
        let h = include_str!("../include/vaultclient.h");
        for (name, code) in [
            ("VAULT_E_BAD_REQUEST", E::BAD_REQUEST),
            ("VAULT_E_DENIED", E::DENIED),
            ("VAULT_E_NOT_FOUND", E::NOT_FOUND),
            ("VAULT_E_SEALED", E::SEALED),
            ("VAULT_E_REVOKED", E::REVOKED),
            ("VAULT_E_UNAVAILABLE", E::UNAVAILABLE),
            ("VAULT_E_INTERNAL", E::INTERNAL),
        ] {
            let line = h
                .lines()
                .find(|l| l.starts_with(&format!("#define {name}\t")))
                .unwrap_or_default();
            let value: u16 = line
                .split_whitespace()
                .nth(2)
                .and_then(|v| v.parse().ok())
                .unwrap_or_default();
            assert_eq!(value, code.0, "{name}");
        }
        assert_eq!(vault_client::describe(2), "access denied");
    }

    #[test]
    fn errors_fill_the_buffer_and_leave_out_null() {
        // SAFETY: test-only environment change before any threads read it.
        unsafe { std::env::set_var(vault_client::SOCKET_ENV, "/nonexistent/agent.sock") };
        let mut out: *mut VaultSecret = core::ptr::dangling_mut();
        let mut err = [0 as c_char; 16];
        // SAFETY: valid name, out and err buffer.
        let rc =
            unsafe { vault_fetch(c"db/pw".as_ptr(), &raw mut out, err.as_mut_ptr(), err.len()) };
        assert_eq!(rc, -1);
        assert!(out.is_null());
        // SAFETY: write_err NUL-terminated within the buffer.
        let msg = unsafe { core::ffi::CStr::from_ptr(err.as_ptr()) };
        assert_eq!(msg.to_bytes().len(), 15, "truncated to fit");
        // SAFETY: null pointers are handled.
        unsafe {
            assert_eq!(
                vault_with_bytes(core::ptr::null_mut(), None, core::ptr::null_mut()),
                -1
            );
            vault_secret_free(core::ptr::null_mut());
            assert_eq!(
                vault_fetch(core::ptr::null(), &raw mut out, core::ptr::null_mut(), 0),
                -1
            );
        }
    }
}
