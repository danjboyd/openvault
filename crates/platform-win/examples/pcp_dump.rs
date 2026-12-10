//! Diagnostic for the Windows host (docs/m5-plan.md W2): dump the raw
//! layouts the PCP returns, to check the parsers in `blob.rs` against the
//! real provider. Creates a throwaway P-256 key, prints its opaque export
//! and the EK public blob in hex, and deletes the key. Prints public data
//! only. Run elevated: `cargo run -p openvault-platform-win --example pcp_dump`
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::undocumented_unsafe_blocks,
    clippy::format_collect,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "diagnostic"
)]

#[cfg(windows)]
fn main() {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_OPAQUE_KEY_BLOB, MS_PLATFORM_CRYPTO_PROVIDER,
        NCRYPT_MACHINE_KEY_FLAG, NCRYPT_PCP_EKPUB_PROPERTY, NCRYPT_SILENT_FLAG,
        NCryptCreatePersistedKey, NCryptDeleteKey, NCryptExportKey, NCryptFinalizeKey,
        NCryptGetProperty, NCryptOpenKey, NCryptOpenStorageProvider,
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut prov = 0usize;
    let hr = unsafe { NCryptOpenStorageProvider(&raw mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    println!("open provider: {hr:#x}");
    let mut n = 0u32;
    let hr = unsafe {
        NCryptGetProperty(
            prov,
            NCRYPT_PCP_EKPUB_PROPERTY,
            core::ptr::null_mut(),
            0,
            &raw mut n,
            0,
        )
    };
    let mut ek = vec![0u8; n as usize];
    let hr2 = unsafe {
        NCryptGetProperty(
            prov,
            NCRYPT_PCP_EKPUB_PROPERTY,
            ek.as_mut_ptr(),
            n,
            &raw mut n,
            0,
        )
    };
    ek.truncate(n as usize);
    println!(
        "EKPUB size {hr:#x} get {hr2:#x} len {}: {}",
        ek.len(),
        hex(&ek)
    );
    let name: Vec<u16> = "OpenVault-diag-dump\0".encode_utf16().collect();
    // A key left by an earlier run: delete it first.
    let mut old = 0usize;
    if unsafe {
        NCryptOpenKey(
            prov,
            &raw mut old,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    } == 0
    {
        println!("deleted an old key: {:#x}", unsafe {
            NCryptDeleteKey(old, 0)
        });
    }
    let mut key = 0usize;
    let hr = unsafe {
        NCryptCreatePersistedKey(
            prov,
            &raw mut key,
            BCRYPT_ECDSA_P256_ALGORITHM,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    };
    println!("create: {hr:#x}");
    let hr = unsafe { NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) };
    println!("finalize: {hr:#x}");
    let mut n = 0u32;
    let hr = unsafe {
        NCryptExportKey(
            key,
            0,
            BCRYPT_OPAQUE_KEY_BLOB,
            core::ptr::null(),
            core::ptr::null_mut(),
            0,
            &raw mut n,
            0,
        )
    };
    let mut blob = vec![0u8; n as usize];
    let hr2 = unsafe {
        NCryptExportKey(
            key,
            0,
            BCRYPT_OPAQUE_KEY_BLOB,
            core::ptr::null(),
            blob.as_mut_ptr(),
            n,
            &raw mut n,
            0,
        )
    };
    blob.truncate(n as usize);
    // The private part is TPM-wrapped (useless off this TPM), but print
    // only the header and the public area anyway.
    println!("opaque size {hr:#x} export {hr2:#x} len {}", blob.len());
    println!(
        "opaque first 128 bytes: {}",
        hex(&blob[..blob.len().min(128)])
    );
    let hr = unsafe { NCryptDeleteKey(key, 0) };
    println!("delete: {hr:#x}");
}

#[cfg(not(windows))]
fn main() {}
