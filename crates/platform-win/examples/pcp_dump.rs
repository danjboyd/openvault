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
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "diagnostic"
)]

#[cfg(windows)]
fn main() {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_OPAQUE_KEY_BLOB, BCRYPT_RSA_ALGORITHM, BCryptBuffer,
        BCryptBufferDesc, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
        NCRYPT_CLAIM_AUTHORITY_ONLY, NCRYPT_CLAIM_PLATFORM, NCRYPT_CLAIM_SUBJECT_ONLY,
        NCRYPT_LENGTH_PROPERTY, NCRYPT_MACHINE_KEY_FLAG, NCRYPT_PCP_EKPUB_PROPERTY,
        NCRYPT_PCP_IDENTITY_KEY, NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
        NCRYPT_PCP_RSA_SCHEME_HASH_ALG_PROPERTY, NCRYPT_PCP_RSA_SCHEME_PROPERTY,
        NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY, NCRYPT_SILENT_FLAG,
        NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE, NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE,
        NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK, NCryptCreateClaim, NCryptCreatePersistedKey,
        NCryptDeleteKey, NCryptExportKey, NCryptFinalizeKey, NCryptGetProperty, NCryptOpenKey,
        NCryptOpenStorageProvider, NCryptSetProperty,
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

    // An RSA identity key with RSASSA and SHA-256 requested: does the PCP
    // make the AK's scheme SHA-256?
    let name: Vec<u16> = "OpenVault-diag-rsa-ak\0".encode_utf16().collect();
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
        println!("deleted an old RSA key: {:#x}", unsafe {
            NCryptDeleteKey(old, 0)
        });
    }
    let mut ak = 0usize;
    let hr = unsafe {
        NCryptCreatePersistedKey(
            prov,
            &raw mut ak,
            BCRYPT_RSA_ALGORITHM,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    };
    println!("rsa create: {hr:#x}");
    let set = |prop, v: u32| {
        let b = v.to_le_bytes();
        unsafe { NCryptSetProperty(ak, prop, b.as_ptr(), 4, 0) }
    };
    println!("length: {:#x}", set(NCRYPT_LENGTH_PROPERTY, 2048));
    println!(
        "identity: {:#x}",
        set(
            NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
            NCRYPT_PCP_IDENTITY_KEY
        )
    );
    // TPM_ALG_RSASSA = 0x0014, TPM_ALG_SHA256 = 0x000B.
    println!("scheme: {:#x}", set(NCRYPT_PCP_RSA_SCHEME_PROPERTY, 0x0014));
    println!(
        "scheme hash: {:#x}",
        set(NCRYPT_PCP_RSA_SCHEME_HASH_ALG_PROPERTY, 0x000b)
    );
    println!("finalize: {:#x}", unsafe {
        NCryptFinalizeKey(ak, NCRYPT_SILENT_FLAG)
    });
    let mut n = 0u32;
    let hr = unsafe {
        NCryptExportKey(
            ak,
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
            ak,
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
    let hdr = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let cb_pub = u32::from_le_bytes(blob[16..20].try_into().unwrap()) as usize;
    println!(
        "rsa export {hr:#x}/{hr2:#x}; public area: {}",
        hex(&blob[hdr..hdr + cb_pub.min(56)])
    );
    // Platform claim (quote) with the RSA AK: which handle arrangement and
    // nonce length the PCP accepts. Mask: PCRs 0,2,4,7,8,9.
    for (label, subj, auth) in [("ak,0", ak, 0), ("0,ak", 0, ak), ("ak,ak", ak, ak)] {
        for nlen in [32usize, 20] {
            let mut mask = 0b11_1001_0101u32.to_le_bytes();
            let mut nonce = vec![9u8; nlen];
            let mut bufs = [
                BCryptBuffer {
                    cbBuffer: 4,
                    BufferType: NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK,
                    pvBuffer: mask.as_mut_ptr().cast(),
                },
                BCryptBuffer {
                    cbBuffer: nlen as u32,
                    BufferType: NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE,
                    pvBuffer: nonce.as_mut_ptr().cast(),
                },
            ];
            let desc = BCryptBufferDesc {
                ulVersion: 0,
                cBuffers: 2,
                pBuffers: bufs.as_mut_ptr(),
            };
            let mut n = 0u32;
            let hr = unsafe {
                NCryptCreateClaim(
                    subj,
                    auth,
                    NCRYPT_CLAIM_PLATFORM,
                    &raw const desc,
                    core::ptr::null_mut(),
                    0,
                    &raw mut n,
                    0,
                )
            };
            println!("claim {label} nonce {nlen}: {hr:#x} size {n}");
            if hr == 0 && label == "0,ak" && nlen == 32 {
                let mut out = vec![0u8; n as usize];
                let hr = unsafe {
                    NCryptCreateClaim(
                        subj,
                        auth,
                        NCRYPT_CLAIM_PLATFORM,
                        &raw const desc,
                        out.as_mut_ptr(),
                        n,
                        &raw mut n,
                        0,
                    )
                };
                out.truncate(n as usize);
                println!(
                    "claim bytes {hr:#x} len {}: header {}",
                    out.len(),
                    hex(&out[..out.len().min(64)])
                );
                println!("claim tail: {}", hex(&out[out.len().saturating_sub(48)..]));
            }
        }
    }
    // Key claim: the AK certifies a fresh P-256 key.
    let name: Vec<u16> = "OpenVault-diag-subject\0".encode_utf16().collect();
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
        unsafe { NCryptDeleteKey(old, 0) };
    }
    let mut subj = 0usize;
    unsafe {
        NCryptCreatePersistedKey(
            prov,
            &raw mut subj,
            BCRYPT_ECDSA_P256_ALGORITHM,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    };
    unsafe { NCryptFinalizeKey(subj, NCRYPT_SILENT_FLAG) };
    let mut nonce = vec![9u8; 32];
    let mut bufs = [BCryptBuffer {
        cbBuffer: 32,
        BufferType: NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE,
        pvBuffer: nonce.as_mut_ptr().cast(),
    }];
    let desc = BCryptBufferDesc {
        ulVersion: 0,
        cBuffers: 1,
        pBuffers: bufs.as_mut_ptr(),
    };
    let mut n = 0u32;
    let hr = unsafe {
        NCryptCreateClaim(
            subj,
            ak,
            NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
            &raw const desc,
            core::ptr::null_mut(),
            0,
            &raw mut n,
            0,
        )
    };
    let mut out = vec![0u8; n as usize];
    let hr2 = unsafe {
        NCryptCreateClaim(
            subj,
            ak,
            NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
            &raw const desc,
            out.as_mut_ptr(),
            n,
            &raw mut n,
            0,
        )
    };
    out.truncate(n as usize);
    println!(
        "key claim {hr:#x}/{hr2:#x} len {}: header {}",
        out.len(),
        hex(&out[..out.len().min(64)])
    );
    // Where the attest (TPM_GENERATED) and an RSASSA signature start, and
    // each part's first bytes (public structures only, no private parts).
    let find = |pat: &[u8]| out.windows(pat.len()).position(|w| w == pat);
    println!(
        "TPM_GENERATED at {:?}; RSASSA/SHA256/0x100 at {:?}",
        find(&[0xff, 0x54, 0x43, 0x47]),
        find(&[0x00, 0x14, 0x00, 0x0b, 0x01, 0x00])
    );
    let gens: Vec<usize> = out
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == [0xff, 0x54, 0x43, 0x47])
        .map(|(i, _)| i)
        .collect();
    println!("all TPM_GENERATED: {gens:?}");
    let p1: Vec<u32> = (0..6)
        .map(|i| u32::from_le_bytes(out[480 + 4 * i..484 + 4 * i].try_into().unwrap()))
        .collect();
    println!("part 1 header: {p1:?}");
    let sig_at = 480 + p1[2] as usize + p1[3] as usize;
    println!("part 1 sig at {sig_at}: {}", hex(&out[sig_at..sig_at + 16]));
    println!("part 0 around 260: {}", hex(&out[240..300]));
    // Parts 0 and 1 (public structures, attestations, signatures) and the
    // AK's public area, for offline decoding; part 2 (the key blob) is not
    // written.
    if let Ok(dir) = std::env::var("OV_DUMP_DIR") {
        let dir = std::path::Path::new(&dir);
        std::fs::write(dir.join("keyclaim-parts01.bin"), &out[..1221]).unwrap();
        let mut n = 0u32;
        unsafe {
            NCryptExportKey(
                ak,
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
        unsafe {
            NCryptExportKey(
                ak,
                0,
                BCRYPT_OPAQUE_KEY_BLOB,
                core::ptr::null(),
                blob.as_mut_ptr(),
                n,
                &raw mut n,
                0,
            )
        };
        let hdr = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
        let cb_pub = u32::from_le_bytes(blob[16..20].try_into().unwrap()) as usize;
        std::fs::write(dir.join("ak-public.bin"), &blob[hdr..hdr + cb_pub]).unwrap();
        println!("wrote keyclaim-parts01.bin and ak-public.bin");
    }
    {
        let export_pub = |k: usize| {
            let mut n = 0u32;
            unsafe {
                NCryptExportKey(
                    k,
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
            unsafe {
                NCryptExportKey(
                    k,
                    0,
                    BCRYPT_OPAQUE_KEY_BLOB,
                    core::ptr::null(),
                    blob.as_mut_ptr(),
                    n,
                    &raw mut n,
                    0,
                )
            };
            let hdr = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
            let cb = u32::from_le_bytes(blob[16..20].try_into().unwrap()) as usize;
            blob[hdr + 2..hdr + cb].to_vec()
        };
        println!(
            "names: subject {} ak {}",
            hex(&crypto::tpm::object_name(&export_pub(subj))[..10]),
            hex(&crypto::tpm::object_name(&export_pub(ak))[..10])
        );
        // Part 1's attest starts at 504: signer name at +8, certified at +103.
        println!(
            "claim signer {} certified {}",
            hex(&out[504 + 8..504 + 18]),
            hex(&out[504 + 103..504 + 113])
        );
        // Part 0's public area.
        let p0 = u16::from_be_bytes([out[28], out[29]]) as usize;
        println!(
            "part 0 public name {}",
            hex(&crypto::tpm::object_name(&out[30..30 + p0])[..10])
        );
        let mut n = 0u32;
        let hr = unsafe {
            NCryptCreateClaim(
                subj,
                0,
                NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
                &raw const desc,
                core::ptr::null_mut(),
                0,
                &raw mut n,
                0,
            )
        };
        println!("key claim with no authority: {hr:#x} size {n}");
        let hr = unsafe {
            NCryptCreateClaim(
                subj,
                ak,
                NCRYPT_CLAIM_AUTHORITY_ONLY,
                &raw const desc,
                core::ptr::null_mut(),
                0,
                &raw mut n,
                0,
            )
        };
        println!("key claim AUTHORITY_ONLY: {hr:#x} size {n}");
        let hr = unsafe {
            NCryptCreateClaim(
                subj,
                ak,
                NCRYPT_CLAIM_SUBJECT_ONLY,
                &raw const desc,
                core::ptr::null_mut(),
                0,
                &raw mut n,
                0,
            )
        };
        println!("key claim SUBJECT_ONLY: {hr:#x} size {n}");
    }
    let mut at = 28usize;
    for i in 0..3 {
        let len = u32::from_le_bytes(out[16 + 4 * i..20 + 4 * i].try_into().unwrap()) as usize;
        println!(
            "part {i} at {at} len {len}: {}",
            hex(&out[at..at + len.min(12)])
        );
        at += len;
    }
    // Credential activation through a non-AIK key: a credential made for
    // the P-256 subject's own name under the EK. Does the PCP activate it?
    {
        let export_pub = |k: usize| {
            let mut n = 0u32;
            unsafe {
                NCryptExportKey(
                    k,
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
            unsafe {
                NCryptExportKey(
                    k,
                    0,
                    BCRYPT_OPAQUE_KEY_BLOB,
                    core::ptr::null(),
                    blob.as_mut_ptr(),
                    n,
                    &raw mut n,
                    0,
                )
            };
            let hdr = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
            let cb = u32::from_le_bytes(blob[16..20].try_into().unwrap()) as usize;
            blob[hdr + 2..hdr + cb].to_vec()
        };
        let (_, modulus) = platform_win::blob::rsa_public(&ek).unwrap();
        let ekp = crypto::tpm::EkPublic::Rsa2048(modulus);
        for (label, k) in [("subject", subj), ("rsa ak", ak)] {
            let name = crypto::tpm::object_name(&export_pub(k));
            let secret = [0x42u8; 16];
            let cred = crypto::tpm::make_credential(&ekp, &name, &secret).unwrap();
            let b = platform_win::blob::activation_blob(&cred.id_object, &cred.encrypted_secret)
                .unwrap();
            let hr = unsafe {
                NCryptSetProperty(
                    k,
                    NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY,
                    b.as_ptr(),
                    b.len() as u32,
                    0,
                )
            };
            let mut got = [0u8; 64];
            let mut n = 0u32;
            let hr2 = unsafe {
                NCryptGetProperty(
                    k,
                    NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY,
                    got.as_mut_ptr(),
                    64,
                    &raw mut n,
                    0,
                )
            };
            println!(
                "activate via {label}: set {hr:#x} get {hr2:#x} match {}",
                hr2 == 0 && got[..n as usize] == secret
            );
        }
    }
    println!("subject delete: {:#x}", unsafe { NCryptDeleteKey(subj, 0) });
    println!("rsa delete: {:#x}", unsafe { NCryptDeleteKey(ak, 0) });
}

#[cfg(not(windows))]
fn main() {}
