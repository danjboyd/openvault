//! The hand-written header and the Rust exports both match the spec's C
//! ABI (DECISIONS N28: no cbindgen). Each side is pinned to the spec's
//! signatures: the header by a C compiler, the exports by the Rust type
//! checker. If either drifts, this fails.

use core::ffi::{c_char, c_int, c_void};
use std::path::Path;
use std::process::Command;
use vaultclient::{VaultSecret, vault_fetch, vault_secret_free, vault_with_bytes};

/// The spec's three declarations, as C function-pointer assignments: a
/// mismatch in the header is a hard error under -Werror.
const SPEC_C: &str = r#"
#include "vaultclient.h"
static int (*f1)(const char *, vault_secret **, char *, size_t) = vault_fetch;
static int (*f2)(vault_secret *, void (*)(const uint8_t *, size_t, void *), void *) = vault_with_bytes;
static void (*f3)(vault_secret *) = vault_secret_free;
int main(void) { return (f1 && f2 && f3) ? 0 : 1; }
"#;

#[test]
fn rust_exports_match_the_spec() {
    let _: unsafe extern "C" fn(*const c_char, *mut *mut VaultSecret, *mut c_char, usize) -> c_int =
        vault_fetch;
    let _: unsafe extern "C" fn(
        *mut VaultSecret,
        Option<unsafe extern "C" fn(*const u8, usize, *mut c_void)>,
        *mut c_void,
    ) -> c_int = vault_with_bytes;
    let _: unsafe extern "C" fn(*mut VaultSecret) = vault_secret_free;
}

#[test]
fn header_compiles_against_the_spec() {
    let include = Path::new(env!("CARGO_MANIFEST_DIR")).join("include");
    let dir = std::env::temp_dir().join(format!("ov-hdr-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("spec.c");
    std::fs::write(&src, SPEC_C).unwrap();
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    for std in ["-std=c99", "-std=c11"] {
        let out = Command::new(&cc)
            .args([
                std,
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                "-fsyntax-only",
                "-I",
            ])
            .arg(&include)
            .arg(&src)
            .output();
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                assert!(
                    std::env::var_os("OPENVAULT_REQUIRE_CC").is_none(),
                    "no C compiler ({cc}): {e}"
                );
                eprintln!("skipped: no C compiler ({cc}): {e}");
                return;
            }
        };
        assert!(
            out.status.success(),
            "{cc} {std}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
