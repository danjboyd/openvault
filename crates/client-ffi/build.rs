//! On Linux, give the shared library a SONAME (`libvaultclient.so.0`), so
//! a program records the ABI version it linked against and packages can
//! install it under that name (Debian policy 8.1). The `.0` is the C ABI
//! version: change it when `vaultclient.h` changes incompatibly.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "linux") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libvaultclient.so.0");
    }
}
