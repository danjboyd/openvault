//! `vault-fake-se-helper create|serve DIR`: a stand-in for the macOS
//! `vault-se-helper` (`helpers/macos-se`), with the same protocol, so the
//! agent's Secure Enclave path runs in Linux tests. TEST TOOL ONLY: the
//! "Secure Enclave" is a software key in a plain file, and the seed is
//! stored as it is. No package installs it.
#![forbid(unsafe_code)]

use openvault_agent::broker::{OP_POINT, OP_SEED, read_frame, write_frame};
use openvault_agent::se::OP_SIGN_MSG;
use std::io::{Read, Write as _};
use std::path::Path;
use std::process::ExitCode;

const KEY: &str = "fake-se-ident.pk8";
const SEED: &str = "fake-se-seed";

fn fail(msg: &str, code: u8) -> ExitCode {
    eprintln!("vault-fake-se-helper: {msg}");
    ExitCode::from(code)
}

fn create(dir: &Path) -> ExitCode {
    if dir.join(KEY).exists() {
        return fail("already holds keys", 2);
    }
    let mut seed = Vec::new();
    if std::io::stdin().take(65).read_to_end(&mut seed).is_err() || !(1..=64).contains(&seed.len())
    {
        return fail("bad seed", 2);
    }
    let Ok(k) = crypto::ident::IdentityKey::generate() else {
        return fail("keygen", 3);
    };
    if std::fs::write(dir.join(KEY), k.expose_pkcs8()).is_err()
        || std::fs::write(dir.join(SEED), &seed).is_err()
    {
        return fail("write", 2);
    }
    if std::io::stdout().write_all(&k.public_key()).is_err() {
        return fail("stdout", 2);
    }
    ExitCode::SUCCESS
}

fn serve(dir: &Path) -> ExitCode {
    let (Ok(pk8), Ok(seed)) = (std::fs::read(dir.join(KEY)), std::fs::read(dir.join(SEED))) else {
        return fail("load", 2);
    };
    let Ok(k) = crypto::ident::IdentityKey::from_pkcs8(&pk8) else {
        return fail("load", 3);
    };
    let (mut r, mut w) = (std::io::stdin().lock(), std::io::stdout().lock());
    let mut given = false;
    loop {
        let (op, body) = match read_frame(&mut r) {
            Ok(Some(f)) => f,
            Ok(None) => return ExitCode::SUCCESS,
            Err(_) => return fail("bad frame", 3),
        };
        let out = match op {
            OP_POINT if body.is_empty() => k.public_key(),
            OP_SEED if body.is_empty() && !given => {
                given = true;
                seed.clone()
            }
            OP_SIGN_MSG if !body.is_empty() && !openvault_agent::se::signable(&body) => {
                if write_frame(&mut w, 3, &[]).is_err() {
                    return fail("write", 2);
                }
                continue;
            }
            OP_SIGN_MSG if !body.is_empty() => match k.sign_der_raw(&body) {
                Ok(s) => s,
                Err(_) => return fail("sign", 3),
            },
            _ => return fail("protocol violation", 3),
        };
        if write_frame(&mut w, 0, &out).is_err() {
            return fail("write", 2);
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.as_slice() {
        [_, cmd, dir] if cmd == "create" => create(Path::new(dir)),
        [_, cmd, dir] if cmd == "serve" => serve(Path::new(dir)),
        _ => fail("usage: vault-fake-se-helper create|serve DIR", 2),
    }
}
