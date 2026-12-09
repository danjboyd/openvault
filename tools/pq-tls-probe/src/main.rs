//! F3 probe: on the platform it runs on, prove that
//! 1. aws-lc-rs builds and OpenVault's crypto crate works (KAT-style self-test);
//! 2. rustls with the aws-lc-rs provider completes a TLS 1.3 handshake using
//!    only the X25519MLKEM768 group and the spec's two cipher suites;
//! 3. a peer offering only classical groups is refused;
//! 4. a TLS 1.2 peer is refused.
//!
//! Exits 0 only if every check passes.

use rustls::crypto::{CryptoProvider, aws_lc_rs as prov};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::sync::Arc;

fn pq_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![prov::kx_group::X25519MLKEM768],
        cipher_suites: vec![
            prov::cipher_suite::TLS13_AES_256_GCM_SHA384,
            prov::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..prov::default_provider()
    }
}

fn classical_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![prov::kx_group::X25519, prov::kx_group::SECP256R1],
        ..prov::default_provider()
    }
}

struct Pki {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn pki() -> Pki {
    let ck = rcgen::generate_simple_self_signed(vec!["vault.test".into()]).expect("cert");
    Pki {
        cert: ck.cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()),
    }
}

fn server(p: &Pki) -> ServerConnection {
    let cfg = ServerConfig::builder_with_provider(Arc::new(pq_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("server versions")
        .with_no_client_auth()
        .with_single_cert(vec![p.cert.clone()], PrivateKeyDer::Pkcs8(p.key.clone_key()))
        .expect("server cert");
    ServerConnection::new(Arc::new(cfg)).expect("server conn")
}

fn client(p: &Pki, provider: CryptoProvider, tls12_only: bool) -> ClientConnection {
    let mut roots = RootCertStore::empty();
    roots.add(p.cert.clone()).expect("root");
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    ClientConnection::new(Arc::new(cfg), "vault.test".try_into().expect("name")).expect("client conn")
}

/// Pump bytes between the two in memory until both finish or one errors.
fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), String> {
    for _ in 0..20 {
        let mut buf = Vec::new();
        c.write_tls(&mut buf).map_err(|e| e.to_string())?;
        if !buf.is_empty() {
            s.read_tls(&mut buf.as_slice()).map_err(|e| e.to_string())?;
            s.process_new_packets().map_err(|e| format!("server: {e}"))?;
        }
        let mut buf = Vec::new();
        s.write_tls(&mut buf).map_err(|e| e.to_string())?;
        if !buf.is_empty() {
            c.read_tls(&mut buf.as_slice()).map_err(|e| e.to_string())?;
            c.process_new_packets().map_err(|e| format!("client: {e}"))?;
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    Err("handshake did not finish".into())
}

fn crypto_selftest() -> Result<(), String> {
    use crypto::{e2e, keys::Key32, record, shamir, sign};
    let mk = Key32::generate().map_err(|e| e.to_string())?;
    let ph = [0u8; 32];
    let aad = record::RecordAad { format_version: 1, name: "probe/x", version: 1, policy_hash: &ph };
    let rec = record::seal(&mk, &aad, b"value").map_err(|e| e.to_string())?;
    record::verify_readback(&mk, &aad, &rec, b"value").map_err(|e| e.to_string())?;
    let agent = e2e::AgentKemSecret::generate().map_err(|e| e.to_string())?;
    let ctx = e2e::Context { request_id: &[7u8; 16], enrollment_id: b"e", name: "probe/x", version: 1 };
    let blob = e2e::seal_to_agent(&agent.public_key().map_err(|e| e.to_string())?, &ctx, b"value")
        .map_err(|e| e.to_string())?;
    let pt = e2e::open_from_vault(&agent, &ctx, &blob).map_err(|e| e.to_string())?;
    if pt.as_slice() != b"value" {
        return Err("e2e mismatch".into());
    }
    let k = sign::DualSigningKey::generate().map_err(|e| e.to_string())?;
    let sig = k.sign("probe", b"m").map_err(|e| e.to_string())?;
    sign::verify(k.public(), "probe", b"m", &sig).map_err(|e| e.to_string())?;
    let shares = shamir::split(&mk, 3, 5).map_err(|e| e.to_string())?;
    let v: Vec<&[u8]> = shares.iter().take(3).map(|s| s.as_slice()).collect();
    let back = shamir::combine(&v).map_err(|e| e.to_string())?;
    if back.expose() != mk.expose() {
        return Err("shamir mismatch".into());
    }
    Ok(())
}

fn main() {
    let mut failed = false;
    let mut report = |name: &str, r: Result<String, String>| match r {
        Ok(detail) => println!("PASS  {name}: {detail}"),
        Err(e) => {
            println!("FAIL  {name}: {e}");
            failed = true;
        }
    };

    report("crypto self-test (record, e2e, dual sign, shamir)", crypto_selftest().map(|()| "ok".into()));

    let p = pki();

    let mut s = server(&p);
    let mut c = client(&p, pq_provider(), false);
    report(
        "hybrid handshake",
        handshake(&mut c, &mut s).and_then(|()| {
            let group = c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
            let suite = c.negotiated_cipher_suite().map(|cs| format!("{:?}", cs.suite()));
            let ver = c.protocol_version().map(|v| format!("{v:?}"));
            match group.as_deref() {
                Some("X25519MLKEM768") => Ok(format!("{group:?} {suite:?} {ver:?}")),
                other => Err(format!("unexpected group {other:?}")),
            }
        }),
    );

    let mut s = server(&p);
    let mut c = client(&p, classical_provider(), false);
    report(
        "classical-only client refused",
        match handshake(&mut c, &mut s) {
            Ok(()) => Err("handshake succeeded without the hybrid group".into()),
            Err(e) => Ok(format!("refused ({e})")),
        },
    );

    let mut s = server(&p);
    let mut c = client(&p, classical_provider(), true);
    report(
        "TLS 1.2 client refused",
        match handshake(&mut c, &mut s) {
            Ok(()) => Err("TLS 1.2 handshake succeeded".into()),
            Err(e) => Ok(format!("refused ({e})")),
        },
    );

    println!("platform: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    std::process::exit(i32::from(failed));
}
