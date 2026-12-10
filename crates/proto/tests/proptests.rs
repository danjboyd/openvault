//! Property tests: parsers never panic, accept only canonical encodings, and
//! round-trip structured messages.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "integration test helpers: a failure here is a test failure"
)]
use proptest::prelude::*;
use proto::local::{LocalFetch, LocalMsg, LocalOk};
use proto::vault::{
    AdminPut, CallerClaims, Fetch, Hello, Invalidate, InvalidateEntry, Secret, VaultMsg,
};
use proto::{MAX_SECRET, MsgType, SecretBytes, SecretName, frame};

fn name() -> impl Strategy<Value = SecretName> {
    "[a-z0-9][a-z0-9._/-]{0,254}".prop_map(|s| SecretName::new(&s).unwrap())
}

fn short_string() -> impl Strategy<Value = String> {
    ".{0,40}"
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..max)
}

fn claims() -> impl Strategy<Value = CallerClaims> {
    (short_string(), short_string(), short_string(), bytes(65)).prop_map(
        |(account, app_name, exe_path, exe_hash)| CallerClaims {
            account,
            app_name,
            exe_path,
            exe_hash,
        },
    )
}

fn vault_msg() -> impl Strategy<Value = VaultMsg> {
    prop_oneof![
        (
            any::<[u8; 16]>(),
            bytes(8),
            short_string(),
            any::<Option<[u8; 16]>>()
        )
            .prop_map(|(request_id, versions, agent_version, enrollment_id)| {
                VaultMsg::Hello(Hello {
                    request_id,
                    versions,
                    agent_version,
                    enrollment_id,
                })
            }),
        (any::<[u8; 16]>(), name(), any::<Option<u64>>(), claims()).prop_map(
            |(request_id, name, version, claims)| VaultMsg::Fetch(Fetch {
                request_id,
                name,
                version,
                claims,
            })
        ),
        (
            any::<[u8; 16]>(),
            name(),
            any::<u64>(),
            bytes(2048),
            any::<u64>(),
            any::<u64>()
        )
            .prop_map(
                |(request_id, name, version, wrapped, soft_expiry, hard_expiry)| {
                    VaultMsg::Secret(Secret {
                        request_id,
                        name,
                        version,
                        wrapped,
                        soft_expiry,
                        hard_expiry,
                    })
                }
            ),
        (
            any::<[u8; 16]>(),
            proptest::collection::vec((name(), any::<Option<u64>>()), 0..8)
        )
            .prop_map(|(request_id, list)| VaultMsg::Invalidate(Invalidate {
                request_id,
                entries: list
                    .into_iter()
                    .map(|(name, version)| InvalidateEntry { name, version })
                    .collect(),
            })),
        (any::<[u8; 16]>(), name(), bytes(4096)).prop_map(|(request_id, name, v)| {
            VaultMsg::AdminPut(AdminPut {
                request_id,
                name,
                value: SecretBytes::from_slice(&v),
                issued_at: 1,
                auth: proto::vault::AdminAuth {
                    cert_der: vec![2; 30],
                    signature: vec![1; 64],
                },
            })
        }),
    ]
}

fn local_msg() -> impl Strategy<Value = LocalMsg> {
    prop_oneof![
        (any::<[u8; 16]>(), name())
            .prop_map(|(request_id, name)| LocalMsg::Fetch(LocalFetch { request_id, name })),
        (any::<[u8; 16]>(), any::<u64>(), bytes(4096)).prop_map(|(request_id, version, v)| {
            LocalMsg::Ok(LocalOk {
                request_id,
                version,
                value: SecretBytes::from_slice(&v),
            })
        }),
    ]
}

proptest! {
    #[test]
    fn frame_decode_never_panics_and_is_canonical(buf in bytes(256)) {
        if let Ok(f) = frame::decode(&buf) {
            let again = frame::encode(f.msg_type, f.payload).unwrap();
            prop_assert_eq!(&again[..], &buf[..]);
        }
    }

    #[test]
    fn valid_header_with_random_payload(code_idx in 0usize..43, payload in bytes(512)) {
        let t = MsgType::ALL[code_idx];
        let f = frame::encode(t, &payload).unwrap();
        let d = frame::decode(&f).unwrap();
        prop_assert_eq!(d.msg_type, t);
        prop_assert_eq!(d.payload, &payload[..]);
        // Any successful message decode must re-encode to the same bytes.
        if let Ok(m) = VaultMsg::decode(t, &payload) {
            let mut out = Vec::new();
            m.encode_body(&mut out).unwrap();
            prop_assert_eq!(out, payload.clone());
        }
        if let Ok(m) = LocalMsg::decode(t, &payload) {
            let mut out = Vec::new();
            m.encode_body(&mut out).unwrap();
            prop_assert_eq!(out, payload);
        }
    }

    #[test]
    fn vault_round_trip(m in vault_msg()) {
        let f = m.encode_frame().unwrap();
        let d = VaultMsg::decode_frame(&f).unwrap();
        prop_assert_eq!(&d, &m);
        prop_assert_eq!(d.encode_frame().unwrap(), f);
    }

    #[test]
    fn local_round_trip(m in local_msg()) {
        let f = m.encode_frame().unwrap();
        let d = LocalMsg::decode_frame(&f).unwrap();
        prop_assert_eq!(&d, &m);
        prop_assert_eq!(d.encode_frame().unwrap(), f);
    }

    #[test]
    fn vault_mutations_never_panic(m in vault_msg(), idx in any::<prop::sample::Index>(), b in any::<u8>()) {
        let mut f = m.encode_frame().unwrap().to_vec();
        let i = idx.index(f.len());
        f[i] = b;
        if let Ok(d) = VaultMsg::decode_frame(&f) {
            prop_assert_eq!(&d.encode_frame().unwrap()[..], &f[..]);
        }
    }

    #[test]
    fn valid_names_accepted(n in "[a-z0-9][a-z0-9._/-]{0,254}") {
        prop_assert!(SecretName::new(&n).is_ok());
    }

    #[test]
    fn names_with_a_forbidden_char_rejected(
        prefix in "[a-z0-9]{1,20}",
        bad in "[^a-z0-9._/-]",
        suffix in "[a-z0-9]{0,20}",
    ) {
        let s = format!("{prefix}{bad}{suffix}");
        prop_assert!(SecretName::new(&s).is_err());
    }

    #[test]
    fn local_ok_size_cap(len in (MAX_SECRET - 2)..(MAX_SECRET + 3)) {
        let m = LocalMsg::Ok(LocalOk {
            request_id: [0; 16],
            version: 1,
            value: SecretBytes::from_slice(&vec![0; len]),
        });
        prop_assert_eq!(m.encode_frame().is_ok(), len <= MAX_SECRET);
    }
}
