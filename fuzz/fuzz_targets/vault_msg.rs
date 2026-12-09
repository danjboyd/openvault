//! Vault protocol: the first byte picks a message type, the rest is the
//! payload, so the fuzzer reaches every body parser directly. Any accepted
//! message must round-trip byte for byte, both as a body and as a frame.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto::MsgType;
use proto::vault::VaultMsg;

fuzz_target!(|data: &[u8]| {
    let Some((&code, payload)) = data.split_first() else {
        return;
    };
    let Ok(t) = MsgType::from_code(code) else {
        return;
    };
    if let Ok(m) = VaultMsg::decode(t, payload) {
        let mut body = Vec::new();
        m.encode_body(&mut body).expect("accepted message must re-encode");
        assert_eq!(body, payload, "body encoding not canonical");
        let f = m.encode_frame().expect("accepted message must frame");
        let m2 = VaultMsg::decode_frame(&f).expect("framed message must decode");
        assert_eq!(m2, m);
    }
    // Whole-frame path too.
    if let Ok(m) = VaultMsg::decode_frame(data) {
        let f = m.encode_frame().expect("accepted frame must re-encode");
        assert_eq!(&f[..], data);
    }
});
