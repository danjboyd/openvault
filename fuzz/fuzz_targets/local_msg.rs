//! Local protocol: as `vault_msg`, for the client-to-agent messages.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto::MsgType;
use proto::local::LocalMsg;

fuzz_target!(|data: &[u8]| {
    let Some((&code, payload)) = data.split_first() else {
        return;
    };
    // Map onto the local range so most inputs reach a local parser.
    let Ok(t) = MsgType::from_code(0x80 | (code & 0x03)) else {
        return;
    };
    if let Ok(m) = LocalMsg::decode(t, payload) {
        let mut body = Vec::new();
        m.encode_body(&mut body).expect("accepted message must re-encode");
        assert_eq!(body, payload, "body encoding not canonical");
        let f = m.encode_frame().expect("accepted message must frame");
        let m2 = LocalMsg::decode_frame(&f).expect("framed message must decode");
        assert_eq!(m2, m);
    }
    if let Ok(m) = LocalMsg::decode_frame(data) {
        let f = m.encode_frame().expect("accepted frame must re-encode");
        assert_eq!(&f[..], data);
    }
});
