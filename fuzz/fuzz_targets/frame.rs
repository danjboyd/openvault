//! Frame header parser: never panics; any accepted frame re-encodes to the
//! same bytes and decodes again to the same frame.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto::frame;

fuzz_target!(|data: &[u8]| {
    if let Ok(f) = frame::decode(data) {
        let again = frame::encode(f.msg_type, f.payload).expect("accepted frame must re-encode");
        assert_eq!(&again[..], data, "frame encoding not canonical");
        let f2 = frame::decode(&again).expect("re-encoded frame must decode");
        assert_eq!(f2, f);
    }
});
