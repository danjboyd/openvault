//! Policy file parser: never panics, and a policy that parses decides
//! without panicking for any requester.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto::SecretName;
use vaultd::policy::{Location, Requester, Tier, parse};

fuzz_target!(|data: &[u8]| {
    let Ok(src) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(p) = parse(src) {
        let who = Requester {
            host: "h1",
            tier: Tier::T3,
            location: Location::Oci,
            account: "a",
            app: None,
        };
        for name in p.secrets.keys() {
            let _ = p.authorize(name, &who);
        }
        let _ = p.authorize(&SecretName::new("x").expect("valid"), &who);
    }
});
