//! The policy process's request handler: arbitrary requests against a
//! loaded policy never panic. The first byte picks the op.
#![no_main]

use libfuzzer_sys::fuzz_target;

const POLICY: &[u8] = b"group web { web01 web02 }
secret \"db/pw\" {
    allow group web account \"billing\" app \"/usr/bin/billing\" tier T3
    lease soft 30m hard 4h
    location any
}
secret \"t1/only\" { allow host web01 account \"ops\" tier T1 }
";

fuzz_target!(|data: &[u8]| {
    if let Some((op, body)) = data.split_first() {
        vaultd::fuzzing::policy_request(POLICY, *op, body);
    }
});
