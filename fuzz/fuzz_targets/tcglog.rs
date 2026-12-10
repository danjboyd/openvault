//! TCG measured boot log parser (Windows evidence, docs/m5-plan.md step
//! 2): never panics, never returns more than MAX_EVENTS events, and every
//! accepted event names a PCR below 24.
#![no_main]

use libfuzzer_sys::fuzz_target;
use openvault_proto::tcglog::{EventLog, MAX_EVENTS};
use openvault_proto::tpm::PCR_COUNT;

fuzz_target!(|data: &[u8]| {
    if let Ok(log) = EventLog::decode(data) {
        assert!(log.events.len() <= MAX_EVENTS);
        assert!(log.events.iter().all(|e| usize::from(e.pcr) < PCR_COUNT));
    }
});
