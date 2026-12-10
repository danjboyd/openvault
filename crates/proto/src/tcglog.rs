//! The TCG measured boot log (spec § Per-platform evidence, Windows: "Quote
//! plus the TCG measured boot log"; docs/m5-plan.md step 2).
//!
//! Format: TCG PC Client Platform Firmware Profile, crypto-agile log. The
//! first event is a SHA-1-format `TCG_PCClientPCREvent` carrying the
//! `TCG_EfiSpecIDEvent` ("Spec ID Event03"), which lists the digest
//! algorithms and their sizes. Every later event is a `TCG_PCR_EVENT2`:
//! PCR index, event type, a `TPML_DIGEST_VALUES` with one digest per listed
//! algorithm, and the event data. Everything is little-endian, unlike the
//! TPM's own structures.
//!
//! This module only parses. [`crate::tpm`]'s quote carries the digest of
//! the PCR values; `crypto::tpm::replay` recomputes the PCRs from the
//! SHA-256 digests here, so a log is believed only if it reproduces what
//! the TPM signed. Event data is skipped, not kept: policy works on PCR
//! values.

use crate::ProtoError;
use crate::codec::Reader;
use crate::tpm::{ALG_SHA256, PCR_COUNT};

/// Largest log accepted. It must fit in one frame with the rest of the
/// evidence (128 KiB). Windows logs are usually 30–100 KiB.
pub const MAX_LOG: usize = 120 * 1024;
/// Most events accepted.
pub const MAX_EVENTS: usize = 4096;
/// Most digest algorithms in the Spec ID event.
const MAX_ALGS: usize = 8;

/// `EV_NO_ACTION`: informational, never extended into a PCR.
pub const EV_NO_ACTION: u32 = 0x0000_0003;

const SPEC_ID_SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";
const STARTUP_LOCALITY: &[u8; 16] = b"StartupLocality\0";
const ALG_SHA1: u16 = 0x0004;

/// One measured event: what the firmware or OS extended into a PCR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// PCR index, below [`PCR_COUNT`].
    pub pcr: u8,
    /// Event type (`EV_*`).
    pub event_type: u32,
    /// The SHA-256 digest extended.
    pub sha256: [u8; 32],
}

/// A parsed log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventLog {
    /// Events to extend, in order (`EV_NO_ACTION` events are left out).
    pub events: Vec<Event>,
    /// The locality the TPM started in, from a `StartupLocality` event: it
    /// is the initial value of PCR 0's last byte.
    pub startup_locality: u8,
}

fn le16(r: &mut Reader<'_>) -> Result<u16, ProtoError> {
    r.array::<2>().map(u16::from_le_bytes)
}

fn le32(r: &mut Reader<'_>) -> Result<u32, ProtoError> {
    r.array::<4>().map(u32::from_le_bytes)
}

fn len32(r: &mut Reader<'_>) -> Result<usize, ProtoError> {
    usize::try_from(le32(r)?).map_err(|_| ProtoError::TooLarge)
}

/// The digest sizes the Spec ID event announces, in order.
fn spec_id(data: &[u8]) -> Result<Vec<(u16, usize)>, ProtoError> {
    let mut r = Reader::new(data);
    if &r.array::<16>()? != SPEC_ID_SIGNATURE {
        return Err(ProtoError::BadValue);
    }
    let _platform_class = le32(&mut r)?;
    let (_minor, major, _errata) = (r.u8()?, r.u8()?, r.u8()?);
    let _uintn_size = r.u8()?;
    if major != 2 {
        return Err(ProtoError::BadValue);
    }
    let n = len32(&mut r)?;
    if n == 0 || n > MAX_ALGS {
        return Err(ProtoError::TooLarge);
    }
    let mut algs = Vec::with_capacity(n);
    for _ in 0..n {
        let alg = le16(&mut r)?;
        let size = usize::from(le16(&mut r)?);
        // A digest is at most SHA-512's 64 bytes; zero would be nonsense.
        if size == 0 || size > 64 || algs.iter().any(|(a, _)| *a == alg) {
            return Err(ProtoError::BadValue);
        }
        if alg == ALG_SHA256 && size != 32 || alg == ALG_SHA1 && size != 20 {
            return Err(ProtoError::BadValue);
        }
        algs.push((alg, size));
    }
    if !algs.iter().any(|(a, _)| *a == ALG_SHA256) {
        return Err(ProtoError::BadValue);
    }
    let vendor = usize::from(r.u8()?);
    r.take(vendor)?;
    r.finish()?;
    Ok(algs)
}

impl EventLog {
    /// Parse a whole crypto-agile log, as `Tbsi_Get_TCG_Log` or
    /// `/sys/kernel/security/tpm0/binary_bios_measurements` returns it.
    ///
    /// # Errors
    /// [`ProtoError`] for anything malformed, oversize, without a SHA-256
    /// bank, with a PCR index of 24 or more, or with trailing bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() > MAX_LOG {
            return Err(ProtoError::TooLarge);
        }
        let mut r = Reader::new(buf);
        // Header: TCG_PCClientPCREvent with a SHA-1-sized digest.
        let (pcr, ty) = (le32(&mut r)?, le32(&mut r)?);
        let digest = r.array::<20>()?;
        let len = len32(&mut r)?;
        let data = r.take(len)?;
        if pcr != 0 || ty != EV_NO_ACTION || digest != [0; 20] {
            return Err(ProtoError::BadValue);
        }
        let algs = spec_id(data)?;

        let mut log = Self::default();
        let mut seen = 0usize;
        let mut pcr0_extended = false;
        while !r.is_empty() {
            seen = seen.saturating_add(1);
            if seen > MAX_EVENTS {
                return Err(ProtoError::TooLarge);
            }
            let pcr = le32(&mut r)?;
            let event_type = le32(&mut r)?;
            let pcr = u8::try_from(pcr)
                .ok()
                .filter(|p| usize::from(*p) < PCR_COUNT)
                .ok_or(ProtoError::BadValue)?;
            // TPML_DIGEST_VALUES: at most one digest per announced
            // algorithm. Windows logs its own events in the active bank
            // only (SHA-256 on the test host, which announces four), so
            // not every announced bank need be present; an extended event
            // still needs SHA-256, the only one replayed.
            let count = len32(&mut r)?;
            if count == 0 || count > algs.len() {
                return Err(ProtoError::BadValue);
            }
            let mut sha256 = None;
            let mut got = 0u16;
            for _ in 0..count {
                let alg = le16(&mut r)?;
                let (i, (_, size)) = algs
                    .iter()
                    .enumerate()
                    .find(|(_, (a, _))| *a == alg)
                    .ok_or(ProtoError::BadValue)?;
                let bit = 1u16.checked_shl(u32::try_from(i).map_err(|_| ProtoError::TooLarge)?);
                let bit = bit.ok_or(ProtoError::TooLarge)?;
                if got & bit != 0 {
                    return Err(ProtoError::BadValue); // same algorithm twice
                }
                got |= bit;
                let d = r.take(*size)?;
                if alg == ALG_SHA256 {
                    sha256 = Some(<[u8; 32]>::try_from(d).map_err(|_| ProtoError::BadValue)?);
                }
            }
            let len = len32(&mut r)?;
            let data = r.take(len)?;
            if event_type == EV_NO_ACTION {
                // StartupLocality sets PCR 0's starting value, so it must
                // come before anything is extended into PCR 0.
                if let Some(rest) = data.strip_prefix(STARTUP_LOCALITY.as_slice()) {
                    let [loc] = rest else {
                        return Err(ProtoError::BadValue);
                    };
                    if pcr != 0 || pcr0_extended {
                        return Err(ProtoError::BadValue);
                    }
                    log.startup_locality = *loc;
                }
                continue;
            }
            pcr0_extended |= pcr == 0;
            log.events.push(Event {
                pcr,
                event_type,
                sha256: sha256.ok_or(ProtoError::BadValue)?,
            });
        }
        Ok(log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log builder for the tests (and the fuzz seed corpus).
    pub(crate) struct Builder {
        out: Vec<u8>,
        algs: Vec<(u16, usize)>,
    }

    impl Builder {
        pub(crate) fn new(algs: &[(u16, usize)]) -> Self {
            let mut spec = Vec::new();
            spec.extend_from_slice(SPEC_ID_SIGNATURE);
            spec.extend_from_slice(&0u32.to_le_bytes()); // platform class
            spec.extend_from_slice(&[0, 2, 0, 2]); // 2.0 errata 0, uintn 8
            spec.extend_from_slice(&u32::try_from(algs.len()).unwrap().to_le_bytes());
            for (a, s) in algs {
                spec.extend_from_slice(&a.to_le_bytes());
                spec.extend_from_slice(&u16::try_from(*s).unwrap().to_le_bytes());
            }
            spec.push(0); // no vendor info
            let mut out = Vec::new();
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
            out.extend_from_slice(&[0; 20]);
            out.extend_from_slice(&u32::try_from(spec.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&spec);
            Self {
                out,
                algs: algs.to_vec(),
            }
        }

        pub(crate) fn event(mut self, pcr: u32, ty: u32, fill: u8, data: &[u8]) -> Self {
            self.out.extend_from_slice(&pcr.to_le_bytes());
            self.out.extend_from_slice(&ty.to_le_bytes());
            self.out
                .extend_from_slice(&u32::try_from(self.algs.len()).unwrap().to_le_bytes());
            for (a, s) in &self.algs {
                self.out.extend_from_slice(&a.to_le_bytes());
                self.out.extend(core::iter::repeat_n(fill, *s));
            }
            self.out
                .extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            self.out.extend_from_slice(data);
            self
        }

        /// An event carrying digests for `algs` only (a subset, or a
        /// malformed list).
        pub(crate) fn event_in(mut self, pcr: u32, ty: u32, algs: &[(u16, usize)]) -> Self {
            self.out.extend_from_slice(&pcr.to_le_bytes());
            self.out.extend_from_slice(&ty.to_le_bytes());
            self.out
                .extend_from_slice(&u32::try_from(algs.len()).unwrap().to_le_bytes());
            for (a, s) in algs {
                self.out.extend_from_slice(&a.to_le_bytes());
                self.out.extend(core::iter::repeat_n(0x33, *s));
            }
            self.out.extend_from_slice(&0u32.to_le_bytes());
            self
        }

        pub(crate) fn build(self) -> Vec<u8> {
            self.out
        }
    }

    const BOTH: [(u16, usize); 2] = [(ALG_SHA1, 20), (ALG_SHA256, 32)];

    #[test]
    fn parses_events_and_locality() {
        let mut loc = STARTUP_LOCALITY.to_vec();
        loc.push(3);
        let log = Builder::new(&BOTH)
            .event(0, EV_NO_ACTION, 0, &loc)
            .event(0, 0x8000_0008, 0x11, b"firmware")
            .event(7, 0x8000_00e0, 0x22, b"")
            .build();
        let l = EventLog::decode(&log).unwrap();
        assert_eq!(l.startup_locality, 3);
        assert_eq!(
            l.events,
            vec![
                Event {
                    pcr: 0,
                    event_type: 0x8000_0008,
                    sha256: [0x11; 32]
                },
                Event {
                    pcr: 7,
                    event_type: 0x8000_00e0,
                    sha256: [0x22; 32]
                },
            ]
        );
    }

    #[test]
    fn refuses_bad_logs() {
        let good = Builder::new(&BOTH).event(4, 1, 1, b"x").build();
        assert!(EventLog::decode(&good).is_ok());
        // Every truncation fails (the header alone is the empty log).
        let header = Builder::new(&BOTH).build().len();
        for n in (0..good.len()).filter(|n| *n != header) {
            assert!(EventLog::decode(&good[..n]).is_err(), "prefix {n}");
        }
        // A trailing byte starts an event that can't complete.
        let mut t = good.clone();
        t.push(0);
        assert!(EventLog::decode(&t).is_err());
        // No SHA-256 bank.
        let sha1 = Builder::new(&[(ALG_SHA1, 20)]).build();
        assert_eq!(EventLog::decode(&sha1), Err(ProtoError::BadValue));
        // PCR 24.
        let p = Builder::new(&BOTH).event(24, 1, 1, b"").build();
        assert_eq!(EventLog::decode(&p), Err(ProtoError::BadValue));
        // StartupLocality after PCR 0 was extended.
        let mut loc = STARTUP_LOCALITY.to_vec();
        loc.push(3);
        let late = Builder::new(&BOTH)
            .event(0, 1, 1, b"")
            .event(0, EV_NO_ACTION, 0, &loc)
            .build();
        assert_eq!(EventLog::decode(&late), Err(ProtoError::BadValue));
        // Oversize.
        assert_eq!(
            EventLog::decode(&vec![0; MAX_LOG + 1]),
            Err(ProtoError::TooLarge)
        );
        // Wrong SHA-256 size in the Spec ID event.
        let wrong = Builder::new(&[(ALG_SHA256, 20)]).build();
        assert_eq!(EventLog::decode(&wrong), Err(ProtoError::BadValue));
    }

    #[test]
    fn events_may_carry_a_subset_of_the_banks() {
        let sha256 = [(ALG_SHA256, 32)];
        let ok = Builder::new(&BOTH).event_in(12, 6, &sha256).build();
        let l = EventLog::decode(&ok).unwrap();
        assert_eq!(l.events[0].sha256, [0x33; 32]);
        // An extended event without SHA-256, an empty list, more digests
        // than banks, or one bank twice: refused.
        for bad in [
            &[(ALG_SHA1, 20)][..],
            &[][..],
            &[(ALG_SHA1, 20), (ALG_SHA256, 32), (ALG_SHA256, 32)][..],
            &[(ALG_SHA256, 32), (ALG_SHA256, 32)][..],
        ] {
            let b = Builder::new(&BOTH).event_in(12, 6, bad).build();
            assert!(EventLog::decode(&b).is_err(), "{bad:?}");
        }
        // EV_NO_ACTION needs no SHA-256.
        let b = Builder::new(&BOTH)
            .event_in(0, EV_NO_ACTION, &[(ALG_SHA1, 20)])
            .build();
        assert!(EventLog::decode(&b).is_ok());
    }

    /// The boot log of the Windows Server 2022 test host (OCI shielded
    /// instance, vTPM; 2026-12-10). Public measurement data. Firmware
    /// events carry four banks, Windows' own only SHA-256.
    #[test]
    fn real_windows_log_parses() {
        let b = include_bytes!("../tests/fixtures/tpm/windows-tcglog.bin");
        let l = EventLog::decode(b).unwrap();
        assert!(l.events.len() > 20);
        assert!(l.events.iter().any(|e| e.pcr == 0));
        assert!(l.events.iter().any(|e| e.pcr == 7));
        assert!(l.events.iter().any(|e| e.pcr == 12));
    }
}
