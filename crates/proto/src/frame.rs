//! Frame header: `u8 version | u8 type | u16 flags | u32 length | payload`.

use zeroize::Zeroizing;

use crate::codec::{Reader, put_u8, put_u16, put_u32};
use crate::{MAX_PAYLOAD, PROTOCOL_VERSION, ProtoError};

/// Bytes in a frame header.
pub const HEADER_LEN: usize = 8;

/// Flag bits defined in this version. None are defined yet, so any set bit
/// is rejected.
pub const KNOWN_FLAGS: u16 = 0;

/// Which protocol a message type belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// Agent or vaultctl to vaultd, over TLS.
    Vault,
    /// Client library to vault-agent, over the local socket.
    Local,
}

/// Every message type code. Codes are unique across both protocols so a
/// frame can be rejected as unknown before its protocol is considered.
///
/// | Range | Use |
/// | --- | --- |
/// | `0x01`–`0x3f` | Vault protocol, agent traffic |
/// | `0x40`–`0x5f` | Vault protocol, admin requests (vaultctl) |
/// | `0x60`–`0x7f` | Vault protocol, admin responses (and, from `0x6b`, later requests: replication state, `AdminCancelOp`) |
/// | `0x80`–`0x8f` | Local protocol |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Hello = 0x01,
    AttestChallenge = 0x02,
    AttestResponse = 0x03,
    CertIssue = 0x04,
    Fetch = 0x05,
    Secret = 0x06,
    Invalidate = 0x07,
    Revoked = 0x08,
    Error = 0x09,
    AttestCredential = 0x0a,

    AdminStatus = 0x40,
    AdminUnseal = 0x41,
    AdminPut = 0x42,
    AdminRotate = 0x43,
    AdminDelete = 0x44,
    AdminList = 0x45,
    AdminGet = 0x46,
    AdminPolicyPush = 0x47,
    AdminEnrollBegin = 0x48,
    AdminEnrollPending = 0x49,
    AdminEnrollApprove = 0x4a,
    AdminEnrollRevoke = 0x4b,
    AdminEnrollMigrate = 0x4c,
    AdminApprove = 0x4d,
    AdminAuditTail = 0x4e,
    AdminAuditVerify = 0x4f,
    AdminBackupNow = 0x50,
    AdminBackupVerify = 0x51,
    AdminRestore = 0x52,
    AdminRekeyShares = 0x53,
    AdminRotateMaster = 0x54,
    AdminPromote = 0x55,
    AdminEkcaPush = 0x56,
    AdminOpsPending = 0x57,
    AdminAdminAdd = 0x58,
    AdminAdminRemove = 0x59,
    AdminAdminList = 0x5a,
    AdminOpGet = 0x5b,
    /// Replication, primary to standby (M6 piece 3).
    ReplHello = 0x5c,
    ReplAppend = 0x5d,
    ReplRoot = 0x5e,
    /// One admin's approval of one unseal with no rollback witness
    /// reachable (N40, M6).
    AdminUnsealWithout = 0x5f,

    AdminOk = 0x60,
    AdminPendingOp = 0x61,
    AdminStatusInfo = 0x62,
    AdminListResult = 0x63,
    AdminSecretValue = 0x64,
    AdminEnrollCode = 0x65,
    AdminEnrollList = 0x66,
    AdminAuditEntries = 0x67,
    AdminOpList = 0x68,
    AdminAdmins = 0x69,
    AdminOpRecord = 0x6a,
    /// Replication, the standby's answer.
    ReplState = 0x6b,
    /// The requesting admin withdraws their own pending operation. (The
    /// admin request range is full; requests added later take free codes
    /// here.)
    AdminCancelOp = 0x6c,

    LocalFetch = 0x80,
    LocalPing = 0x81,
    LocalOk = 0x82,
    LocalErr = 0x83,
}

impl MsgType {
    /// Every defined type, in code order.
    pub const ALL: [Self; 59] = [
        Self::Hello,
        Self::AttestChallenge,
        Self::AttestResponse,
        Self::CertIssue,
        Self::Fetch,
        Self::Secret,
        Self::Invalidate,
        Self::Revoked,
        Self::Error,
        Self::AttestCredential,
        Self::AdminStatus,
        Self::AdminUnseal,
        Self::AdminPut,
        Self::AdminRotate,
        Self::AdminDelete,
        Self::AdminList,
        Self::AdminGet,
        Self::AdminPolicyPush,
        Self::AdminEnrollBegin,
        Self::AdminEnrollPending,
        Self::AdminEnrollApprove,
        Self::AdminEnrollRevoke,
        Self::AdminEnrollMigrate,
        Self::AdminApprove,
        Self::AdminAuditTail,
        Self::AdminAuditVerify,
        Self::AdminBackupNow,
        Self::AdminBackupVerify,
        Self::AdminRestore,
        Self::AdminRekeyShares,
        Self::AdminRotateMaster,
        Self::AdminPromote,
        Self::AdminUnsealWithout,
        Self::AdminEkcaPush,
        Self::AdminOpsPending,
        Self::AdminAdminAdd,
        Self::AdminAdminRemove,
        Self::AdminAdminList,
        Self::AdminOpGet,
        Self::ReplHello,
        Self::ReplAppend,
        Self::ReplRoot,
        Self::AdminOk,
        Self::AdminPendingOp,
        Self::AdminStatusInfo,
        Self::AdminListResult,
        Self::AdminSecretValue,
        Self::AdminEnrollCode,
        Self::AdminEnrollList,
        Self::AdminAuditEntries,
        Self::AdminOpList,
        Self::AdminAdmins,
        Self::AdminOpRecord,
        Self::ReplState,
        Self::AdminCancelOp,
        Self::LocalFetch,
        Self::LocalPing,
        Self::LocalOk,
        Self::LocalErr,
    ];

    /// The wire code.
    #[must_use]
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Looks up a wire code.
    ///
    /// # Errors
    ///
    /// [`ProtoError::UnknownType`] if no message has that code.
    pub fn from_code(code: u8) -> Result<Self, ProtoError> {
        Self::ALL
            .iter()
            .copied()
            .find(|t| t.code() == code)
            .ok_or(ProtoError::UnknownType(code))
    }

    /// The protocol this type belongs to.
    #[must_use]
    pub fn protocol(self) -> Protocol {
        if self.code() >= 0x80 {
            Protocol::Local
        } else {
            Protocol::Vault
        }
    }
}

/// A decoded frame borrowing its payload from the input buffer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The message type.
    pub msg_type: MsgType,
    /// The flags field (always [`KNOWN_FLAGS`]-clean once decoded).
    pub flags: u16,
    /// The payload bytes.
    pub payload: &'a [u8],
}

impl core::fmt::Debug for Frame<'_> {
    // Payloads may carry secrets; show only their length.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Frame")
            .field("msg_type", &self.msg_type)
            .field("flags", &self.flags)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Reads the 8-byte header and returns the type, flags and payload length.
///
/// Useful to a stream reader that must learn how many payload bytes to wait
/// for. The length is already checked against [`MAX_PAYLOAD`].
///
/// # Errors
///
/// [`ProtoError::Truncated`], [`ProtoError::UnknownVersion`],
/// [`ProtoError::UnknownType`], [`ProtoError::UnknownFlags`] or
/// [`ProtoError::TooLarge`].
pub fn decode_header(header: &[u8]) -> Result<(MsgType, u16, usize), ProtoError> {
    let mut r = Reader::new(header);
    let version = r.u8()?;
    if version != PROTOCOL_VERSION {
        return Err(ProtoError::UnknownVersion(version));
    }
    let msg_type = MsgType::from_code(r.u8()?)?;
    let flags = r.u16()?;
    if flags & !KNOWN_FLAGS != 0 {
        return Err(ProtoError::UnknownFlags(flags));
    }
    let len = usize::try_from(r.u32()?).map_err(|_| ProtoError::TooLarge)?;
    if len > MAX_PAYLOAD {
        return Err(ProtoError::TooLarge);
    }
    Ok((msg_type, flags, len))
}

/// Decodes exactly one frame occupying all of `buf`.
///
/// # Errors
///
/// As [`decode_header`], plus [`ProtoError::Truncated`] if the payload is
/// short and [`ProtoError::TrailingBytes`] if `buf` holds more than one frame.
pub fn decode(buf: &[u8]) -> Result<Frame<'_>, ProtoError> {
    let mut r = Reader::new(buf);
    let (msg_type, flags, len) = decode_header(r.take(HEADER_LEN)?)?;
    let payload = r.take(len)?;
    r.finish()?;
    Ok(Frame {
        msg_type,
        flags,
        payload,
    })
}

/// Encodes a frame around an already-encoded payload.
///
/// # Errors
///
/// [`ProtoError::TooLarge`] if the payload exceeds [`MAX_PAYLOAD`].
pub fn encode(msg_type: MsgType, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
    encode_with(msg_type, |out| {
        out.extend_from_slice(payload);
        Ok(())
    })
}

/// Encodes a frame whose payload `body` writes in place.
///
/// The buffer is allocated once at the largest frame size, so writing the
/// body never reallocates and leaves no unwiped copies behind.
///
/// # Errors
///
/// Whatever `body` returns, or [`ProtoError::TooLarge`] if the payload
/// exceeds [`MAX_PAYLOAD`].
pub fn encode_with(
    msg_type: MsgType,
    body: impl FnOnce(&mut Vec<u8>) -> Result<(), ProtoError>,
) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + MAX_PAYLOAD));
    put_u8(&mut out, PROTOCOL_VERSION);
    put_u8(&mut out, msg_type.code());
    put_u16(&mut out, 0);
    put_u32(&mut out, 0);
    body(&mut out)?;
    let len = out
        .len()
        .checked_sub(HEADER_LEN)
        .ok_or(ProtoError::Truncated)?;
    if len > MAX_PAYLOAD {
        return Err(ProtoError::TooLarge);
    }
    let len_bytes = u32::try_from(len)
        .map_err(|_| ProtoError::TooLarge)?
        .to_be_bytes();
    let slot = out.get_mut(4..HEADER_LEN).ok_or(ProtoError::Truncated)?;
    slot.copy_from_slice(&len_bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_round_trip() {
        for t in MsgType::ALL {
            assert_eq!(MsgType::from_code(t.code()), Ok(t));
        }
        let mut codes: Vec<u8> = MsgType::ALL.iter().map(|t| t.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), MsgType::ALL.len());
    }

    #[test]
    fn round_trip() {
        let f = encode(MsgType::LocalPing, b"abc").unwrap();
        assert_eq!(&f[..], &[1, 0x81, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c']);
        let d = decode(&f).unwrap();
        assert_eq!(d.msg_type, MsgType::LocalPing);
        assert_eq!(d.payload, b"abc");
    }

    #[test]
    fn rejects_unknown_version() {
        assert_eq!(
            decode(&[2, 0x81, 0, 0, 0, 0, 0, 0]),
            Err(ProtoError::UnknownVersion(2))
        );
        assert_eq!(
            decode(&[0, 0x81, 0, 0, 0, 0, 0, 0]),
            Err(ProtoError::UnknownVersion(0))
        );
    }

    #[test]
    fn rejects_unknown_type() {
        assert_eq!(
            decode(&[1, 0x00, 0, 0, 0, 0, 0, 0]),
            Err(ProtoError::UnknownType(0))
        );
        assert_eq!(
            decode(&[1, 0xff, 0, 0, 0, 0, 0, 0]),
            Err(ProtoError::UnknownType(0xff))
        );
    }

    #[test]
    fn rejects_unknown_flags() {
        assert_eq!(
            decode(&[1, 0x81, 0, 1, 0, 0, 0, 0]),
            Err(ProtoError::UnknownFlags(1))
        );
    }

    #[test]
    fn rejects_oversize_length() {
        let over = u32::try_from(MAX_PAYLOAD + 1).unwrap().to_be_bytes();
        let mut h = vec![1, 0x81, 0, 0];
        h.extend_from_slice(&over);
        assert_eq!(decode(&h), Err(ProtoError::TooLarge));
        assert_eq!(
            encode(MsgType::LocalPing, &vec![0; MAX_PAYLOAD + 1]),
            Err(ProtoError::TooLarge)
        );
    }

    #[test]
    fn accepts_max_payload() {
        let f = encode(MsgType::LocalPing, &vec![7; MAX_PAYLOAD]).unwrap();
        assert_eq!(decode(&f).unwrap().payload.len(), MAX_PAYLOAD);
    }

    #[test]
    fn rejects_short_input() {
        assert_eq!(decode(&[1, 0x81, 0]), Err(ProtoError::Truncated));
        assert_eq!(
            decode(&[1, 0x81, 0, 0, 0, 0, 0, 2, 9]),
            Err(ProtoError::Truncated)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        assert_eq!(
            decode(&[1, 0x81, 0, 0, 0, 0, 0, 1, 9, 9]),
            Err(ProtoError::TrailingBytes)
        );
    }

    #[test]
    fn debug_hides_payload() {
        let f = encode(MsgType::LocalOk, b"hunter2").unwrap();
        let shown = format!("{:?}", decode(&f).unwrap());
        assert!(!shown.contains("hunter2"));
    }
}
