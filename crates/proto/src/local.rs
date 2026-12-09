//! Local protocol messages (client library to vault-agent, over a Unix socket
//! or named pipe).
//!
//! Requests carry a [`RequestId`] (spec § Common rules: every request does)
//! and responses echo it, so the agent can forward it to the vault and the
//! audit log can tie a library call to its vault request.

use zeroize::Zeroizing;

use crate::codec::{Reader, SecretBytes, put_blob, put_u16, put_u64};
use crate::frame::{self, MsgType, Protocol};
use crate::vault::ErrorCode;
use crate::{MAX_SECRET, Message, ProtoError, RequestId, SecretName};

/// `FETCH(name)`: the latest version of a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalFetch {
    pub request_id: RequestId,
    pub name: SecretName,
}

impl Message for LocalFetch {
    const TYPE: MsgType = MsgType::LocalFetch;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        self.name.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: r.array()?,
            name: SecretName::read(r)?,
        })
    }
}

/// `PING`: liveness check. The agent answers with `PING` echoing the request
/// ID, so `OK` always carries a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalPing {
    pub request_id: RequestId,
}

impl Message for LocalPing {
    const TYPE: MsgType = MsgType::LocalPing;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: r.array()?,
        })
    }
}

/// `OK(version, len, bytes)`: the secret's plaintext, at most 64 KiB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalOk {
    pub request_id: RequestId,
    pub version: u64,
    /// Secret. The `u32` length prefix is the spec's `len`.
    pub value: SecretBytes,
}

impl Message for LocalOk {
    const TYPE: MsgType = MsgType::LocalOk;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u64(out, self.version);
        put_blob(out, self.value.expose(), MAX_SECRET)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: r.array()?,
            version: r.u64()?,
            value: r.secret(MAX_SECRET)?,
        })
    }
}

/// `ERR(code)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalErr {
    pub request_id: RequestId,
    pub code: ErrorCode,
}

impl Message for LocalErr {
    const TYPE: MsgType = MsgType::LocalErr;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u16(out, self.code.0);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: r.array()?,
            code: ErrorCode(r.u16()?),
        })
    }
}

/// Any local-protocol message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalMsg {
    Fetch(LocalFetch),
    Ping(LocalPing),
    Ok(LocalOk),
    Err(LocalErr),
}

impl LocalMsg {
    /// The frame type code for this message.
    #[must_use]
    pub fn msg_type(&self) -> MsgType {
        match self {
            Self::Fetch(_) => MsgType::LocalFetch,
            Self::Ping(_) => MsgType::LocalPing,
            Self::Ok(_) => MsgType::LocalOk,
            Self::Err(_) => MsgType::LocalErr,
        }
    }

    /// Appends the message body (no frame header) to `out`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a field exceeds its limit.
    pub fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        match self {
            Self::Fetch(m) => m.encode_body(out),
            Self::Ping(m) => m.encode_body(out),
            Self::Ok(m) => m.encode_body(out),
            Self::Err(m) => m.encode_body(out),
        }
    }

    /// Encodes the message as a complete frame.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a field exceeds its limit.
    pub fn encode_frame(&self) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        frame::encode_with(self.msg_type(), |out| self.encode_body(out))
    }

    /// Decodes a payload of the given type, rejecting trailing bytes.
    ///
    /// # Errors
    ///
    /// [`ProtoError::WrongProtocol`] for a vault-protocol type, or any error
    /// from the message's decoder.
    pub fn decode(msg_type: MsgType, payload: &[u8]) -> Result<Self, ProtoError> {
        if msg_type.protocol() != Protocol::Local {
            return Err(ProtoError::WrongProtocol);
        }
        match msg_type {
            MsgType::LocalFetch => Ok(Self::Fetch(LocalFetch::decode(payload)?)),
            MsgType::LocalPing => Ok(Self::Ping(LocalPing::decode(payload)?)),
            MsgType::LocalOk => Ok(Self::Ok(LocalOk::decode(payload)?)),
            MsgType::LocalErr => Ok(Self::Err(LocalErr::decode(payload)?)),
            _ => Err(ProtoError::WrongProtocol),
        }
    }

    /// Decodes exactly one complete frame.
    ///
    /// # Errors
    ///
    /// Any frame error from [`frame::decode`] or message error from
    /// [`LocalMsg::decode`].
    pub fn decode_frame(buf: &[u8]) -> Result<Self, ProtoError> {
        let f = frame::decode(buf)?;
        Self::decode(f.msg_type, f.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{put_string, put_u32};

    const RID: RequestId = [5; 16];

    fn samples() -> Vec<LocalMsg> {
        vec![
            LocalMsg::Fetch(LocalFetch {
                request_id: RID,
                name: SecretName::new("db/prod/password").unwrap(),
            }),
            LocalMsg::Ping(LocalPing { request_id: RID }),
            LocalMsg::Ok(LocalOk {
                request_id: RID,
                version: 3,
                value: SecretBytes::from_slice(b"hunter2"),
            }),
            LocalMsg::Ok(LocalOk {
                request_id: RID,
                version: 1,
                value: SecretBytes::from_slice(&vec![0xee; MAX_SECRET]),
            }),
            LocalMsg::Err(LocalErr {
                request_id: RID,
                code: ErrorCode::NOT_FOUND,
            }),
        ]
    }

    #[test]
    fn samples_round_trip_canonically() {
        for m in samples() {
            let f = m.encode_frame().unwrap();
            let d = LocalMsg::decode_frame(&f).unwrap();
            assert_eq!(d, m);
            assert_eq!(d.encode_frame().unwrap(), f);
        }
    }

    #[test]
    fn exact_wire_layout_of_ok() {
        let m = LocalMsg::Ok(LocalOk {
            request_id: RID,
            version: 2,
            value: SecretBytes::from_slice(b"pw"),
        });
        let f = m.encode_frame().unwrap();
        let mut want = vec![1, 0x82, 0, 0, 0, 0, 0, 30];
        want.extend_from_slice(&RID);
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2, b'p', b'w']);
        assert_eq!(&f[..], &want[..]);
    }

    #[test]
    fn truncations_and_trailing_rejected() {
        for m in samples() {
            let mut body = Vec::new();
            m.encode_body(&mut body).unwrap();
            for cut in 0..body.len() {
                assert!(LocalMsg::decode(m.msg_type(), &body[..cut]).is_err());
            }
            body.push(0);
            assert_eq!(
                LocalMsg::decode(m.msg_type(), &body),
                Err(ProtoError::TrailingBytes)
            );
        }
    }

    #[test]
    fn vault_types_are_wrong_protocol() {
        assert_eq!(
            LocalMsg::decode(MsgType::Fetch, &[]),
            Err(ProtoError::WrongProtocol)
        );
    }

    #[test]
    fn oversize_secret_rejected() {
        let mut body = RID.to_vec();
        put_u64(&mut body, 1);
        put_u32(&mut body, u32::try_from(MAX_SECRET + 1).unwrap());
        body.extend(vec![0; MAX_SECRET + 1]);
        assert_eq!(
            LocalMsg::decode(MsgType::LocalOk, &body),
            Err(ProtoError::TooLarge)
        );
        let m = LocalMsg::Ok(LocalOk {
            request_id: RID,
            version: 1,
            value: SecretBytes::from_slice(&vec![0; MAX_SECRET + 1]),
        });
        assert_eq!(m.encode_frame(), Err(ProtoError::TooLarge));
    }

    #[test]
    fn bad_name_rejected() {
        let mut body = RID.to_vec();
        put_string(&mut body, "../etc").unwrap();
        assert_eq!(
            LocalMsg::decode(MsgType::LocalFetch, &body),
            Err(ProtoError::BadName)
        );
    }

    #[test]
    fn debug_redacts_value() {
        let shown = format!("{:?}", samples());
        assert!(!shown.contains("hunter2"));
    }
}
