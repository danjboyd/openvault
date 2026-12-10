//! Who is on a connection, and what the keeper wants pushed to agents
//! (docs/m2-plan.md, "Who is on a connection" and "Pushes").

use proto::Reader;
use proto::codec::{put_blob, put_string, put_u8};
use zeroize::Zeroizing;

/// Largest frame carried in a push or reply (header plus 128 KiB payload).
pub const MAX_FRAME: usize = proto::MAX_PAYLOAD + proto::frame::HEADER_LEN;
/// Most pushes one reply may carry.
pub const MAX_PUSHES: usize = 16;

/// The authenticated party on a connection, from its client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// An admin (`urn:openvault:admin:<name>`) and the SHA-256 fingerprint
    /// of its client certificate, which the keeper checks against the
    /// admin allowlist.
    Admin {
        /// Name from the certificate.
        name: String,
        /// Certificate fingerprint.
        cert: [u8; 32],
    },
    /// An enrolled agent (`urn:openvault:agent:<hex id>`).
    Agent([u8; 16]),
    /// No client certificate: enrollment or renewal of an expired
    /// certificate only.
    Anonymous,
    /// The primary's node certificate (`urn:openvault:node`), on a
    /// standby: replication messages only (M6 piece 3).
    Node,
}

impl Principal {
    /// Encode for the keeper channel.
    ///
    /// # Errors
    /// [`proto::ProtoError`] for an oversize admin name.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), proto::ProtoError> {
        match self {
            Self::Admin { name, cert } => {
                put_u8(out, 1);
                put_string(out, name)?;
                out.extend_from_slice(cert);
                Ok(())
            }
            Self::Agent(id) => {
                put_u8(out, 2);
                out.extend_from_slice(id);
                Ok(())
            }
            Self::Anonymous => {
                put_u8(out, 3);
                Ok(())
            }
            Self::Node => {
                put_u8(out, 4);
                Ok(())
            }
        }
    }

    /// Decode from the keeper channel.
    ///
    /// # Errors
    /// [`proto::ProtoError`].
    pub fn read(r: &mut Reader<'_>) -> Result<Self, proto::ProtoError> {
        Ok(match r.u8()? {
            1 => Self::Admin {
                name: r.string()?,
                cert: r.array()?,
            },
            2 => Self::Agent(r.array::<16>()?),
            3 => Self::Anonymous,
            4 => Self::Node,
            _ => return Err(proto::ProtoError::BadValue),
        })
    }
}

/// Where a push goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Every connected agent (`INVALIDATE` after rotate or delete).
    AllAgents,
    /// One enrollment's sessions (`REVOKED`).
    Agent([u8; 16]),
}

/// A frame the frontend must send to agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    /// Recipients.
    pub target: Target,
    /// Encoded vault-protocol frame.
    pub frame: Vec<u8>,
}

/// The keeper's answer to one request.
#[derive(Debug)]
pub struct Reply {
    /// Response frame for the requester.
    pub frame: Zeroizing<Vec<u8>>,
    /// Frames to push to agents.
    pub pushes: Vec<Push>,
}

/// Encode pushes for the keeper channel.
///
/// # Errors
/// [`proto::ProtoError`] for too many or oversize pushes.
pub fn encode_pushes(out: &mut Vec<u8>, pushes: &[Push]) -> Result<(), proto::ProtoError> {
    if pushes.len() > MAX_PUSHES {
        return Err(proto::ProtoError::TooLarge);
    }
    put_u8(
        out,
        u8::try_from(pushes.len()).map_err(|_| proto::ProtoError::TooLarge)?,
    );
    for p in pushes {
        match p.target {
            Target::AllAgents => put_u8(out, 1),
            Target::Agent(id) => {
                put_u8(out, 2);
                out.extend_from_slice(&id);
            }
        }
        put_blob(out, &p.frame, MAX_FRAME)?;
    }
    Ok(())
}

/// Decode pushes from the keeper channel.
///
/// # Errors
/// [`proto::ProtoError`].
pub fn read_pushes(r: &mut Reader<'_>) -> Result<Vec<Push>, proto::ProtoError> {
    let n = usize::from(r.u8()?);
    if n > MAX_PUSHES {
        return Err(proto::ProtoError::TooLarge);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let target = match r.u8()? {
            1 => Target::AllAgents,
            2 => Target::Agent(r.array::<16>()?),
            _ => return Err(proto::ProtoError::BadValue),
        };
        out.push(Push {
            target,
            frame: r.blob(MAX_FRAME)?.to_vec(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_and_pushes_round_trip() {
        for p in [
            Principal::Admin {
                name: "alice".into(),
                cert: [7; 32],
            },
            Principal::Agent([3; 16]),
            Principal::Anonymous,
        ] {
            let mut b = Vec::new();
            p.encode(&mut b).unwrap();
            let mut r = Reader::new(&b);
            assert_eq!(Principal::read(&mut r).unwrap(), p);
            r.finish().unwrap();
        }
        let pushes = vec![
            Push {
                target: Target::AllAgents,
                frame: vec![1, 2, 3],
            },
            Push {
                target: Target::Agent([9; 16]),
                frame: vec![4],
            },
        ];
        let mut b = Vec::new();
        encode_pushes(&mut b, &pushes).unwrap();
        let mut r = Reader::new(&b);
        assert_eq!(read_pushes(&mut r).unwrap(), pushes);
        r.finish().unwrap();
        assert!(Principal::read(&mut Reader::new(&[9])).is_err());
        assert!(read_pushes(&mut Reader::new(&[17])).is_err());
    }
}
