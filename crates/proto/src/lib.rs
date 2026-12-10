//! Wire formats for the vault protocol (agent or vaultctl to vaultd) and the
//! local protocol (client library to vault-agent).
//!
//! Both are small fixed-layout binary formats (spec § Wire protocols):
//!
//! * Frame: `u8 version | u8 type | u16 flags | u32 length | payload`,
//!   big-endian, payload at most 128 KiB ([`frame`]).
//! * Strings: `u16` big-endian byte length, then UTF-8.
//! * Blobs (certificates, quotes, ciphertext, secret values): `u32`
//!   big-endian byte length, then bytes, bounded by the frame size or a
//!   tighter per-field cap.
//! * Optional values: one tag byte, `0` absent or `1` present, then the value.
//! * Lists: `u16` big-endian count, then the entries.
//!
//! Every parser is strict: it rejects unknown versions, unknown types, unknown
//! flags, oversize fields, truncated input and trailing bytes. Encoding is
//! canonical, so a successful decode re-encodes to exactly the same bytes.
#![forbid(unsafe_code)]

pub mod codec;
pub mod frame;
pub mod local;
pub mod name;
pub mod tcglog;
pub mod tpm;
pub mod vault;

use core::fmt;

pub use codec::{Reader, SecretBytes};
pub use frame::{Frame, MsgType};
pub use name::SecretName;

/// Protocol version carried in every frame header.
pub const PROTOCOL_VERSION: u8 = 1;

/// Largest frame payload in bytes (128 KiB).
pub const MAX_PAYLOAD: usize = 128 * 1024;

/// Largest secret value in bytes (64 KiB; spec § Non-goals).
pub const MAX_SECRET: usize = 64 * 1024;

/// What sealing a value to the keeper adds (`crypto::e2e::OVERHEAD`: version,
/// X-Wing ciphertext, nonce, tag); vaultd's tests check the two agree.
pub const SEAL_OVERHEAD: usize = 1 + 1120 + 24 + 16;

/// A keeper receipt's length: an Ed25519 and an ML-DSA-65 signature
/// (`crypto::sign::DUAL_SIG_LEN`).
pub const RECEIPT_LEN: usize = 64 + 3309;

/// An X-Wing public key's length (`crypto::e2e::PUBLIC_KEY_LEN`).
pub const KEM_PUBLIC_LEN: usize = 1216;

/// A 128-bit request identifier, carried by every request and echoed by its
/// response so the audit log can record it.
pub type RequestId = [u8; 16];

/// Errors returned by every decoder and by encoders given oversize fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// The input ended before the structure was complete.
    Truncated,
    /// Bytes remained after the structure was complete.
    TrailingBytes,
    /// The frame's version byte is not one this build speaks.
    UnknownVersion(u8),
    /// The frame's type byte names no known message.
    UnknownType(u8),
    /// The frame's flags field has bits this build does not define.
    UnknownFlags(u16),
    /// A length, count or field exceeds its limit.
    TooLarge,
    /// A string field is not valid UTF-8.
    BadUtf8,
    /// A secret name does not match the allowed pattern.
    BadName,
    /// A field holds a value outside its allowed set (for example a tag byte).
    BadValue,
    /// The message type belongs to the other protocol.
    WrongProtocol,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::TrailingBytes => f.write_str("trailing bytes after message"),
            Self::UnknownVersion(v) => write!(f, "unknown protocol version {v}"),
            Self::UnknownType(t) => write!(f, "unknown message type {t:#04x}"),
            Self::UnknownFlags(x) => write!(f, "unknown frame flags {x:#06x}"),
            Self::TooLarge => f.write_str("field exceeds its size limit"),
            Self::BadUtf8 => f.write_str("string is not valid UTF-8"),
            Self::BadName => f.write_str("invalid secret name"),
            Self::BadValue => f.write_str("field value out of range"),
            Self::WrongProtocol => f.write_str("message type belongs to the other protocol"),
        }
    }
}

impl std::error::Error for ProtoError {}

/// A message body with a fixed type code.
///
/// Implementors write only `encode_body` and `decode_body`; the provided
/// methods add the strictness rules every message shares.
pub trait Message: Sized {
    /// The frame type code for this message.
    const TYPE: MsgType;

    /// Appends the message body (no frame header) to `out`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a field exceeds its limit.
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError>;

    /// Reads the message body from `r`, leaving any further bytes unread.
    ///
    /// # Errors
    ///
    /// Any [`ProtoError`] describing why the bytes are not a valid body.
    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError>;

    /// Appends the message body (no frame header) to `out`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a field exceeds its limit.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.encode_body(out)
    }

    /// Decodes a complete message body, rejecting trailing bytes.
    ///
    /// # Errors
    ///
    /// Any [`ProtoError`] describing why `payload` is not exactly one valid
    /// body.
    fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(payload);
        let msg = Self::decode_body(&mut r)?;
        r.finish()?;
        Ok(msg)
    }

    /// Encodes the message as a complete frame.
    ///
    /// The buffer is allocated once at full frame size and is wiped on drop,
    /// so a secret-bearing body leaves no stray copies from reallocation.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a field or the whole payload exceeds its
    /// limit.
    fn encode_frame(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoError> {
        frame::encode_with(Self::TYPE, |out| self.encode_body(out))
    }
}
