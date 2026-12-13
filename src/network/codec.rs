use core::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{DevnetPolicy, NetworkParams, hash::double_sha256};

use super::message::{Message, MessageError, NETWORK_PROTOCOL_VERSION};

pub const FRAME_HEADER_LENGTH: usize = 16;

#[derive(Debug)]
pub enum FrameError {
    ConnectionClosed,
    Io(io::Error),
    WrongMagic([u8; 4]),
    IncompatibleVersion(u16),
    UnsupportedFlags(u8),
    OversizedPayload(u32),
    BadChecksum,
    Message(MessageError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionClosed => f.write_str("connection closed"),
            Self::Io(error) => write!(f, "network I/O failed: {error}"),
            Self::WrongMagic(magic) => write!(f, "wrong network magic {magic:02x?}"),
            Self::IncompatibleVersion(version) => {
                write!(f, "incompatible frame protocol version {version}")
            }
            Self::UnsupportedFlags(flags) => write!(f, "unsupported frame flags {flags:#04x}"),
            Self::OversizedPayload(length) => {
                write!(f, "wire payload length {length} exceeds policy")
            }
            Self::BadChecksum => f.write_str("wire payload checksum mismatch"),
            Self::Message(error) => write!(f, "message decode failed: {error}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<MessageError> for FrameError {
    fn from(error: MessageError) -> Self {
        Self::Message(error)
    }
}

pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
    params: &NetworkParams,
    policy: &DevnetPolicy,
) -> Result<(), FrameError> {
    let frame = encode_frame(message, params, policy)?;
    write_frame(writer, &frame).await
}

/// Encodes a complete wire frame so callers can account for its exact retained
/// size before placing it on an outbound queue.
pub(crate) fn encode_frame(
    message: &Message,
    params: &NetworkParams,
    policy: &DevnetPolicy,
) -> Result<Vec<u8>, FrameError> {
    let payload = message.encode_payload_for_params(Some(params));
    if payload.len() > policy.max_wire_payload {
        return Err(FrameError::OversizedPayload(
            u32::try_from(payload.len()).unwrap_or(u32::MAX),
        ));
    }
    let length =
        u32::try_from(payload.len()).map_err(|_| FrameError::OversizedPayload(u32::MAX))?;
    let checksum = double_sha256(&payload);
    let mut header = [0_u8; FRAME_HEADER_LENGTH];
    header[0..4].copy_from_slice(&params.magic);
    header[4..6].copy_from_slice(&NETWORK_PROTOCOL_VERSION.to_le_bytes());
    header[6] = message.message_type();
    header[7] = 0;
    header[8..12].copy_from_slice(&length.to_le_bytes());
    header[12..16].copy_from_slice(&checksum.as_bytes()[..4]);
    let mut frame = Vec::with_capacity(FRAME_HEADER_LENGTH + payload.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Writes an already encoded frame without allocating another payload buffer.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), FrameError> {
    writer.write_all(frame).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    params: &NetworkParams,
    policy: &DevnetPolicy,
) -> Result<Message, FrameError> {
    let mut first = [0_u8; 1];
    if reader.read(&mut first).await? == 0 {
        return Err(FrameError::ConnectionClosed);
    }
    read_message_after_first_byte(reader, first[0], params, policy).await
}

pub(crate) async fn read_message_after_first_byte<R: AsyncRead + Unpin>(
    reader: &mut R,
    first: u8,
    params: &NetworkParams,
    policy: &DevnetPolicy,
) -> Result<Message, FrameError> {
    let mut header = [0_u8; FRAME_HEADER_LENGTH];
    header[0] = first;
    reader.read_exact(&mut header[1..]).await?;
    let magic: [u8; 4] = header[0..4].try_into().expect("fixed slice");
    if magic != params.magic {
        return Err(FrameError::WrongMagic(magic));
    }
    let version = u16::from_le_bytes(header[4..6].try_into().expect("fixed slice"));
    if version != NETWORK_PROTOCOL_VERSION {
        return Err(FrameError::IncompatibleVersion(version));
    }
    if header[7] != 0 {
        return Err(FrameError::UnsupportedFlags(header[7]));
    }
    let length = u32::from_le_bytes(header[8..12].try_into().expect("fixed slice"));
    let length_usize = usize::try_from(length).map_err(|_| FrameError::OversizedPayload(length))?;
    if length_usize > policy.max_wire_payload {
        return Err(FrameError::OversizedPayload(length));
    }
    let expected_checksum = &header[12..16];
    let mut payload = vec![0_u8; length_usize];
    reader.read_exact(&mut payload).await?;
    if &double_sha256(&payload).as_bytes()[..4] != expected_checksum {
        return Err(FrameError::BadChecksum);
    }
    Ok(Message::decode(header[6], &payload, params, policy)?)
}
