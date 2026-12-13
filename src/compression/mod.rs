#![forbid(unsafe_code)]

//! Offline QUANTA representations of immutable canonical bytes.
//!
//! The version-1 codecs come from CONTINUUM QUANTA C06-A (d2c1ce9).
//! Use [`pack`] and [`unpack`] for single native objects. The lower-level
//! stream and page APIs use length-prefixed transaction rows. Unpacking
//! verifies the representation, after which ordinary native validation
//! still applies in the receiving chain context.

pub mod hints;
pub mod numbers;
pub mod quanta;
mod slh;
pub mod stream;
mod wire;

use crate::{Hash256, NetworkParams};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    io::{self, Read, Write},
};
use stream::{Expect, Limits, Policy, Stats};

pub type Result<T> = std::result::Result<T, Error>;
pub type Hash = [u8; 32];

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Truncated,
    Unsupported(&'static str),
    Format(&'static str),
    Limit(&'static str),
    Overflow,
    Integrity(&'static str),
    Resource(&'static str),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(e)
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(out),
            Self::Truncated => write!(out, "truncated input"),
            Self::Unsupported(field) => write!(out, "unsupported {field}"),
            Self::Format(field) => write!(out, "invalid or noncanonical {field}"),
            Self::Limit(field) => write!(out, "limit exceeded for {field}"),
            Self::Overflow => write!(out, "integer overflow"),
            Self::Integrity(field) => write!(out, "integrity check failed for {field}"),
            Self::Resource(field) => write!(out, "resource unavailable for {field}"),
        }
    }
}

impl std::error::Error for Error {}

/// Each native pack emits at most two chunks with the current block ceiling.
/// A decoder also accepts finer offline chunking, within this work budget.
const NATIVE_MAX_CHUNKS: u64 = 512;
const TX_PREFIX_BYTES: usize = size_of::<u32>();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    Transaction,
    Block,
}

impl ObjectKind {
    pub fn canonical_limit(self, params: &NetworkParams) -> usize {
        match self {
            Self::Transaction => params.max_transaction_bytes,
            Self::Block => params.max_block_bytes,
        }
    }

    fn stream_kind(self) -> quanta::Kind {
        match self {
            Self::Transaction => quanta::Kind::Transactions,
            Self::Block => quanta::Kind::Block,
        }
    }

    fn limits(self, params: &NetworkParams) -> Result<Limits> {
        let framing = if self == Self::Transaction {
            TX_PREFIX_BYTES
        } else {
            0
        };
        let bytes = self
            .canonical_limit(params)
            .checked_add(framing)
            .ok_or(Error::Overflow)?;
        Limits::native_object(bytes as u64, NATIVE_MAX_CHUNKS)
    }
}

/// Pack exact canonical bytes into a private destination. Transaction streams
/// contain one u32-length-prefixed row. Block streams contain the original
/// block bytes. Stream statistics and trailer digests include the row prefix.
pub fn pack<W: Write>(
    kind: ObjectKind,
    canonical: &[u8],
    destination: W,
    params: &NetworkParams,
    policy: Policy,
) -> Result<Stats> {
    if canonical.len() > kind.canonical_limit(params) {
        return Err(Error::Limit("canonical object bytes"));
    }
    if canonical.is_empty() {
        return Err(Error::Format("empty canonical object"));
    }
    let limits = kind.limits(params)?;
    match kind {
        ObjectKind::Block => {
            stream::encode(canonical, destination, kind.stream_kind(), limits, policy)
        }
        ObjectKind::Transaction => {
            let frame = u32::try_from(canonical.len())
                .map_err(|_| Error::Overflow)?
                .to_le_bytes();
            stream::encode(
                frame.as_slice().chain(canonical),
                destination,
                kind.stream_kind(),
                limits,
                policy,
            )
        }
    }
}

/// Return exact, unframed consensus bytes only after all representation
/// checks succeed. An optional SHA-256 anchor covers those unframed bytes.
/// The caller passes the result through the native decoder and acceptance path
/// with the original chain context.
pub fn unpack<R: Read>(
    kind: ObjectKind,
    source: R,
    params: &NetworkParams,
    expected_sha256: Option<Hash256>,
) -> Result<Vec<u8>> {
    let mut staging = Staging::default();
    let expected_stream_digest = match kind {
        ObjectKind::Block => expected_sha256.map(|hash| hash.0),
        ObjectKind::Transaction => None,
    };
    stream::decode(
        source,
        &mut staging,
        kind.limits(params)?,
        Expect {
            kind: Some(kind.stream_kind()),
            sha256: expected_stream_digest,
        },
    )?;
    let mut canonical = staging.0;
    if kind == ObjectKind::Transaction {
        let (frame, transaction) = canonical
            .split_at_checked(TX_PREFIX_BYTES)
            .ok_or(Error::Format("transaction row"))?;
        let length = u32::from_le_bytes(frame.try_into().unwrap()) as usize;
        if transaction.len() != length || length == 0 {
            return Err(Error::Format("transaction row length"));
        }
        if let Some(expected) = expected_sha256 {
            let actual: Hash = Sha256::digest(transaction).into();
            if actual != expected.0 {
                return Err(Error::Integrity("canonical transaction SHA-256"));
            }
        }
        canonical.copy_within(TX_PREFIX_BYTES.., 0);
        canonical.truncate(length);
    }
    if canonical.is_empty() {
        return Err(Error::Format("empty canonical object"));
    }
    Ok(canonical)
}

#[derive(Default)]
struct Staging(Vec<u8>);

impl Write for Staging {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .try_reserve(bytes.len())
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
