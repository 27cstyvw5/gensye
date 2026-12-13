#![forbid(unsafe_code)]

//! Optional offline historical archives and an auxiliary index of a native
//! redb snapshot. Codecs derive from CONTINUUM ARCHIVE C07-A (5c38c90).
//! Archive metadata never participates in consensus or fork choice.

pub mod blocks;
pub mod legacy;
pub mod location;
pub mod proof;
pub mod recovery;
mod sort;

mod numbers {
    use super::Result;
    pub(super) use crate::compression::numbers::{MAX_VALUES, write_archive, write_var};
    use std::io::Read;

    pub(super) fn read_var(input: &mut impl Read) -> Result<u64> {
        Ok(crate::compression::numbers::read_var(input)?)
    }

    pub(super) fn read_archive(input: &mut &[u8], count: usize) -> Result<Vec<u64>> {
        Ok(crate::compression::numbers::read_archive(input, count)?)
    }
}
pub(crate) mod wire;

pub use crate::storage::history_archive::{ArchiveRange, HistoryArchive, IndexReceipt};
pub use sort::{SortBudget, SortStats};
pub use wire::digest_stream;

/// Maximum decoded object bytes per offline archive or erasure operation.
pub const MAX_OBJECT_BYTES: u64 = 64 << 20;
/// Maximum fixed-size location rows or records per reconciliation input.
pub const MAX_ROWS: u64 = 262_144;

use std::{fmt, io};

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Truncated,
    Format(&'static str),
    Limit(&'static str),
    Overflow,
    Resource(&'static str),
    Store(crate::StoreError),
    Object(crate::network::ObjectDecodeError),
    Proof(crate::membership_store::MembershipStoreError),
    Codec(crate::compression::Error),
    Integrity(&'static str),
    Duplicate(&'static str),
    Incompatible(&'static str),
    InsufficientShards { stripe: u64, valid: usize },
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => Self::Truncated,
            _ => Self::Io(error),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(out),
            Self::Truncated => write!(out, "truncated input"),
            Self::Format(field) => write!(out, "invalid or noncanonical {field}"),
            Self::Limit(field) => write!(out, "limit exceeded for {field}"),
            Self::Resource(field) => write!(out, "archive resource unavailable for {field}"),
            Self::Store(error) => error.fmt(out),
            Self::Object(error) => error.fmt(out),
            Self::Proof(error) => error.fmt(out),
            Self::Codec(error) => error.fmt(out),
            Self::Overflow => write!(out, "integer overflow"),
            Self::Integrity(field) => write!(out, "integrity check failed for {field}"),
            Self::Duplicate(field) => write!(out, "duplicate {field}"),
            Self::Incompatible(field) => write!(out, "incompatible {field}"),
            Self::InsufficientShards { stripe, valid } => {
                write!(out, "stripe {stripe} has {valid} valid shards, needs four")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<crate::compression::Error> for Error {
    fn from(error: crate::compression::Error) -> Self {
        Self::Codec(error)
    }
}

impl From<crate::StoreError> for Error {
    fn from(error: crate::StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<crate::network::ObjectDecodeError> for Error {
    fn from(error: crate::network::ObjectDecodeError) -> Self {
        Self::Object(error)
    }
}

impl From<crate::membership_store::MembershipStoreError> for Error {
    fn from(error: crate::membership_store::MembershipStoreError) -> Self {
        Self::Proof(error)
    }
}

use std::sync::{Mutex, MutexGuard};

pub(crate) fn begin_operation() -> Result<MutexGuard<'static, ()>> {
    static OPERATION: Mutex<()> = Mutex::new(());
    OPERATION
        .try_lock()
        .map_err(|_| Error::Resource("offline archive operation is busy"))
}
