//! Bounded offline WITNESS FRONTIER support. Native chainstate remains authoritative.

mod anchor;
mod codec;
mod interval;
mod proof;
#[cfg(test)]
mod tests;
mod transition;

pub use crate::{
    aegis_state_commitment::ParentStateCommitment as Boundary,
    membership::{Domain, MembershipKey as Key},
};
pub use anchor::{Roots, TrustSource, TrustedBoundary};
pub use codec::{decode, encode};
pub use proof::{Fact, GenerationStats, VerificationStats, Verified, Witness, generate};
pub use transition::{
    Transition, TransitionTimings, evaluate, matches_full_state, required_queries,
};

use crate::{
    ConsensusError, TransactionError, membership::MembershipError,
    membership_store::MembershipStoreError,
};
use std::{fmt, io, sync::Mutex};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    UnsupportedVersion,
    Limit(&'static str),
    Resource(&'static str),
    UnavailableAnchor,
    WrongBoundary,
    WrongQueries,
    WrongRoot(Domain),
    Insufficient(Key),
    MissingDomain(Domain),
    Io(io::Error),
    Node(MembershipError),
    Value(MembershipStoreError),
    Context(ConsensusError),
    State(TransactionError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid witness: {reason}"),
            Self::UnsupportedVersion => f.write_str("unsupported witness version"),
            Self::Limit(what) => write!(f, "witness limit exceeded for {what}"),
            Self::Resource(what) => write!(f, "witness resource unavailable: {what}"),
            Self::UnavailableAnchor => {
                f.write_str("independently authenticated boundary unavailable")
            }
            Self::WrongBoundary => f.write_str("witness boundary mismatched"),
            Self::WrongQueries => f.write_str("witness query declarations mismatched"),
            Self::WrongRoot(domain) => write!(f, "{} witness root mismatched", domain.label()),
            Self::Insufficient(key) => write!(f, "insufficient witness for {key:?}"),
            Self::MissingDomain(domain) => write!(f, "missing {} witness frontier", domain.label()),
            Self::Io(error) => error.fmt(f),
            Self::Node(error) => error.fmt(f),
            Self::Value(error) => error.fmt(f),
            Self::Context(error) => error.fmt(f),
            Self::State(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<MembershipError> for Error {
    fn from(error: MembershipError) -> Self {
        Self::Node(error)
    }
}

impl From<MembershipStoreError> for Error {
    fn from(error: MembershipStoreError) -> Self {
        Self::Value(error)
    }
}

impl From<ConsensusError> for Error {
    fn from(error: ConsensusError) -> Self {
        Self::Context(error)
    }
}

impl From<TransactionError> for Error {
    fn from(error: TransactionError) -> Self {
        match error {
            TransactionError::InsufficientWitness(key) => Self::Insufficient(key),
            error => Self::State(error),
        }
    }
}

/// Local work ceilings. Callers can lower the defaults but cannot raise the
/// hard caps. The byte cap also bounds retained recipient payloads.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_queries: usize,
    pub max_atoms: usize,
    pub max_bytes: usize,
    pub max_changes: usize,
}

impl Limits {
    pub(crate) fn checked(self) -> Result<Self> {
        let hard = Self::default();
        if self.max_queries > hard.max_queries
            || self.max_atoms > hard.max_atoms
            || self.max_bytes > hard.max_bytes
            || self.max_changes > hard.max_changes
        {
            return Err(Error::Limit("caller limits"));
        }
        Ok(self)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_queries: 50_000,
            max_atoms: 100_000,
            max_bytes: 16 * 1024 * 1024,
            max_changes: 50_000,
        }
    }
}

static WORK: Mutex<()> = Mutex::new(());

fn reserve_work() -> Result<std::sync::MutexGuard<'static, ()>> {
    WORK.try_lock()
        .map_err(|_| Error::Resource("local operation slot"))
}

fn reserve<T>(vector: &mut Vec<T>, additional: usize) -> Result<()> {
    vector
        .try_reserve(additional)
        .map_err(|_| Error::Resource("bounded witness buffer"))
}

pub(crate) fn outpoint(key: Key) -> crate::OutPoint {
    crate::OutPoint {
        txid: key.transaction_id(),
        output_index: key.output_index().expect("outpoint domain"),
    }
}
