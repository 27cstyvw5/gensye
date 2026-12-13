//! Local review, signing and export of ordinary multi-output payments.
pub mod capacity;
mod manifest;
mod planner;
mod signing;
mod snapshot;

pub use manifest::{
    Coin, FeePolicy, Funding, MAX_COINS, MAX_FILE_BYTES, MAX_PAYMENTS, Manifest, Payment,
    decode_hex, decode_recipient, hex,
};
use planner::SearchLimits;
pub use planner::{Resources, Suite, estimate};
pub use signing::{FinalBatch, FinalTransaction, MAX_EXPORT_BYTES, ReviewedPlan, WalletSigners};
pub use snapshot::{FundingStatus, PendingSpends};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Format(&'static str),
    Network,
    Duplicate(&'static str),
    Money(&'static str),
    Ownership,
    InactiveSuite,
    Resource(&'static str),
    Insufficient,
    Unfundable,
    SearchLimit,
    Approval,
    Signature(usize),
    Stale(&'static str),
    Signing(String),
    Native(crate::TransactionError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(x) => write!(out, "invalid document field {x}"),
            Self::Network => out.write_str("network or funding context mismatch"),
            Self::Duplicate(x) => write!(out, "duplicate {x}"),
            Self::Money(x) => write!(out, "monetary limit or conservation error in {x}"),
            Self::Ownership => out.write_str("unsupported or unauthorized ownership condition"),
            Self::InactiveSuite => {
                out.write_str("authorization suite unavailable at the spend height")
            }
            Self::Resource(x) => write!(out, "resource limit exceeded for {x}"),
            Self::Insufficient => out.write_str("insufficient eligible funds"),
            Self::Unfundable => {
                out.write_str("no partition found that meets fee, funding and resource constraints")
            }
            Self::SearchLimit => out.write_str("bounded planning exhausted its search budget"),
            Self::Approval => out.write_str(
                "prepared plan differs from the independently approved plan or previous outputs",
            ),
            Self::Signature(i) => write!(out, "authorization failed for input {i}"),
            Self::Stale(reason) => write!(out, "funding is stale: {reason}"),
            Self::Signing(error) => write!(out, "wallet signing: {error}"),
            Self::Native(e) => e.fmt(out),
        }
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

fn total(lhs: u64, rhs: u64, cap: u64) -> Result<u64> {
    lhs.checked_add(rhs)
        .filter(|n| *n <= cap)
        .ok_or(Error::Money("sum"))
}
