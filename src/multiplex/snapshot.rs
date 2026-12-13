use super::{Coin, Error, Funding, MAX_COINS, Result};
use crate::{Blockchain, Hash256, OutPoint, Transaction, utxo::OutPointStatus};
use std::collections::{BTreeMap, BTreeSet};

/// A bounded observation of the local node's pending spends. The native node
/// still arbitrates any race after this observation.
#[derive(Default)]
pub struct PendingSpends {
    by_input: BTreeMap<OutPoint, Hash256>,
    outputs: BTreeMap<Hash256, usize>,
}

impl PendingSpends {
    pub const MAX_TRANSACTIONS: usize = 4_096;
    pub const MAX_BYTES: usize = 32 * 1024 * 1024;

    pub fn from_transactions(transactions: &[Transaction]) -> Result<Self> {
        if transactions.len() > Self::MAX_TRANSACTIONS {
            return Err(Error::Resource("pending transaction count"));
        }
        let mut result = Self::default();
        let mut bytes = 0_usize;
        for tx in transactions {
            bytes = tx
                .encoded_len_checked()
                .and_then(|n| bytes.checked_add(n))
                .filter(|n| *n <= Self::MAX_BYTES)
                .ok_or(Error::Resource("pending transaction bytes"))?;
            if tx.is_coinbase() {
                return Err(Error::Format("pending coinbase"));
            }
            let txid = tx.txid();
            if result.outputs.insert(txid, tx.outputs.len()).is_some() {
                return Err(Error::Duplicate("pending transaction"));
            }
            for input in &tx.inputs {
                let point = input
                    .previous_output
                    .as_ref()
                    .ok_or(Error::Format("pending input"))?;
                if result.by_input.insert(point.clone(), txid).is_some() {
                    return Err(Error::Duplicate("pending outpoint"));
                }
            }
        }
        Ok(result)
    }

    pub fn contains(&self, txid: &Hash256) -> bool {
        self.outputs.contains_key(txid)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FundingStatus {
    Eligible,
    Immature,
    Spent,
    Pending(Hash256),
    Unconfirmed,
    Unknown,
}

impl FundingStatus {
    pub fn at(chain: &Blockchain, pool: &PendingSpends, point: &OutPoint) -> Result<Self> {
        let height = spend_height(chain)?;
        if let Some(entry) = chain.utxos().get(point) {
            if entry.is_coinbase
                && entry
                    .block_height
                    .checked_add(chain.params().coinbase_maturity)
                    .is_none_or(|maturity| height < maturity)
            {
                return Ok(Self::Immature);
            }
            return Ok(pool
                .by_input
                .get(point)
                .map_or(Self::Eligible, |id| Self::Pending(*id)));
        }
        if pool
            .outputs
            .get(&point.txid)
            .is_some_and(|&count| (point.output_index as usize) < count)
        {
            return Ok(Self::Unconfirmed);
        }
        if chain.utxos().status(point) == OutPointStatus::Spent {
            return Ok(Self::Spent);
        }
        Ok(Self::Unknown)
    }
}

pub(super) fn spend_height(chain: &Blockchain) -> Result<u64> {
    chain
        .height()
        .checked_add(1)
        .ok_or(Error::Resource("spend height"))
}

impl Funding {
    /// Build a funding document from public ownership conditions and native
    /// state. The caller supplies the eligible ownership scope explicitly.
    pub fn from_chain(
        chain: &Blockchain,
        pool: &PendingSpends,
        owners: BTreeSet<Vec<u8>>,
    ) -> Result<Self> {
        if owners.is_empty() || owners.len() > MAX_COINS {
            return Err(Error::Resource("owner count"));
        }
        for owner in &owners {
            super::Suite::from_recipient(owner)?;
        }
        let height = spend_height(chain)?;
        let mut coins = Vec::new();
        for (point, entry) in chain.utxos().iter() {
            if owners.contains(&entry.output.recipient)
                && matches!(
                    FundingStatus::at(chain, pool, point)?,
                    FundingStatus::Eligible
                )
                && !chain
                    .params()
                    .founder_migration
                    .as_ref()
                    .is_some_and(|rule| rule.outpoint == *point)
                && super::Suite::from_recipient(&entry.output.recipient)?
                    .check(chain.params(), height, false)
                    .is_ok()
            {
                if coins.len() == MAX_COINS {
                    return Err(Error::Resource("funding count; select an explicit subset"));
                }
                coins.push(Coin {
                    point: point.clone(),
                    entry: entry.clone(),
                });
            }
        }
        Ok(Self {
            network: chain.params().network_id.into(),
            magic: chain.params().magic,
            tip: chain.tip().hash(),
            spend_height: height,
            owners,
            coins,
        })
    }

    pub(super) fn check_boundary(&self, chain: &Blockchain) -> Result<()> {
        if self.network != chain.params().network_id || self.magic != chain.params().magic {
            return Err(Error::Network);
        }
        if self.tip != chain.tip().hash() || self.spend_height != spend_height(chain)? {
            return Err(Error::Stale(
                "the chain tip changed; review and approve a new plan",
            ));
        }
        Ok(())
    }
}

pub(super) fn check_coin(
    chain: &Blockchain,
    pool: &PendingSpends,
    point: &OutPoint,
    expected: &crate::UtxoEntry,
    same_transaction: Option<Hash256>,
) -> Result<()> {
    // Query exact facts before attempting signatures. The fast live lookup also
    // avoids scanning historical state for an arbitrary list of unknown coins.
    if chain.utxos().get(point) != Some(expected) {
        return Err(Error::Stale(
            "a previous output is spent, missing or changed",
        ));
    }
    match FundingStatus::at(chain, pool, point)? {
        FundingStatus::Eligible => Ok(()),
        FundingStatus::Pending(id) if Some(id) == same_transaction => Ok(()),
        FundingStatus::Pending(_) => Err(Error::Stale(
            "an input is committed to a different pending transaction",
        )),
        FundingStatus::Immature => Err(Error::Stale("a coinbase input is immature")),
        _ => Err(Error::Stale("an input is unconfirmed or unknown")),
    }
}
