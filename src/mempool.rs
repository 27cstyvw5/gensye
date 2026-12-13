//! Economically rational, bounded DEVNET transaction mempool.
//!
//! Policy summary (see `docs/phase5-mempool-policy.md`):
//!
//! * Any consensus-valid, non-conflicting transaction is admitted while the
//!   mempool has capacity, including a transaction that pays no fee at all.
//! * Candidates are ranked by exact fee rate (`fee / charged_size`).
//! * At capacity, an incoming candidate may displace the lowest-priority
//!   entries only when its fee rate is strictly higher and when the complete
//!   displaced set frees enough transaction-count and byte capacity for it.
//! * A rejection never leaves the mempool partially modified.
//!
//! None of this is consensus: a miner may still include any consensus-valid
//! transaction in a block even when this mempool would not admit it.

use core::cmp::Ordering;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Amount, Block, Blockchain, Hash256, OutPoint, Transaction, TransactionError,
    policy::DevnetPolicy,
};

/// Exact fee rate `fee / charged_size`.
///
/// Comparison is an exact `u128` cross product; no floating point, division or
/// rounding is involved. The product cannot overflow because both operands are
/// at most `u64::MAX` and `u64::MAX * u64::MAX < u128::MAX`.
///
/// `size` must be at least one byte. A consensus-encoded transaction is never
/// empty, and [`Mempool::admit`] asserts the same invariant for every entry.
#[derive(Clone, Copy, Debug)]
pub struct FeeRate {
    fee: u64,
    size: usize,
}

impl FeeRate {
    /// Builds an exact fee rate. size must be at least one byte; a
    /// consensus-encoded transaction is never empty.
    pub const fn new(fee: u64, size: usize) -> Self {
        Self { fee, size }
    }

    /// Fee in native base units.
    pub const fn fee(self) -> u64 {
        self.fee
    }

    /// Size charged to the entry, in bytes.
    pub const fn size(self) -> usize {
        self.size
    }
}

impl Ord for FeeRate {
    fn cmp(&self, other: &Self) -> Ordering {
        let left = self.fee as u128 * other.size as u128;
        let right = other.fee as u128 * self.size as u128;
        left.cmp(&right)
    }
}

impl PartialOrd for FeeRate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for FeeRate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for FeeRate {}

/// Mempool ordering key: a higher fee rate sorts later, so forward iteration is
/// the eviction order (lowest fee rate first) and reverse iteration is the
/// mining order (highest fee rate first).
///
/// Equal fee rates are ordered by descending transaction id. That makes both
/// orders deterministic and independent of insertion order: eviction takes the
/// largest transaction id of the lowest fee rate first, and mining takes the
/// smallest first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PriorityKey {
    fee_rate: FeeRate,
    txid: Hash256,
}

impl Ord for PriorityKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.fee_rate
            .cmp(&other.fee_rate)
            .then_with(|| other.txid.cmp(&self.txid))
    }
}

impl PartialOrd for PriorityKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MempoolEntry {
    pub transaction: Transaction,
    pub fee: Amount,
    pub encoded_size: usize,
}

impl MempoolEntry {
    /// Exact fee rate of this entry.
    pub fn fee_rate(&self) -> FeeRate {
        FeeRate::new(self.fee.as_base_units(), self.charged_size())
    }

    fn charged_size(&self) -> usize {
        self.encoded_size.saturating_add(crate::group::resource_surcharge(&self.transaction))
    }
}

/// Bounded, fee-prioritized transaction mempool.
#[derive(Clone, Debug, Default)]
pub struct Mempool {
    /// Authoritative entries; every other field is a derived index.
    entries: BTreeMap<Hash256, MempoolEntry>,
    /// Conflicting-input index: outpoint -> transaction spending it.
    spent_outpoints: BTreeMap<OutPoint, Hash256>,
    /// Priority index mirroring `entries`; see [`PriorityKey`].
    by_priority: BTreeSet<PriorityKey>,
    total_bytes: usize,
    /// Successful admissions since construction. Qualification tests use this
    /// counter to prove that entries unaffected by an ordinary tip extension
    /// are not re-admitted (and therefore not re-validated) by
    /// [`Mempool::apply_chain_transition`].
    admissions: u64,
}
impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Successful admissions since construction. The counter is never reset,
    /// including by [`Mempool::clear`], so callers can measure the re-admission
    /// work a transition performed.
    pub fn admissions(&self) -> u64 {
        self.admissions
    }

    pub fn contains(&self, transaction_id: &Hash256) -> bool {
        self.entries.contains_key(transaction_id)
    }

    pub fn get(&self, transaction_id: &Hash256) -> Option<&Transaction> {
        self.entries
            .get(transaction_id)
            .map(|entry| &entry.transaction)
    }

    pub fn entry(&self, transaction_id: &Hash256) -> Option<&MempoolEntry> {
        self.entries.get(transaction_id)
    }

    pub fn transaction_ids(&self) -> Vec<Hash256> {
        self.entries.keys().copied().collect()
    }

    /// Lowest-priority entry: the next eviction victim, if any.
    pub fn lowest_priority(&self) -> Option<Hash256> {
        self.by_priority.iter().next().map(|key| key.txid)
    }
    /// Admits a transaction, displacing lower-priority entries only when the
    /// candidate's fee rate is strictly higher than theirs.
    ///
    /// Admission is atomic: either the candidate and every required eviction are
    /// applied together, or the mempool is left exactly as it was.
    pub fn admit(
        &mut self,
        transaction: Transaction,
        chain: &Blockchain,
        policy: &DevnetPolicy,
    ) -> Result<Hash256, MempoolError> {
        let transaction_id = transaction.txid();
        if self.entries.contains_key(&transaction_id) {
            return Err(MempoolError::Duplicate(transaction_id));
        }
        let encoded_size = transaction.encoded_len_checked()
            .ok_or(MempoolError::TransactionTooLarge(usize::MAX))?;
        let charged_size = encoded_size.saturating_add(crate::group::resource_surcharge(&transaction));
        debug_assert!(
            encoded_size > 0,
            "a consensus-encoded transaction is never empty"
        );
        if encoded_size > chain.params().max_transaction_bytes {
            return Err(MempoolError::TransactionTooLarge(encoded_size));
        }
        if charged_size > policy.max_mempool_bytes {
            // No eviction could make room for this candidate on its own.
            return Err(MempoolError::CapacityBytes);
        }
        if policy.max_mempool_transactions == 0 {
            // The configured count budget cannot hold any transaction, so the
            // pool can never make room whatever the candidate pays.
            return Err(MempoolError::CapacityCount);
        }
        for input in &transaction.inputs {
            if let Some(outpoint) = &input.previous_output
                && let Some(existing) = self.spent_outpoints.get(outpoint)
            {
                return Err(MempoolError::Conflict {
                    outpoint: outpoint.clone(),
                    existing: *existing,
                });
            }
        }

        // Consensus validation is the dominant admission cost, and the fee it
        // returns is required before the candidate can be compared with the
        // entries it might displace. The confirmed-input-only policy keeps the
        // result independent of every other mempool entry, and it is computed
        // against a borrowed overlay so admitting a transaction never copies
        // the confirmed UTXO set.
        let spend_height = chain
            .height()
            .checked_add(1)
            .ok_or(MempoolError::HeightOverflow)?;
        let fee = chain
            .utxos()
            .transaction_fee(&transaction, spend_height, chain.params())
            .map_err(MempoolError::Consensus)?;

        let victims = self.eviction_plan(fee, charged_size, policy)?;
        // Compute the post-transition byte total before touching any index, so
        // an insertion that cannot be accounted for leaves the pool exactly as
        // it was rather than partially evicted.
        let freed_bytes: usize = victims
            .iter()
            .filter_map(|victim| self.entries.get(victim))
            .map(MempoolEntry::charged_size)
            .sum();
        let next_total_bytes = self
            .total_bytes
            .checked_sub(freed_bytes)
            .and_then(|total| total.checked_add(charged_size))
            .ok_or(MempoolError::CapacityBytes)?;
        for victim in &victims {
            self.remove(victim);
        }
        for input in &transaction.inputs {
            if let Some(outpoint) = &input.previous_output {
                self.spent_outpoints
                    .insert(outpoint.clone(), transaction_id);
            }
        }
        self.total_bytes = next_total_bytes;
        let entry = MempoolEntry {
            transaction,
            fee,
            encoded_size,
        };
        self.by_priority.insert(PriorityKey {
            fee_rate: entry.fee_rate(),
            txid: transaction_id,
        });
        self.entries.insert(transaction_id, entry);
        debug_assert!(self.check_invariants());
        self.admissions = self.admissions.saturating_add(1);
        Ok(transaction_id)
    }
    /// Plans the complete set of entries that must be displaced for a candidate
    /// paying `fee` and occupying `encoded_size` bytes to fit, without modifying
    /// the mempool.
    ///
    /// Returns an empty plan when the candidate already fits, and an error when
    /// the mempool cannot make room under the selected policy. Eviction is
    /// attempted from the lowest fee rate upwards and stops as soon as the next
    /// entry pays at least the candidate's fee rate: displacement requires a
    /// strictly higher fee rate, and equal fee rates never displace. Ordering
    /// among entries of equal fee rate is fixed by transaction id, which only
    /// selects between victims and never grants displacement on its own.
    fn eviction_plan(
        &self,
        fee: Amount,
        encoded_size: usize,
        policy: &DevnetPolicy,
    ) -> Result<Vec<Hash256>, MempoolError> {
        let needed_count = (self.entries.len() + 1).saturating_sub(policy.max_mempool_transactions);
        let needed_bytes = self
            .total_bytes
            .saturating_add(encoded_size)
            .saturating_sub(policy.max_mempool_bytes);
        if needed_count == 0 && needed_bytes == 0 {
            return Ok(Vec::new());
        }

        let candidate_fee_rate = FeeRate::new(fee.as_base_units(), encoded_size);
        let mut victims = Vec::new();
        let mut freed_count = 0usize;
        let mut freed_bytes = 0usize;
        let mut blocked_by_priority = false;
        for victim in self.by_priority.iter() {
            if freed_count >= needed_count && freed_bytes >= needed_bytes {
                break;
            }
            if candidate_fee_rate.cmp(&victim.fee_rate) != Ordering::Greater {
                // The candidate does not outbid this entry, and every remaining
                // entry pays at least this fee rate, so it cannot displace them.
                blocked_by_priority = true;
                break;
            }
            victims.push(victim.txid);
            freed_count += 1;
            freed_bytes += victim.fee_rate.size();
        }

        if freed_count >= needed_count && freed_bytes >= needed_bytes {
            return Ok(victims);
        }
        if blocked_by_priority {
            return Err(MempoolError::CapacityPriority);
        }
        if freed_count < needed_count {
            return Err(MempoolError::CapacityCount);
        }
        Err(MempoolError::CapacityBytes)
    }

    /// Mining selection order: descending fee rate, then ascending txid.
    ///
    /// Confirmed-input-only transactions have no dependency ordering, so this
    /// order is directly usable as a block's non-coinbase transaction order.
    pub fn ordered_transactions(&self) -> Vec<Transaction> {
        self.by_priority
            .iter()
            .rev()
            .filter_map(|key| self.entries.get(&key.txid))
            .map(|entry| entry.transaction.clone())
            .collect()
    }
    pub fn revalidate(
        &mut self,
        chain: &Blockchain,
        additional_candidates: impl IntoIterator<Item = Transaction>,
        policy: &DevnetPolicy,
    ) -> Vec<(Hash256, MempoolError)> {
        let mut candidates: BTreeMap<Hash256, Transaction> = self
            .entries
            .values()
            .map(|entry| (entry.transaction.txid(), entry.transaction.clone()))
            .collect();
        for transaction in additional_candidates {
            if !transaction.is_coinbase() {
                candidates.entry(transaction.txid()).or_insert(transaction);
            }
        }
        self.clear();
        let mut rejected = Vec::new();
        for (transaction_id, transaction) in candidates {
            if let Err(error) = self.admit(transaction, chain, policy) {
                rejected.push((transaction_id, error));
            }
        }
        rejected
    }

    pub fn remove_confirmed(&mut self, block_transactions: &[Transaction]) {
        let confirmed: BTreeSet<Hash256> = block_transactions
            .iter()
            .skip(1)
            .map(Transaction::txid)
            .collect();
        let spent_by_confirmed: BTreeSet<OutPoint> = block_transactions
            .iter()
            .skip(1)
            .flat_map(|transaction| {
                transaction
                    .inputs
                    .iter()
                    .filter_map(|input| input.previous_output.clone())
            })
            .collect();
        let conflicting: Vec<Hash256> = self
            .entries
            .iter()
            .filter(|(transaction_id, entry)| {
                !confirmed.contains(transaction_id)
                    && entry.transaction.inputs.iter().any(|input| {
                        input
                            .previous_output
                            .as_ref()
                            .is_some_and(|outpoint| spent_by_confirmed.contains(outpoint))
                    })
            })
            .map(|(transaction_id, _)| *transaction_id)
            .collect();
        for transaction_id in confirmed.into_iter().chain(conflicting) {
            self.remove(&transaction_id);
        }
    }

    /// Applies the mempool maintenance for an ordinary active-chain tip
    /// extension: every transaction the newly connected blocks confirm, and
    /// every entry that conflicts with one of them, leaves the pool.
    ///
    /// An extension normally need not revalidate surviving entries: coinbase
    /// maturity can only relax, and the confirmed UTXO set only gains outputs
    /// while losing exactly the outpoints connected blocks spend. State C and
    /// State D are the contextual exceptions. Crossing either next-block
    /// boundary can invalidate an entry admitted for the prior candidate
    /// height, so the surviving pool is revalidated before template selection
    /// can observe it.
    pub fn apply_tip_extension(
        &mut self,
        extension: &[Block],
        current: &Blockchain,
        policy: &DevnetPolicy,
    ) {
        let previous_candidate_height = extension.first().map(|block| block.header.height);
        for block in extension {
            self.remove_confirmed(&block.transactions);
        }
        let current_candidate_height = current.height().checked_add(1);
        let crosses_boundary = |required_at: fn(&crate::NetworkParams, u64) -> bool| {
            previous_candidate_height.is_some_and(|height| !required_at(current.params(), height))
                && current_candidate_height
                    .is_some_and(|height| required_at(current.params(), height))
        };
        if crosses_boundary(crate::NetworkParams::post_quantum_new_outputs_required_at)
            || crosses_boundary(crate::NetworkParams::post_quantum_mandatory_spending_active_at)
        {
            self.revalidate(current, std::iter::empty(), policy);
        }
    }

    /// Applies the mempool maintenance required by a chain transition from
    /// `previous` to `current`.
    ///
    /// * When `previous` is a prefix of `current` (an ordinary tip extension,
    ///   including several orphan-chained blocks accepted at once), only
    ///   transactions that the newly connected blocks confirm or conflict
    ///   with are removed. Every surviving entry keeps its exact bytes, fee
    ///   and priority position: an extension never shortens the chain, so
    ///   coinbase maturity can only relax, and the UTXO set only gains outputs
    ///   while losing exactly the outpoints that the connected blocks spend.
    /// * When the chains diverge, this keeps the conservative full
    ///   revalidation: every surviving entry is re-admitted against `current`,
    ///   and transactions from disconnected blocks that `current` does not
    ///   include become candidates again. Reorganizations are rare, so the
    ///   simpler and safer full revalidation is retained deliberately.
    ///
    /// `previous` and `current` must be validated chains that share the
    /// deterministic genesis block.
    pub fn apply_chain_transition(
        &mut self,
        previous: &Blockchain,
        current: &Blockchain,
        policy: &DevnetPolicy,
    ) {
        let fork_height = previous.common_ancestor_height(current);
        let old_suffix_start = (fork_height + 1) as usize;
        if old_suffix_start == previous.blocks().len() {
            self.apply_tip_extension(&current.blocks()[old_suffix_start..], current, policy);
            return;
        }
        // Disconnected transactions come from the replaced suffix only. The
        // shared prefix cannot contribute: its transactions are present in
        // `current` by construction, and a chain that is valid on both sides
        // cannot contain one transaction twice.
        let new_ids: BTreeSet<Hash256> = current.blocks()[old_suffix_start..]
            .iter()
            .flat_map(|block| block.transactions.iter().skip(1))
            .map(Transaction::txid)
            .collect();
        let disconnected = previous.blocks()[old_suffix_start..]
            .iter()
            .flat_map(|block| block.transactions.iter().skip(1))
            .filter(|transaction| !new_ids.contains(&transaction.txid()))
            .cloned()
            .collect::<Vec<_>>();
        self.revalidate(current, disconnected, policy);
    }

    /// Revalidates after an incremental chain replacement. The caller collects
    /// transactions from the disconnected suffix before replacing the chain,
    /// then invokes this after the new authoritative chainstate is installed.
    ///
    /// `attached` is the new active suffix above the shared ancestor. Only it
    /// can re-confirm a disconnected transaction: transaction ids are unique
    /// across a validated active chain, so a transaction from the detached
    /// suffix cannot also appear in the unchanged shared prefix. Scanning the
    /// attached suffix instead of the whole active chain keeps reorganization
    /// maintenance proportional to the blocks that actually changed.
    pub fn apply_incremental_reorganization(
        &mut self,
        current: &Blockchain,
        attached: &[Block],
        disconnected: Vec<Transaction>,
        policy: &DevnetPolicy,
    ) {
        let confirmed: BTreeSet<Hash256> = attached
            .iter()
            .flat_map(|block| block.transactions.iter().skip(1))
            .map(Transaction::txid)
            .collect();
        self.revalidate(
            current,
            disconnected
                .into_iter()
                .filter(|transaction| !confirmed.contains(&transaction.txid())),
            policy,
        );
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.spent_outpoints.clear();
        self.by_priority.clear();
        self.total_bytes = 0;
    }
    /// Audits that the priority index, byte accounting and conflict index agree
    /// with the authoritative entries. Used by tests and audit tooling; it is
    /// not part of admission, eviction or mining.
    pub fn check_invariants(&self) -> bool {
        if self.by_priority.len() != self.entries.len() {
            return false;
        }
        let mut bytes = 0usize;
        let mut spends = 0usize;
        for (transaction_id, entry) in &self.entries {
            let Some(next_bytes) = bytes.checked_add(entry.charged_size()) else {
                return false;
            };
            bytes = next_bytes;
            spends += entry
                .transaction
                .inputs
                .iter()
                .filter(|input| input.previous_output.is_some())
                .count();
            if !self.by_priority.contains(&PriorityKey {
                fee_rate: entry.fee_rate(),
                txid: *transaction_id,
            }) {
                return false;
            }
        }
        bytes == self.total_bytes
            && spends == self.spent_outpoints.len()
            && self.spent_outpoints.iter().all(|(outpoint, owner)| {
                self.entries.get(owner).is_some_and(|entry| {
                    entry
                        .transaction
                        .inputs
                        .iter()
                        .any(|input| input.previous_output.as_ref() == Some(outpoint))
                })
            })
    }

    fn remove(&mut self, transaction_id: &Hash256) {
        if let Some(entry) = self.entries.remove(transaction_id) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.charged_size());
            self.by_priority.remove(&PriorityKey {
                fee_rate: entry.fee_rate(),
                txid: *transaction_id,
            });
            for input in entry.transaction.inputs {
                if let Some(outpoint) = input.previous_output {
                    self.spent_outpoints.remove(&outpoint);
                }
            }
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MempoolError {
    Duplicate(Hash256),
    Conflict {
        outpoint: OutPoint,
        existing: Hash256,
    },
    TransactionTooLarge(usize),
    /// The transaction-count limit cannot be satisfied, even by eviction.
    CapacityCount,
    /// The serialized-byte limit cannot be satisfied, even by eviction.
    CapacityBytes,
    /// The mempool is congested and the candidate does not outbid the
    /// lowest-priority entries it would have to displace.
    CapacityPriority,
    HeightOverflow,
    Consensus(TransactionError),
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(txid) => write!(f, "transaction already in mempool: {txid}"),
            Self::Conflict { outpoint, existing } => write!(
                f,
                "mempool outpoint conflict {outpoint:?} with transaction {existing}"
            ),
            Self::TransactionTooLarge(size) => {
                write!(f, "transaction size {size} exceeds policy")
            }
            Self::CapacityCount => f.write_str("mempool transaction-count limit reached"),
            Self::CapacityBytes => f.write_str("mempool byte limit reached"),
            Self::CapacityPriority => {
                f.write_str("mempool congested and candidate fee rate is not superior")
            }
            Self::HeightOverflow => f.write_str("chain height overflow"),
            Self::Consensus(error) => write!(f, "consensus rejected transaction: {error}"),
        }
    }
}

impl std::error::Error for MempoolError {}
