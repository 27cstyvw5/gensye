mod authorization_jobs;
#[cfg(feature = "witness")]
mod witness_state;
use authorization_jobs::{
    Batch, JobSink, PreparedAuthorization, PreparedJob, ShadowFailure, ShadowReservation,
};

// Shadowing a suffix clones its accumulated overlay. These local limits keep
// that copy bounded independently of the verification-job reservation.
const SHADOW_PARENT_RECORD_LIMIT: usize = 4096;
const SHADOW_PARENT_RECIPIENT_BYTE_LIMIT: usize = 1024 * 1024;

use crate::membership::{Domain, MembershipChange, MembershipKey, MembershipTree};
use core::fmt;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

use crate::{
    Amount, Block, Hash256, NetworkParams, OutPoint, PublicKeyHash, Transaction, TxOutput,
    UnlockingData,
    aegis_state_commitment::ParentStateCommitment,
    authenticated_utxo::IndexContext,
    block_subsidy,
    hash::double_sha256,
    post_quantum::{
        HybridUnlockingData, OutputOwnership, PQ_RECIPIENT_TAG, PqAlgorithm, PqOutputCondition,
        PqUnlockingData, SlhHybridUnlockingData, SlhUnlockingData, classify_output_ownership,
        public_key_commitment,
    },
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UtxoEntry {
    pub output: TxOutput,
    pub is_coinbase: bool,
    pub block_height: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutPointStatus<'a> {
    Unspent(&'a UtxoEntry),
    Spent,
    Nonexistent,
}

#[derive(Clone, Debug, Default)]
pub struct UtxoSet {
    entries: BTreeMap<OutPoint, UtxoEntry>,
    spent_outpoints: BTreeSet<OutPoint>,
    seen_transaction_ids: BTreeSet<Hash256>,
    issued_subsidy: Amount,
    authenticated: OnceLock<StateTrees>,
}

// This cache is constructed from canonical chainstate and updated at the same
// mutation boundary. It is independent of optional on-disk proof indexes.
#[derive(Clone, Debug)]
struct StateTrees {
    live: MembershipTree,
    spent: MembershipTree,
    seen: MembershipTree,
}
impl StateTrees {
    /// Rebuild a cold authenticated tree from distinct rows in the logical maps.
    /// Reuse FRONTIER's shared paths and keep the temporary edit plan bounded.
    fn rebuild_tree(
        domain: Domain,
        mut changes: impl Iterator<Item = MembershipChange>,
    ) -> MembershipTree {
        const BATCH_KEYS: usize = 4096;
        let mut tree = MembershipTree::new(domain);
        let mut batch = Vec::new();
        loop {
            batch.extend(changes.by_ref().take(BATCH_KEYS));
            if batch.is_empty() {
                return tree;
            }
            let update = tree
                .prepare_state_delta(&batch)
                .expect("canonical state tree batch");
            tree.install_delta(&update);
            drop(update);
            Self::maintain_tree(&mut tree);
            batch.clear();
        }
    }

    fn maintain_tree(tree: &mut MembershipTree) {
        if tree.node_count() > tree.len().saturating_mul(4).saturating_add(64) {
            tree.collect_unreachable(&[tree.root_hash()])
                .expect("canonical root retention");
        }
    }
    fn maintain(&mut self) {
        for tree in [&mut self.live, &mut self.spent, &mut self.seen] {
            Self::maintain_tree(tree);
        }
    }
}

impl PartialEq for UtxoSet {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
            && self.spent_outpoints == other.spent_outpoints
            && self.seen_transaction_ids == other.seen_transaction_ids
            && self.issued_subsidy == other.issued_subsidy
    }
}
impl Eq for UtxoSet {}

/// The exact, order-independent set of chainstate mutations produced by
/// applying one block to an immutable UTXO base.
///
/// Committing the delta to that base reproduces precisely the state a private
/// clone of the base would have reached, while storing only the entries the
/// transition actually touched.  It is the sole intermediate representation of
/// a transition, so a second mutable UTXO source of truth never exists.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UtxoDelta {
    /// Base entries the transition consumes or replaces.
    ///
    /// A reorganization can restore and re-create the same outpoint at a
    /// different height. Such an entry is listed here *and* in `inserted` so
    /// the replacement is applied atomically and the base cannot retain stale
    /// block-height metadata.
    removed: Vec<OutPoint>,
    /// Entries the transition creates that are still unspent afterwards.
    inserted: Vec<(OutPoint, UtxoEntry)>,
    /// Outpoints recorded as spent, including outputs created and spent inside
    /// the same transition.
    spent: Vec<OutPoint>,
    /// Previously spent outpoints made spendable again by a reorganization.
    unspent: Vec<OutPoint>,
    /// Transaction ids the transition makes permanently known.
    seen: Vec<Hash256>,
    /// Previously seen transaction ids removed by a reorganization.
    unseen: Vec<Hash256>,
    /// Subsidy issuance after the transition.
    issued_subsidy: Amount,
}

/// A compact, block-scoped description of the values to restore when a
/// recently accepted block is disconnected.  It deliberately records prior
/// *logical* values rather than trying to invert a net delta: an output may be
/// created and spent in one block, and a subsequent block may spend an output
/// created by its predecessor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UtxoUndo {
    entries: Vec<(OutPoint, Option<UtxoEntry>)>,
    spent: Vec<(OutPoint, bool)>,
    seen: Vec<(Hash256, bool)>,
    issued_subsidy: Amount,
}

impl UtxoDelta {
    pub fn is_empty(&self) -> bool {
        self.removed.is_empty()
            && self.inserted.is_empty()
            && self.spent.is_empty()
            && self.unspent.is_empty()
            && self.seen.is_empty()
            && self.unseen.is_empty()
    }

    /// Number of base entries this transition removes, and the number it
    /// inserts.  Phase 9B acceptance instrumentation uses them to prove that an
    /// ordinary tip extension never touches the whole UTXO set.
    pub fn removed_len(&self) -> usize {
        self.removed.len()
    }

    pub fn inserted_len(&self) -> usize {
        self.inserted.len()
    }

    pub fn issued_subsidy(&self) -> Amount {
        self.issued_subsidy
    }
}

/// Read-only checkpoint accessors. They expose the exact transition the delta
/// records, without changing any validation semantics, so a persistent
/// chainstate checkpoint can reconstruct the post-transition sets in canonical
/// order. The returned slices are sorted because `into_delta` builds them from
/// `BTreeMap` iteration.
impl UtxoDelta {
    pub(crate) fn removed_outpoints(&self) -> &[OutPoint] {
        &self.removed
    }

    pub(crate) fn inserted_entries(&self) -> &[(OutPoint, UtxoEntry)] {
        &self.inserted
    }

    pub(crate) fn spent_outpoints(&self) -> &[OutPoint] {
        &self.spent
    }

    pub(crate) fn unspent_outpoints(&self) -> &[OutPoint] {
        &self.unspent
    }

    pub(crate) fn seen_ids(&self) -> &[Hash256] {
        &self.seen
    }

    pub(crate) fn unseen_ids(&self) -> &[Hash256] {
        &self.unseen
    }
}

/// Checkpoint encoding accessors for the bounded undo journal. Decoding
/// reconstructs exactly the logical state recorded by `undo_for_block`.
impl UtxoUndo {
    pub(crate) fn entries(&self) -> &[(OutPoint, Option<UtxoEntry>)] {
        &self.entries
    }

    pub(crate) fn spent(&self) -> &[(OutPoint, bool)] {
        &self.spent
    }

    pub(crate) fn seen(&self) -> &[(Hash256, bool)] {
        &self.seen
    }

    pub(crate) fn issued_subsidy(&self) -> Amount {
        self.issued_subsidy
    }

    pub(crate) fn from_parts(
        entries: Vec<(OutPoint, Option<UtxoEntry>)>,
        spent: Vec<(OutPoint, bool)>,
        seen: Vec<(Hash256, bool)>,
        issued_subsidy: Amount,
    ) -> Self {
        Self {
            entries,
            spent,
            seen,
            issued_subsidy,
        }
    }
}

/// A block- or transaction-scoped write overlay over a borrowed, immutable
/// [`UtxoSet`].
///
/// Reads fall through to the base unless the overlay has touched the outpoint;
/// writes are recorded locally.  Validating against the overlay therefore
/// yields exactly the same outcome as validating against a private clone of the
/// base, without copying the base.  Dropping the overlay abandons the
/// transition and leaves the base untouched, which is what keeps a rejected
/// candidate safe; [`UtxoOverlay::into_delta`] turns an accepted transition
/// into the atomic delta that is later committed to the base.
#[derive(Clone)]
pub(crate) struct UtxoOverlay<'a> {
    base: &'a UtxoSet,
    #[cfg(feature = "witness")]
    witness: Option<&'a crate::witness::Verified<'a>>,
    /// `Some` overrides an entry from the immutable base; `None` hides one.
    /// This representation also permits a bounded reorganization view to
    /// restore an entry that the current active tip has spent.
    entries: BTreeMap<OutPoint, Option<UtxoEntry>>,
    spent: BTreeMap<OutPoint, bool>,
    seen: BTreeMap<Hash256, bool>,
    issued_subsidy: Amount,
}

impl<'a> UtxoOverlay<'a> {
    pub(crate) fn new(base: &'a UtxoSet) -> Self {
        Self {
            base,
            #[cfg(feature = "witness")]
            witness: None,
            entries: BTreeMap::new(),
            spent: BTreeMap::new(),
            seen: BTreeMap::new(),
            issued_subsidy: base.issued_subsidy,
        }
    }

    pub(crate) fn issued_subsidy(&self) -> Amount {
        self.issued_subsidy
    }

    pub(crate) fn entry(&self, outpoint: &OutPoint) -> Result<Option<&UtxoEntry>, TransactionError> {
        if let Some(entry) = self.entries.get(outpoint) {
            return Ok(entry.as_ref());
        }
        #[cfg(feature = "witness")]
        self.require_witness_read(|| MembershipKey::live_utxo(outpoint))?;
        Ok(self.base.entries.get(outpoint))
    }

    fn is_spent(&self, outpoint: &OutPoint) -> Result<bool, TransactionError> {
        if let Some(&spent) = self.spent.get(outpoint) {
            return Ok(spent);
        }
        #[cfg(feature = "witness")]
        self.require_witness_read(|| MembershipKey::spent_outpoint(outpoint))?;
        Ok(self.base.spent_outpoints.contains(outpoint))
    }

    fn status(&self, outpoint: &OutPoint) -> Result<OutPointStatus<'_>, TransactionError> {
        Ok(if let Some(entry) = self.entry(outpoint)? {
            OutPointStatus::Unspent(entry)
        } else if self.is_spent(outpoint)? {
            OutPointStatus::Spent
        } else {
            OutPointStatus::Nonexistent
        })
    }

    fn has_seen(&self, transaction_id: &Hash256) -> Result<bool, TransactionError> {
        if let Some(&seen) = self.seen.get(transaction_id) {
            return Ok(seen);
        }
        #[cfg(feature = "witness")]
        self.require_witness_read(|| MembershipKey::seen_transaction(*transaction_id))?;
        Ok(self.base.seen_transaction_ids.contains(transaction_id))
    }

    /// True when `outpoint` already exists, or has already been consumed, in
    /// the base or inside this overlay.
    fn collides(&self, outpoint: &OutPoint) -> Result<bool, TransactionError> {
        Ok(self.entry(outpoint)?.is_some() || self.is_spent(outpoint)?)
    }

    /// Consumes `outpoint`, returning the entry that was removed.
    fn spend(&mut self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, TransactionError> {
        // The entry may live in this overlay (an output created earlier in the
        // same block) or in the borrowed base, so both are consulted.
        let removed = self.entry(outpoint)?.cloned();
        #[cfg(feature = "witness")]
        self.require_witness_read(|| MembershipKey::spent_outpoint(outpoint))?;
        self.entries.insert(outpoint.clone(), None);
        self.spent.insert(outpoint.clone(), true);
        Ok(removed)
    }

    fn mark_seen(&mut self, transaction_id: Hash256) {
        self.seen.insert(transaction_id, true);
    }

    fn insert_outputs(
        &mut self,
        transaction_id: Hash256,
        outputs: &[TxOutput],
        is_coinbase: bool,
        block_height: u64,
    ) -> Result<(), TransactionError> {
        for (output_index, output) in outputs.iter().enumerate() {
            // The legacy genesis output has zero value and is never a UTXO.
            if output.value == Amount::ZERO {
                continue;
            }
            let outpoint = OutPoint {
                txid: transaction_id,
                output_index: u32::try_from(output_index)
                    .map_err(|_| TransactionError::TooManyOutputs)?,
            };
            if self.collides(&outpoint)? {
                return Err(TransactionError::OutPointCollision(outpoint));
            }
            self.entries.insert(
                outpoint,
                Some(UtxoEntry {
                    output: output.clone(),
                    is_coinbase,
                    block_height,
                }),
            );
        }
        Ok(())
    }

    /// Converts the accepted transition into the atomic delta that reproduces
    /// it on the base.  The base is only probed for membership, so this costs
    /// one comparison per touched outpoint.
    pub(crate) fn into_delta(self) -> UtxoDelta {
        let Self {
            base,
            entries,
            spent: spent_overrides,
            seen: seen_overrides,
            issued_subsidy,
            ..
        } = self;
        let mut removed = Vec::new();
        let mut inserted = Vec::new();
        for (outpoint, entry) in entries {
            match entry {
                None if base.entries.contains_key(&outpoint) => removed.push(outpoint),
                Some(entry) => match base.entries.get(&outpoint) {
                    None => inserted.push((outpoint, entry)),
                    Some(existing) if *existing != entry => {
                        // A reorganization restored an outpoint that already
                        // exists in the base and re-created it with different
                        // metadata (the same transaction confirmed at another
                        // height). Without an explicit replacement the base
                        // would keep the stale entry even though a full replay
                        // produces the new one.
                        removed.push(outpoint.clone());
                        inserted.push((outpoint, entry));
                    }
                    Some(_) => {}
                },
                None => {}
            }
        }
        let spent = spent_overrides
            .iter()
            .filter_map(|(outpoint, value)| (*value).then_some(outpoint.clone()))
            .filter(|outpoint| !base.spent_outpoints.contains(outpoint))
            .collect();
        let unspent = spent_overrides
            .iter()
            .filter_map(|(outpoint, value)| (!*value).then_some(outpoint.clone()))
            .filter(|outpoint| base.spent_outpoints.contains(outpoint))
            .collect();
        let seen = seen_overrides
            .iter()
            .filter_map(|(id, value)| (*value).then_some(*id))
            .filter(|id| !base.seen_transaction_ids.contains(id))
            .collect();
        let unseen = seen_overrides
            .iter()
            .filter_map(|(id, value)| (!*value).then_some(*id))
            .filter(|id| base.seen_transaction_ids.contains(id))
            .collect();
        UtxoDelta {
            removed,
            inserted,
            spent,
            unspent,
            seen,
            unseen,
            issued_subsidy,
        }
    }

    /// Captures the exact logical state touched by `block` before it is
    /// applied. The caller must invoke this immediately before `apply_block`.
    pub(crate) fn undo_for_block(&self, block: &Block) -> UtxoUndo {
        let mut entries = BTreeMap::new();
        let mut spent = BTreeMap::new();
        let mut seen = BTreeMap::new();
        for transaction in &block.transactions {
            // All output outpoints share this immutable transaction ID. Hash
            // once, not once per output (up to 1,024 whole encodings each).
            let transaction_id = transaction.txid();
            seen.entry(transaction_id)
                .or_insert_with(|| self.has_seen(&transaction_id).expect("full-state undo"));
            for (index, output) in transaction.outputs.iter().enumerate() {
                if output.value == Amount::ZERO {
                    continue;
                }
                let outpoint = OutPoint {
                    txid: transaction_id,
                    output_index: u32::try_from(index).expect("validated output index"),
                };
                entries
                    .entry(outpoint.clone())
                    .or_insert_with(|| self.entry(&outpoint).expect("full-state undo").cloned());
                spent
                    .entry(outpoint.clone())
                    .or_insert_with(|| self.is_spent(&outpoint).expect("full-state undo"));
            }
        }
        for transaction in block.transactions.iter().skip(1) {
            for input in &transaction.inputs {
                if let Some(outpoint) = &input.previous_output {
                    entries
                        .entry(outpoint.clone())
                        .or_insert_with(|| self.entry(outpoint).expect("full-state undo").cloned());
                    spent
                        .entry(outpoint.clone())
                        .or_insert_with(|| self.is_spent(outpoint).expect("full-state undo"));
                }
            }
        }
        UtxoUndo {
            entries: entries.into_iter().collect(),
            spent: spent.into_iter().collect(),
            seen: seen.into_iter().collect(),
            issued_subsidy: self.issued_subsidy,
        }
    }

    /// Rewinds one journal entry in this candidate-local overlay. It never
    /// touches the authoritative base.
    pub(crate) fn apply_undo(&mut self, undo: &UtxoUndo) {
        for (outpoint, entry) in &undo.entries {
            self.entries.insert(outpoint.clone(), entry.clone());
        }
        for (outpoint, value) in &undo.spent {
            self.spent.insert(outpoint.clone(), *value);
        }
        for (id, value) in &undo.seen {
            self.seen.insert(*id, *value);
        }
        self.issued_subsidy = undo.issued_subsidy;
    }

    /// Validates and applies a normal transaction. Mutation occurs only after
    /// every input, output, amount, maturity, ownership, and signature check.
    pub(crate) fn apply_transaction(
        &mut self,
        transaction: &Transaction,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<Amount, TransactionError> {
        self.apply_transaction_with_jobs(
            transaction,
            None,
            spend_height,
            params,
            0,
            &mut JobSink::Inline,
        )
    }

    fn apply_transaction_with_jobs(
        &mut self,
        transaction: &Transaction,
        prepared_id: Option<Hash256>,
        spend_height: u64,
        params: &NetworkParams,
        transaction_index: usize,
        jobs: &mut JobSink<'_>,
    ) -> Result<Amount, TransactionError> {
        validate_transaction_shape(transaction, params)?;
        if transaction.is_coinbase() {
            return Err(TransactionError::UnexpectedCoinbase);
        }
        let grouped = if crate::group::is_grouped(transaction) {
            if !params.group_active_at(spend_height) {
                return Err(TransactionError::GroupNotActive);
            }
            let witness = crate::group::Witness::decode(transaction)
                .map_err(|_| TransactionError::MalformedUnlockingData(0))?;
            witness.check_height(spend_height, params)?;
            Some(witness)
        } else {
            None
        };
        let transaction_id = prepared_id.unwrap_or_else(|| transaction.txid());
        if self.has_seen(&transaction_id)? {
            return Err(TransactionError::DuplicateTransactionId(transaction_id));
        }

        let mut unique_inputs = BTreeSet::new();
        let mut previous_outputs = Vec::with_capacity(transaction.inputs.len());
        let mut input_total = Amount::ZERO;

        for input in &transaction.inputs {
            let outpoint = input
                .previous_output
                .as_ref()
                .ok_or(TransactionError::CoinbaseInputInRegularTransaction)?;
            if !unique_inputs.insert(outpoint.clone()) {
                return Err(TransactionError::DuplicateInput(outpoint.clone()));
            }
            let entry = match self.status(outpoint)? {
                OutPointStatus::Unspent(entry) => entry,
                OutPointStatus::Spent => {
                    return Err(TransactionError::AlreadySpent(outpoint.clone()));
                }
                OutPointStatus::Nonexistent => {
                    return Err(TransactionError::MissingUtxo(outpoint.clone()));
                }
            };
            if entry.is_coinbase {
                let mature_height = entry
                    .block_height
                    .checked_add(params.coinbase_maturity)
                    .ok_or(TransactionError::HeightOverflow)?;
                if spend_height < mature_height {
                    return Err(TransactionError::ImmatureCoinbase {
                        outpoint: outpoint.clone(),
                        mature_height,
                        spend_height,
                    });
                }
            }
            input_total = input_total
                .checked_add(entry.output.value)
                .ok_or(TransactionError::AmountOverflow)?;
            if input_total > params.max_money {
                return Err(TransactionError::AmountExceedsMaximum);
            }
            previous_outputs.push(&entry.output);
        }

        let output_total = validate_outputs(&transaction.outputs, params, spend_height)?;
        if output_total > input_total {
            return Err(TransactionError::OutputsExceedInputs {
                inputs: input_total,
                outputs: output_total,
            });
        }

        if let Some(witness) = grouped {
            witness.verify_ownership(&previous_outputs)?;
            let prefix = witness.digest_prefix(transaction, &previous_outputs, params)
                .map_err(|_| TransactionError::InvalidSigningPreimage)?;
            for (keys, signature, digest, input_index) in witness.jobs(prefix) {
                jobs.submit(PreparedJob {
                    authorization: PreparedAuthorization::Group { keys, signature: signature.to_vec() },
                    digest,
                    magic: params.magic,
                    input_index,
                    transaction_index,
                })?;
            }
        } else {
            Self::authorize_ordinary(transaction, &previous_outputs, spend_height, params, transaction_index, jobs)?;
        }

        // All validation completed; now commit this transaction atomically.
        for outpoint in unique_inputs {
            if self.spend(&outpoint)?.is_none() {
                return Err(TransactionError::MissingUtxo(outpoint));
            }
        }
        self.mark_seen(transaction_id);
        self.insert_outputs(transaction_id, &transaction.outputs, false, spend_height)?;

        input_total
            .checked_sub(output_total)
            .ok_or(TransactionError::AmountUnderflow)
    }

    fn authorize_ordinary(
        transaction: &Transaction,
        previous_outputs: &[&TxOutput],
        spend_height: u64,
        params: &NetworkParams,
        transaction_index: usize,
        jobs: &mut JobSink<'_>,
    ) -> Result<(), TransactionError> {
        // Perform every deterministic decoding, ownership and resource check
        // before invoking either signature provider.  This is important for
        // invalid mixed transactions: they must not turn a cheap malformed
        // legacy input into prior ML-DSA verification work.
        let mut prepared = Vec::with_capacity(transaction.inputs.len());
        let mut post_quantum_verification_cost = 0_usize;
        for (input_index, (input, previous_output)) in
            transaction.inputs.iter().zip(previous_outputs).enumerate()
        {
            let ownership = classify_output_ownership(&previous_output.recipient)
                .map_err(|_| TransactionError::InvalidRecipient(input_index))?;
            if ownership == OutputOwnership::Classical {
                if params.post_quantum_mandatory_spending_active_at(spend_height) {
                    let migration = params
                        .founder_migration
                        .as_ref()
                        .filter(|migration| {
                            migration.height == spend_height
                                && input.previous_output.as_ref() == Some(&migration.outpoint)
                        })
                        .ok_or(TransactionError::PostQuantumInputRequired(input_index))?;
                    migration.validate_transaction(transaction)?;
                    if previous_output.value != migration.allocation
                        || previous_output.recipient.as_slice()
                            != migration.classical_public_key_hash
                    {
                        return Err(TransactionError::InvalidFounderMigration);
                    }
                }
                let unlocking = UnlockingData::decode(&input.unlocking_data)
                    .map_err(|_| TransactionError::MalformedUnlockingData(input_index))?;
                let public_key_hash =
                    PublicKeyHash::from_compressed_public_key(&unlocking.public_key);
                if public_key_hash.as_bytes() != previous_output.recipient.as_slice() {
                    return Err(TransactionError::PublicKeyHashMismatch(input_index));
                }
                prepared.push(PreparedAuthorization::Legacy(unlocking));
            } else {
                if !params.post_quantum_active_at(spend_height) {
                    return Err(TransactionError::PostQuantumNotActive);
                }
                let condition = PqOutputCondition::decode(&previous_output.recipient)
                    .map_err(|_| TransactionError::InvalidRecipient(input_index))?;
                // OMEGA: SLH-DSA ownership remains prepared-but-inactive until
                // its explicit deterministic activation coordinate is reached.
                // Existing ML-DSA and classical spending are unchanged.
                let uses_slh_dsa = matches!(
                    &condition,
                    PqOutputCondition::MlDsaAndSlh { .. }
                        | PqOutputCondition::PqOnly {
                            algorithm: PqAlgorithm::SlhDsaSha2_128s,
                            ..
                        }
                        | PqOutputCondition::Hybrid {
                            algorithm: PqAlgorithm::SlhDsaSha2_128s,
                            ..
                        }
                );
                if uses_slh_dsa && !params.post_quantum_slh_dsa_active_at(spend_height) {
                    return Err(TransactionError::PostQuantumNotActive);
                }
                post_quantum_verification_cost = post_quantum_verification_cost
                    .checked_add(condition.verification_cost())
                    .ok_or(TransactionError::PostQuantumInputLimit)?;
                if post_quantum_verification_cost > params.max_post_quantum_inputs_at(spend_height)
                {
                    return Err(TransactionError::PostQuantumInputLimit);
                }
                match condition {
                    PqOutputCondition::MlDsaAndSlh {
                        ml_commitment,
                        slh_commitment,
                    } => {
                        let unlocking =
                            crate::post_quantum::MixedUnlockingData::decode(&input.unlocking_data)
                                .map_err(|_| {
                                    TransactionError::MalformedUnlockingData(input_index)
                                })?;
                        if public_key_commitment(PqAlgorithm::MlDsa65, &unlocking.ml.public_key)
                            != ml_commitment
                            || public_key_commitment(
                                PqAlgorithm::SlhDsaSha2_128s,
                                &unlocking.slh.public_key,
                            ) != slh_commitment
                        {
                            return Err(TransactionError::PublicKeyHashMismatch(input_index));
                        }
                        prepared.push(PreparedAuthorization::Mixed { unlocking });
                    }
                    PqOutputCondition::PqOnly {
                        algorithm,
                        public_key_commitment: expected_commitment,
                    } => match algorithm {
                        crate::PqAlgorithm::MlDsa65 => {
                            let unlocking = PqUnlockingData::decode(&input.unlocking_data)
                                .map_err(|_| {
                                    TransactionError::MalformedUnlockingData(input_index)
                                })?;
                            if unlocking.algorithm != algorithm
                                || public_key_commitment(algorithm, &unlocking.public_key)
                                    != expected_commitment
                            {
                                return Err(TransactionError::PublicKeyHashMismatch(input_index));
                            }
                            prepared.push(PreparedAuthorization::PqOnlyMlDsa { unlocking });
                        }
                        crate::PqAlgorithm::SlhDsaSha2_128s => {
                            let unlocking = SlhUnlockingData::decode(&input.unlocking_data)
                                .map_err(|_| {
                                    TransactionError::MalformedUnlockingData(input_index)
                                })?;
                            if unlocking.algorithm != algorithm
                                || public_key_commitment(algorithm, &unlocking.public_key)
                                    != expected_commitment
                            {
                                return Err(TransactionError::PublicKeyHashMismatch(input_index));
                            }
                            prepared.push(PreparedAuthorization::SlhOnly { unlocking });
                        }
                    },
                    PqOutputCondition::Hybrid {
                        algorithm,
                        public_key_commitment: expected_commitment,
                        classical_public_key_hash,
                    } => match algorithm {
                        crate::PqAlgorithm::MlDsa65 => {
                            let unlocking = HybridUnlockingData::decode(&input.unlocking_data)
                                .map_err(|_| {
                                    TransactionError::MalformedUnlockingData(input_index)
                                })?;
                            if unlocking.algorithm != algorithm
                                || public_key_commitment(algorithm, &unlocking.pq_public_key)
                                    != expected_commitment
                                || PublicKeyHash::from_compressed_public_key(
                                    &unlocking.classical_public_key,
                                )
                                .as_bytes()
                                    != &classical_public_key_hash
                            {
                                return Err(TransactionError::PublicKeyHashMismatch(input_index));
                            }
                            prepared.push(PreparedAuthorization::HybridMlDsa { unlocking });
                        }
                        crate::PqAlgorithm::SlhDsaSha2_128s => {
                            let unlocking = SlhHybridUnlockingData::decode(&input.unlocking_data)
                                .map_err(|_| {
                                TransactionError::MalformedUnlockingData(input_index)
                            })?;
                            if unlocking.algorithm != algorithm
                                || public_key_commitment(algorithm, &unlocking.pq_public_key)
                                    != expected_commitment
                                || PublicKeyHash::from_compressed_public_key(
                                    &unlocking.classical_public_key,
                                )
                                .as_bytes()
                                    != &classical_public_key_hash
                            {
                                return Err(TransactionError::PublicKeyHashMismatch(input_index));
                            }
                            prepared.push(PreparedAuthorization::SlhHybrid { unlocking });
                        }
                    },
                }
            }
        }

        let mut digests = transaction.signing_digests(previous_outputs, params.magic);
        for (input_index, authorization) in prepared.into_iter().enumerate() {
            let digest = digests
                .digest(input_index)
                .map_err(|_| TransactionError::InvalidSigningPreimage)?;
            jobs.submit(PreparedJob {
                authorization,
                digest,
                magic: params.magic,
                input_index,
                transaction_index,
            })?;
        }
        Ok(())
    }

    pub(crate) fn authorization_shadow_enabled() -> bool {
        authorization_jobs::config().is_some()
    }

    /// Validates and applies a whole block, including the coinbase reward bound
    /// that depends on the fees of the transactions it contains.
    ///
    /// A rejected block simply abandons the overlay, so the base is never left
    /// partially transitioned and no undo journal is required.
    pub(crate) fn apply_block(
        &mut self,
        block: &Block,
        params: &NetworkParams,
    ) -> Result<Amount, TransactionError> {
        self.apply_block_with_shadow_stop(block, params, &|| false)
    }

    pub(crate) fn apply_block_with_shadow_stop(
        &mut self,
        block: &Block,
        params: &NetworkParams,
        stop: &(dyn Fn() -> bool + Sync),
    ) -> Result<Amount, TransactionError> {
        let Some(config) = authorization_jobs::config() else {
            return self.apply_block_with_jobs(block, params, &mut JobSink::Inline);
        };
        if stop() {
            return self.apply_block_with_jobs(block, params, &mut JobSink::Inline);
        }
        let input_count = block
            .transactions
            .iter()
            .skip(1)
            .try_fold(0_usize, |n, tx| {
                n.checked_add(tx.inputs.len())
                    .filter(|&count| count <= config.max_jobs)
            });
        if input_count == Some(0) {
            return self.apply_block_with_jobs(block, params, &mut JobSink::Inline);
        }
        let adaptive = matches!(config.mode, authorization_jobs::ShadowMode::Adaptive);
        let observed = input_count.and_then(|count| {
            // A single authorization job cannot gain from batch parallelism.
            if adaptive && count < 2 {
                return None;
            }
            let reservation = match ShadowReservation::try_acquire() {
                Ok(reservation) => reservation,
                Err(reason) => return Some(Err(ShadowFailure::Operational(reason))),
            };
            let bytes = self.shadow_state_bytes(block, params, count, config.memory_bytes)?;
            let plan = authorization_jobs::plan(config, block, count, bytes);
            (plan.workers != 0).then(|| {
                let begin = config.metrics.then(std::time::Instant::now);
                let result = reservation
                    .prepare(count, bytes, plan.workers, config.memory_bytes)
                    .map_err(ShadowFailure::Operational)
                    .and_then(|batch| {
                        self.run_shadow_block(block, params, batch, plan, stop, config.metrics)
                    });
                if let Some(begin) = begin {
                    eprintln!(
                        "apex_scheduler,shadow_total,elapsed_us={}",
                        begin.elapsed().as_micros()
                    );
                }
                result
            })
        });
        let begin = config.metrics.then(std::time::Instant::now);
        let canonical =
            if adaptive && observed.is_none() && input_count.is_some_and(|count| count >= 2) {
                let mut observations = Default::default();
                let result = self.apply_block_with_jobs(
                    block,
                    params,
                    &mut JobSink::Observed(&mut observations),
                );
                if result.is_ok() {
                    authorization_jobs::record_serial(observations);
                }
                result
            } else {
                self.apply_block_with_jobs(block, params, &mut JobSink::Inline)
            };
        let outcome = match &observed {
            None => "serial-only",
            Some(Ok((other, fees, _batch)))
                if canonical == Ok(*fees)
                    && self.entries == other.entries
                    && self.spent == other.spent
                    && self.seen == other.seen
                    && self.issued_subsidy == other.issued_subsidy =>
            {
                "equal"
            }
            Some(Err(ShadowFailure::Operational(reason))) => {
                if config.metrics {
                    eprintln!("apex_scheduler,fallback,reason={reason:?}");
                }
                "serial-fallback"
            }
            Some(Err(ShadowFailure::Validation(
                error @ TransactionError::ReceiptVerificationDivergence(_),
            ))) => {
                authorization_jobs::record_shadow(block, "divergence");
                return match canonical {
                    Err(TransactionError::ReceiptVerificationDivergence(_)) => canonical,
                    _ => Err(error.clone()),
                };
            }
            Some(Err(ShadowFailure::Validation(error))) if canonical.as_ref() == Err(error) => {
                "equal-error"
            }
            Some(_) => "divergence",
        };
        if let Some(begin) = begin {
            eprintln!(
                "apex_scheduler,{outcome},canonical_us={}",
                begin.elapsed().as_micros()
            );
        }
        authorization_jobs::record_shadow(block, outcome);
        canonical
    }

    fn run_shadow_block(
        &self,
        block: &Block,
        params: &NetworkParams,
        mut batch: Batch,
        plan: authorization_jobs::ShadowPlan,
        stop: &(dyn Fn() -> bool + Sync),
        metrics: bool,
    ) -> Result<(Self, Amount, Batch), ShadowFailure> {
        let mut candidate = self.clone();
        let begin = metrics.then(std::time::Instant::now);
        let fees = candidate.apply_block_with_jobs(block, params, &mut batch.sink);
        if let Some(begin) = begin {
            eprintln!(
                "apex_scheduler,preflight,elapsed_us={}",
                begin.elapsed().as_micros()
            );
        }
        // Even a failed preflight may have queued earlier transactions whose
        // authorization precedes the structural error in canonical order.
        batch.verify(plan, stop, metrics)?;
        let fees = fees.map_err(ShadowFailure::Validation)?;
        Ok((candidate, fees, batch))
    }

    #[cfg(test)]
    fn try_deferred_block(
        &self,
        block: &Block,
        params: &NetworkParams,
        workers: usize,
    ) -> Option<(Self, Amount, Batch)> {
        const BUDGET: usize = 16 * 1024 * 1024;
        let count = block
            .transactions
            .iter()
            .skip(1)
            .try_fold(0_usize, |count, tx| count.checked_add(tx.inputs.len()))?;
        let reservation = ShadowReservation::try_acquire().ok()?;
        let bytes = self.shadow_state_bytes(block, params, count, BUDGET)?;
        let batch = reservation.prepare(count, bytes, workers, BUDGET).ok()?;
        self.run_shadow_block(
            block,
            params,
            batch,
            authorization_jobs::ShadowPlan {
                workers,
                ..Default::default()
            },
            &|| false,
            false,
        )
        .ok()
    }

    fn shadow_state_bytes(
        &self,
        block: &Block,
        params: &NetworkParams,
        inputs: usize,
        budget: usize,
    ) -> Option<usize> {
        if !self.shadow_parent_within_limits() {
            return None;
        }
        let records = self
            .entries
            .len()
            .checked_add(self.spent.len())?
            .checked_add(self.seen.len())?;
        let mut bytes = records.checked_mul(512)?;
        if params.state_commitment_active_at(block.header.height) {
            // A cold authenticated index belongs to the canonical lane. For a
            // warm index, budget a full path and staging space per changed key.
            self.base.authenticated.get()?;
            bytes = bytes.checked_add(
                records
                    .checked_mul(crate::membership::MAX_KEY_BITS)?
                    .checked_mul(size_of::<crate::membership::Node>() + 160)?,
            )?;
        }
        for entry in self.entries.values().flatten() {
            bytes = bytes.checked_add(entry.output.recipient.len())?;
        }
        bytes = bytes.checked_add(inputs.checked_mul(512)?)?;
        for tx in &block.transactions {
            bytes = bytes.checked_add(512)?;
            if bytes > budget {
                return None;
            }
            for output in &tx.outputs {
                bytes = bytes
                    .checked_add(512)?
                    .checked_add(output.recipient.len())?;
                if bytes > budget {
                    return None;
                }
            }
        }
        Some(bytes)
    }

    fn shadow_parent_within_limits(&self) -> bool {
        let records = self
            .entries
            .len()
            .saturating_add(self.spent.len())
            .saturating_add(self.seen.len());
        records <= SHADOW_PARENT_RECORD_LIMIT
            && self
                .entries
                .values()
                .flatten()
                .try_fold(SHADOW_PARENT_RECIPIENT_BYTE_LIMIT, |remaining, entry| {
                    remaining.checked_sub(entry.output.recipient.len())
                })
                .is_some()
    }

    fn apply_block_with_jobs(
        &mut self,
        block: &Block,
        params: &NetworkParams,
        jobs: &mut JobSink<'_>,
    ) -> Result<Amount, TransactionError> {
        let coinbase = block
            .transactions
            .first()
            .ok_or(TransactionError::MissingCoinbase)?;
        validate_coinbase_shape(coinbase, block.header.height, params)?;
        if let Some(migration) = &params.founder_migration {
            migration.validate_block(block)?;
        }
        // OMEGA: when state commitments are active, the coinbase must commit
        // to the independently computed parent state. Historical blocks
        // (before activation) remain valid without commitments.
        if params.state_commitment_active_at(block.header.height) {
            self.validate_parent_state_commitment(block, params)?;
        }

        // Establish the aggregate authorization budget before any transaction
        // can reach a signature provider. The candidate-output map includes
        // non-coinbase outputs so that chained in-block spends cannot evade
        // this inexpensive preflight. It changes neither the budget nor a
        // block's acceptance result; the normal ordered application below
        // remains authoritative for every ownership and UTXO rule.
        let block_work_limit = params.max_post_quantum_inputs_per_block_at(block.header.height);
        let ordinary = &block.transactions[1..];
        let mut grouped_work = 0;
        crate::group::check_block_resources(block, params)?;
        let txids: Vec<_> = ordinary.iter().map(Transaction::txid).collect();
        let mut candidate_outputs = BTreeMap::new();
        for (transaction, &transaction_id) in ordinary.iter().zip(&txids) {
            for (output_index, output) in transaction.outputs.iter().enumerate() {
                if output.value == Amount::ZERO {
                    continue;
                }
                let output_index =
                    u32::try_from(output_index).map_err(|_| TransactionError::TooManyOutputs)?;
                candidate_outputs.insert(
                    OutPoint {
                        txid: transaction_id,
                        output_index,
                    },
                    output,
                );
            }
        }
        let mut block_post_quantum_verification_cost = 0_usize;
        for transaction in ordinary {
            if crate::group::is_grouped(transaction) {
                if !params.group_active_at(block.header.height) {
                    return Err(TransactionError::GroupNotActive);
                }
                let witness = crate::group::Witness::decode(transaction)
                    .map_err(|_| TransactionError::MalformedUnlockingData(0))?;
                witness.check_height(block.header.height, params)?;
                grouped_work += witness.work();
                block_post_quantum_verification_cost += witness.work();
                if block_post_quantum_verification_cost > block_work_limit {
                    return Err(TransactionError::PostQuantumBlockInputLimit);
                }
                continue;
            }
            for input in &transaction.inputs {
                let Some(outpoint) = input.previous_output.as_ref() else {
                    continue;
                };
                let output = self
                    .entry(outpoint)?
                    .map(|entry| &entry.output)
                    .or_else(|| candidate_outputs.get(outpoint).copied());
                let Some(condition) = output
                    .filter(|output| output.recipient.first() == Some(&PQ_RECIPIENT_TAG))
                    .and_then(|output| PqOutputCondition::decode(&output.recipient).ok())
                else {
                    continue;
                };
                block_post_quantum_verification_cost = block_post_quantum_verification_cost
                    .checked_add(condition.verification_cost())
                    .ok_or(TransactionError::PostQuantumBlockInputLimit)?;
                if block_post_quantum_verification_cost > block_work_limit {
                    return Err(TransactionError::PostQuantumBlockInputLimit);
                }
            }
        }

        let mut fees = Amount::ZERO;
        let mut post_quantum_verification_cost = grouped_work;
        for (index, (transaction, &transaction_id)) in ordinary.iter().zip(&txids).enumerate() {
            if grouped_work == 0 || !crate::group::is_grouped(transaction) {
                let transaction_post_quantum_verification_cost = transaction
                    .inputs
                    .iter()
                    .filter_map(|input| input.previous_output.as_ref())
                    .try_fold(0_usize, |cost, outpoint| {
                        let next = self
                            .entry(outpoint)?
                            .and_then(|entry| PqOutputCondition::decode(&entry.output.recipient).ok())
                            .map_or(0, |condition| condition.verification_cost());
                        cost.checked_add(next)
                            .ok_or(TransactionError::PostQuantumBlockInputLimit)
                    })?;
                post_quantum_verification_cost = post_quantum_verification_cost
                    .checked_add(transaction_post_quantum_verification_cost)
                    .ok_or(TransactionError::PostQuantumBlockInputLimit)?;
                if post_quantum_verification_cost > block_work_limit {
                    return Err(TransactionError::PostQuantumBlockInputLimit);
                }
            }
            let fee = self.apply_transaction_with_jobs(
                transaction,
                Some(transaction_id),
                block.header.height,
                params,
                index + 1,
                jobs,
            )?;
            fees = fees
                .checked_add(fee)
                .ok_or(TransactionError::AmountOverflow)?;
        }

        let coinbase_value = coinbase
            .total_output_value()
            .ok_or(TransactionError::AmountOverflow)?;
        let allowed_subsidy = if block.header.height == 0 {
            params.genesis_allocation
        } else {
            let remaining = params
                .max_money
                .checked_sub(self.issued_subsidy)
                .ok_or(TransactionError::AmountExceedsMaximum)?;
            block_subsidy(params, block.header.height).min(remaining)
        };
        let allowed = allowed_subsidy
            .checked_add(fees)
            .ok_or(TransactionError::AmountOverflow)?;
        // An empty-output coinbase is not a discounted reward claim. It is a
        // terminal liveness form that is valid only when there is precisely
        // nothing to claim. This check runs after fees are calculated but
        // while the block remains an uncommitted overlay.
        if coinbase.outputs.is_empty() && allowed != Amount::ZERO {
            return Err(TransactionError::EmptyCoinbaseHasAvailableReward(allowed));
        }
        if coinbase_value > allowed {
            return Err(TransactionError::ExcessiveCoinbase {
                allowed,
                actual: coinbase_value,
            });
        }
        let new_subsidy = coinbase_value.checked_sub(fees).unwrap_or(Amount::ZERO);
        self.issued_subsidy = if block.header.height == 0 {
            params.genesis_allocation
        } else {
            self.issued_subsidy
                .checked_add(new_subsidy)
                .ok_or(TransactionError::AmountOverflow)?
        };
        if self.issued_subsidy > params.max_money {
            return Err(TransactionError::AmountExceedsMaximum);
        }

        let coinbase_id = coinbase.txid();
        if self.has_seen(&coinbase_id)? {
            return Err(TransactionError::DuplicateTransactionId(coinbase_id));
        }
        self.mark_seen(coinbase_id);
        self.insert_outputs(coinbase_id, &coinbase.outputs, true, block.header.height)?;
        Ok(fees)
    }

    /// OMEGA: validates the parent-state commitment embedded in the coinbase
    /// input against the independently computed parent state. The commitment
    /// format is: [height:8] [optional pre-commitment data] [MARKER:8] [digest:32].
    /// The digest must equal ParentStateCommitment::digest() for the expected
    /// parent state. This avoids the circular dependency between the coinbase
    /// txid, the Merkle root and the block hash by committing to PARENT state.
    fn validate_parent_state_commitment(
        &self,
        block: &Block,
        params: &NetworkParams,
    ) -> Result<(), TransactionError> {
        let coinbase = block
            .transactions
            .first()
            .ok_or(TransactionError::MissingCoinbase)?;
        let unlocking = &coinbase.inputs[0].unlocking_data;

        // Minimum: height(8) + marker(8) + digest(32) = 48 bytes.
        if unlocking.len() < 48 {
            return Err(TransactionError::MissingParentStateCommitment);
        }

        // The first 8 bytes must be the block height.
        if unlocking[..8] != block.header.height.to_le_bytes() {
            return Err(TransactionError::InvalidParentStateCommitment);
        }

        // The last 40 bytes are [MARKER:8][digest:32].
        let marker_offset = unlocking
            .len()
            .checked_sub(40)
            .ok_or(TransactionError::MissingParentStateCommitment)?;
        let digest_offset = unlocking
            .len()
            .checked_sub(32)
            .ok_or(TransactionError::MissingParentStateCommitment)?;
        if unlocking.get(marker_offset..digest_offset) != Some(b"GAEGIS01") {
            return Err(TransactionError::InvalidParentStateCommitment);
        }

        // The marker must not appear in the pre-commitment data region.
        if unlocking
            .get(8..marker_offset)
            .is_some_and(|slice| slice.windows(8).any(|window| window == b"GAEGIS01"))
        {
            return Err(TransactionError::InvalidParentStateCommitment);
        }

        let digest_array: [u8; 32] = unlocking[digest_offset..]
            .try_into()
            .map_err(|_| TransactionError::MissingParentStateCommitment)?;
        let digest = Hash256::from_bytes(digest_array);

        // Compute the expected commitment from the current (parent) state.
        let context = IndexContext {
            network: double_sha256(params.network_id.as_bytes()),
            consensus_profile: params.commitment_profile_for_child(block.header.height),
        };
        let parent_hash = block.header.previous_block_hash;
        let parent_height = block.header.height.saturating_sub(1);
        #[cfg(feature = "witness")]
        let expected = match self.witness {
            Some(verified) => verified.boundary(),
            None => self.state_commitment(context, parent_hash, parent_height)?,
        };
        #[cfg(not(feature = "witness"))]
        let expected = self.state_commitment(context, parent_hash, parent_height)?;

        if expected.context != context
            || expected.parent_hash != parent_hash
            || expected.parent_height != parent_height
            || expected.digest() != digest
        {
            return Err(TransactionError::InvalidParentStateCommitment);
        }

        Ok(())
    }
    fn authentication_changes(
        &self,
    ) -> Result<
        (
            Vec<MembershipChange>,
            Vec<MembershipChange>,
            Vec<MembershipChange>,
        ),
        TransactionError,
    > {
        let mut live = Vec::new();
        for (point, entry) in &self.entries {
            let key = MembershipKey::live_utxo(point);
            live.push(match entry {
                Some(value) => MembershipChange::Put(
                    key,
                    crate::authenticated_utxo::value_hash(value)
                        .map_err(|_| TransactionError::InvalidParentStateCommitment)?,
                ),
                None => MembershipChange::Remove(key),
            });
        }
        let spent: Vec<_> = self
            .spent
            .iter()
            .map(|(p, present)| {
                let key = MembershipKey::spent_outpoint(p);
                if *present {
                    MembershipChange::Insert(key)
                } else {
                    MembershipChange::Remove(key)
                }
            })
            .collect();
        let seen: Vec<_> = self
            .seen
            .iter()
            .map(|(id, present)| {
                let key = MembershipKey::seen_transaction(*id);
                if *present {
                    MembershipChange::Insert(key)
                } else {
                    MembershipChange::Remove(key)
                }
            })
            .collect();
        Ok((live, spent, seen))
    }
    pub(crate) fn state_commitment(
        &self,
        context: IndexContext,
        parent_hash: Hash256,
        parent_height: u64,
    ) -> Result<ParentStateCommitment, TransactionError> {
        let trees = self.base.state_trees();
        let (live, spent, seen) = self.authentication_changes()?;
        Ok(ParentStateCommitment {
            context,
            parent_hash,
            parent_height,
            utxo_root: trees
                .live
                .projected_root(&live)
                .map_err(|_| TransactionError::InvalidParentStateCommitment)?,
            spent_root: trees
                .spent
                .projected_root(&spent)
                .map_err(|_| TransactionError::InvalidParentStateCommitment)?,
            seen_root: trees
                .seen
                .projected_root(&seen)
                .map_err(|_| TransactionError::InvalidParentStateCommitment)?,
            issued_subsidy: self.issued_subsidy,
        })
    }
    pub(crate) fn state_proof(
        &self,
        key: MembershipKey,
    ) -> Result<(crate::membership::MembershipProof, Option<UtxoEntry>), TransactionError> {
        let trees = self.base.state_trees();
        let (live, spent, seen) = self.authentication_changes()?;
        let (tree, changes) = match key.domain() {
            Domain::LiveUtxo => (&trees.live, &live),
            Domain::SpentOutPoint => (&trees.spent, &spent),
            Domain::SeenTransactionId => (&trees.seen, &seen),
        };
        let proof = tree
            .projected_proof(changes, key)
            .map_err(|_| TransactionError::InvalidParentStateCommitment)?;
        let value = if key.domain() == Domain::LiveUtxo {
            self.entry(&OutPoint {
                txid: key.transaction_id(),
                output_index: key
                    .output_index()
                    .ok_or(TransactionError::InvalidParentStateCommitment)?,
            })?
            .cloned()
        } else {
            None
        };
        Ok((proof, value))
    }
}

impl UtxoSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconstructs an exact chainstate from a persistent checkpoint. The
    /// caller is responsible for having verified the checkpoint digest and the
    /// active-chain identity of the block it describes.
    pub(crate) fn from_parts(
        entries: BTreeMap<OutPoint, UtxoEntry>,
        spent_outpoints: BTreeSet<OutPoint>,
        seen_transaction_ids: BTreeSet<Hash256>,
        issued_subsidy: Amount,
    ) -> Self {
        Self {
            entries,
            spent_outpoints,
            seen_transaction_ids,
            issued_subsidy,
            authenticated: OnceLock::new(),
        }
    }

    pub fn get(&self, outpoint: &OutPoint) -> Option<&UtxoEntry> {
        self.entries.get(outpoint)
    }

    pub fn status(&self, outpoint: &OutPoint) -> OutPointStatus<'_> {
        if let Some(entry) = self.entries.get(outpoint) {
            OutPointStatus::Unspent(entry)
        } else if self.spent_outpoints.contains(outpoint) {
            OutPointStatus::Spent
        } else {
            OutPointStatus::Nonexistent
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&OutPoint, &UtxoEntry)> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn issued_subsidy(&self) -> Amount {
        self.issued_subsidy
    }

    fn state_trees(&self) -> &StateTrees {
        self.authenticated.get_or_init(|| {
            let started = crate::storage::startup_clock();
            let trees = StateTrees {
                live: StateTrees::rebuild_tree(
                    Domain::LiveUtxo,
                    self.entries.iter().map(|(point, entry)| {
                        MembershipChange::Put(
                            MembershipKey::live_utxo(point),
                            crate::authenticated_utxo::value_hash(entry)
                                .expect("validated UTXO encoding"),
                        )
                    }),
                ),
                spent: StateTrees::rebuild_tree(
                    Domain::SpentOutPoint,
                    self.spent_outpoints.iter()
                        .map(|point| MembershipChange::Insert(MembershipKey::spent_outpoint(point))),
                ),
                seen: StateTrees::rebuild_tree(
                    Domain::SeenTransactionId,
                    self.seen_transaction_ids.iter()
                        .map(|id| MembershipChange::Insert(MembershipKey::seen_transaction(*id))),
                ),
            };
            crate::storage::record_startup_phase("authenticated_consensus_tries", started);
            trees
        })
    }

    pub fn utxo_root(&self) -> Hash256 {
        self.state_trees().live.root_hash()
    }
    pub fn spent_root(&self) -> Hash256 {
        self.state_trees().spent.root_hash()
    }
    pub fn seen_root(&self) -> Hash256 {
        self.state_trees().seen.root_hash()
    }
    pub fn state_membership_proof(
        &self,
        key: MembershipKey,
    ) -> Result<crate::membership::MembershipProof, crate::membership::MembershipError> {
        let trees = self.state_trees();
        match key.domain() {
            Domain::LiveUtxo => trees.live.proof(key),
            Domain::SpentOutPoint => trees.spent.proof(key),
            Domain::SeenTransactionId => trees.seen.proof(key),
        }
    }

    /// Computes the OMEGA parent-state commitment covering the current state
    /// as of `parent_height`, for inclusion in the child block's coinbase.
    /// The commitment deliberately covers PARENT state to avoid the circular
    /// dependency between the coinbase's own txid, the Merkle root and the
    /// block hash.
    pub fn parent_state_commitment(
        &self,
        context: &IndexContext,
        parent_hash: Hash256,
        parent_height: u64,
    ) -> ParentStateCommitment {
        ParentStateCommitment {
            context: *context,
            parent_hash,
            parent_height,
            utxo_root: self.utxo_root(),
            spent_root: self.spent_root(),
            seen_root: self.seen_root(),
            issued_subsidy: self.issued_subsidy,
        }
    }

    /// Observation-only canonical view of every outpoint consumed by the
    /// active history. This accessor never participates in acceptance.
    pub fn spent_outpoints(&self) -> impl Iterator<Item = &OutPoint> {
        self.spent_outpoints.iter()
    }

    /// Checks whether a transaction identity is in the active chainstate.
    #[cfg(feature = "multiplex")]
    pub fn has_seen_transaction(&self, txid: &Hash256) -> bool {
        self.seen_transaction_ids.contains(txid)
    }

    /// Observation-only canonical view of every transaction id applied by the
    /// active history. This accessor never participates in acceptance.
    pub fn seen_transaction_ids(&self) -> impl Iterator<Item = &Hash256> {
        self.seen_transaction_ids.iter()
    }

    /// Canonical-order view of every outpoint consumed by the active history.
    pub(crate) fn spent_iter(&self) -> impl ExactSizeIterator<Item = &OutPoint> {
        self.spent_outpoints.iter()
    }

    /// Canonical-order view of every transaction id applied by the active
    /// history.
    pub(crate) fn seen_iter(&self) -> impl ExactSizeIterator<Item = &Hash256> {
        self.seen_transaction_ids.iter()
    }

    /// Exact authoritative active-history membership.  This observation-only
    /// accessor is used by the DEVNET shadow verifier after installation; it
    /// never participates in transaction or block acceptance.
    #[cfg(feature = "r42-shadow")]
    pub(crate) fn has_seen_transaction(&self, transaction_id: &Hash256) -> bool {
        self.seen_transaction_ids.contains(transaction_id)
    }

    /// Validates and applies a normal transaction, committing atomically.
    pub fn apply_transaction(
        &mut self,
        transaction: &Transaction,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<Amount, TransactionError> {
        let (delta, fee) = self.compute_transaction_delta(transaction, spend_height, params)?;
        self.commit_delta(delta);
        Ok(fee)
    }

    /// Validates a transaction against this set and returns the exact delta it
    /// would apply, without copying or mutating the set.
    pub fn compute_transaction_delta(
        &self,
        transaction: &Transaction,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<(UtxoDelta, Amount), TransactionError> {
        let mut overlay = UtxoOverlay::new(self);
        let fee = overlay.apply_transaction(transaction, spend_height, params)?;
        Ok((overlay.into_delta(), fee))
    }

    /// Exact fee `transaction` pays against this set.  The set is neither
    /// copied nor mutated, so transaction admission and mining-candidate
    /// construction cost only what the transaction itself touches.
    pub fn transaction_fee(
        &self,
        transaction: &Transaction,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<Amount, TransactionError> {
        UtxoOverlay::new(self).apply_transaction(transaction, spend_height, params)
    }

    /// Applies all transaction effects on a clone and returns the clone only
    /// after complete block-level reward and fee validation.
    pub fn transitioned_for_block(
        &self,
        block: &Block,
        params: &NetworkParams,
    ) -> Result<(Self, Amount), TransactionError> {
        let (delta, fees) = self.compute_block_delta(block, params)?;
        let mut next = self.clone();
        next.commit_delta(delta);
        Ok((next, fees))
    }

    /// Validates and applies a block in place.
    ///
    /// Validation completes against an overlay first, so a rejected block
    /// leaves this set exactly as it was and no undo journal is needed.
    #[allow(dead_code)]
    pub(crate) fn apply_block(
        &mut self,
        block: &Block,
        params: &NetworkParams,
    ) -> Result<Amount, TransactionError> {
        let (delta, fees) = self.compute_block_delta(block, params)?;
        self.commit_delta(delta);
        Ok(fees)
    }

    /// Validates a block against this set and returns the exact delta it would
    /// apply, without copying or mutating the set.  Untouched base entries are
    /// never duplicated: the overlay stores only what the block spends,
    /// creates, and makes known.
    pub(crate) fn compute_block_delta(
        &self,
        block: &Block,
        params: &NetworkParams,
    ) -> Result<(UtxoDelta, Amount), TransactionError> {
        let mut overlay = UtxoOverlay::new(self);
        let fees = overlay.apply_block(block, params)?;
        Ok((overlay.into_delta(), fees))
    }

    /// Computes the forward delta and the compact journal necessary to undo
    /// this exact block.  The UTXO base remains borrowed and unmodified.
    pub(crate) fn compute_block_transition(
        &self,
        block: &Block,
        params: &NetworkParams,
    ) -> Result<(UtxoDelta, UtxoUndo, Amount), TransactionError> {
        let mut overlay = UtxoOverlay::new(self);
        let undo = overlay.undo_for_block(block);
        let fees = overlay.apply_block(block, params)?;
        Ok((overlay.into_delta(), undo, fees))
    }

    /// Applies a delta produced by [`UtxoSet::compute_block_delta`] or
    /// [`UtxoSet::compute_transaction_delta`].  This is the single atomic
    /// mutation boundary for an accepted transition.
    pub(crate) fn commit_delta(&mut self, delta: UtxoDelta) {
        if let Some(trees) = self.authenticated.get_mut() {
            let live: Vec<_> = delta
                .removed
                .iter()
                // A recreated outpoint has one final authenticated value.
                .filter(|p| {
                    delta
                        .inserted
                        .binary_search_by(|(outpoint, _)| outpoint.cmp(p))
                        .is_err()
                })
                .map(|p| MembershipChange::Remove(MembershipKey::live_utxo(p)))
                .chain(delta.inserted.iter().map(|(p, v)| {
                    MembershipChange::Put(
                        MembershipKey::live_utxo(p),
                        crate::authenticated_utxo::value_hash(v).expect("validated UTXO encoding"),
                    )
                }))
                .collect();
            let spent: Vec<_> = delta
                .unspent
                .iter()
                .map(|p| MembershipChange::Remove(MembershipKey::spent_outpoint(p)))
                .chain(
                    delta
                        .spent
                        .iter()
                        .map(|p| MembershipChange::Insert(MembershipKey::spent_outpoint(p))),
                )
                .collect();
            let seen: Vec<_> = delta
                .unseen
                .iter()
                .map(|id| MembershipChange::Remove(MembershipKey::seen_transaction(*id)))
                .chain(
                    delta
                        .seen
                        .iter()
                        .map(|id| MembershipChange::Insert(MembershipKey::seen_transaction(*id))),
                )
                .collect();
            // Check every domain before installing any root. A comparison or
            // integrity failure in a later domain leaves all three untouched.
            let live = trees
                .live
                .prepare_state_delta(&live)
                .expect("canonical live delta");
            let spent = trees
                .spent
                .prepare_state_delta(&spent)
                .expect("canonical spent delta");
            let seen = trees
                .seen
                .prepare_state_delta(&seen)
                .expect("canonical seen delta");
            trees.live.install_delta(&live);
            trees.spent.install_delta(&spent);
            trees.seen.install_delta(&seen);
            trees.maintain();
        }
        for outpoint in delta.unspent {
            self.spent_outpoints.remove(&outpoint);
        }
        for transaction_id in delta.unseen {
            self.seen_transaction_ids.remove(&transaction_id);
        }
        for outpoint in delta.removed {
            self.entries.remove(&outpoint);
        }
        for (outpoint, entry) in delta.inserted {
            self.entries.insert(outpoint, entry);
        }
        self.spent_outpoints.extend(delta.spent);
        self.seen_transaction_ids.extend(delta.seen);
        self.issued_subsidy = delta.issued_subsidy;
    }
}

fn validate_transaction_shape(
    transaction: &Transaction,
    params: &NetworkParams,
) -> Result<(), TransactionError> {
    if transaction.inputs.is_empty() {
        return Err(TransactionError::NoInputs);
    }
    if transaction.outputs.is_empty() {
        return Err(TransactionError::NoOutputs);
    }
    if transaction.inputs.len() > params.max_transaction_inputs {
        return Err(TransactionError::TooManyInputs);
    }
    if transaction.outputs.len() > params.max_transaction_outputs {
        return Err(TransactionError::TooManyOutputs);
    }
    if transaction
        .encoded_len_checked()
        .is_none_or(|len| len > params.max_transaction_bytes)
    {
        return Err(TransactionError::TransactionTooLarge);
    }
    Ok(())
}

fn validate_coinbase_shape(
    transaction: &Transaction,
    height: u64,
    params: &NetworkParams,
) -> Result<(), TransactionError> {
    if transaction.inputs.is_empty() {
        return Err(TransactionError::NoInputs);
    }
    if transaction.inputs.len() > params.max_transaction_inputs {
        return Err(TransactionError::TooManyInputs);
    }
    if transaction.outputs.len() > params.max_transaction_outputs {
        return Err(TransactionError::TooManyOutputs);
    }
    if transaction
        .encoded_len_checked()
        .is_none_or(|len| len > params.max_transaction_bytes)
    {
        return Err(TransactionError::TransactionTooLarge);
    }
    if !transaction.is_coinbase() {
        return Err(TransactionError::MissingCoinbase);
    }
    if transaction.inputs[0].unlocking_data.len() > 100 {
        return Err(TransactionError::CoinbaseDataTooLarge);
    }
    if transaction.outputs.is_empty() {
        // Keep the historical error and rule for genesis and every inactive
        // network/height. Ordinary transactions still go through
        // `validate_transaction_shape`, which always rejects no outputs.
        if height == 0 || !params.terminal_zero_reward_coinbase_active_at(height) {
            return Err(TransactionError::NoOutputs);
        }
        let input = &transaction.inputs[0].unlocking_data;
        if !(input == &height.to_le_bytes()
            || (params.state_commitment_active_at(height)
                && input.len() == 48
                && input[..8] == height.to_le_bytes()))
        {
            return Err(TransactionError::InvalidTerminalCoinbaseHeight);
        }
        return Ok(());
    }
    if height == 0 {
        let value = transaction
            .total_output_value()
            .ok_or(TransactionError::AmountOverflow)?;
        if value > Amount::ZERO {
            validate_outputs(&transaction.outputs, params, height)?;
        }
        if value > params.genesis_allocation {
            return Err(TransactionError::GenesisCreatesValue);
        }
        return Ok(());
    }
    validate_outputs(&transaction.outputs, params, height).map(|_| ())
}

pub(crate) fn validate_outputs(
    outputs: &[TxOutput],
    params: &NetworkParams,
    height: u64,
) -> Result<Amount, TransactionError> {
    let mut total = Amount::ZERO;
    for (index, output) in outputs.iter().enumerate() {
        if output.value == Amount::ZERO {
            return Err(TransactionError::ZeroValueOutput(index));
        }
        let ownership = classify_output_ownership(&output.recipient)
            .map_err(|_| TransactionError::InvalidRecipient(index))?;
        match ownership {
            OutputOwnership::Classical if params.post_quantum_new_outputs_required_at(height) => {
                return Err(TransactionError::PostQuantumOutputRequired(index));
            }
            OutputOwnership::Classical => {}
            OutputOwnership::PqOnly | OutputOwnership::Hybrid
                if !params.post_quantum_active_at(height) =>
            {
                return Err(TransactionError::InvalidRecipient(index));
            }
            OutputOwnership::PqOnly | OutputOwnership::Hybrid => {
                let condition = PqOutputCondition::decode(&output.recipient)
                    .map_err(|_| TransactionError::InvalidRecipient(index))?;
                if condition.authorization_suite().required_components
                    & crate::post_quantum::AUTHORIZATION_COMPONENT_SLH_DSA_SHA2_128S
                    != 0
                    && !params.post_quantum_slh_dsa_active_at(height)
                {
                    return Err(TransactionError::PostQuantumNotActive);
                }
                if condition.verification_cost() > params.max_post_quantum_inputs_at(height) {
                    return Err(TransactionError::PostQuantumInputLimit);
                }
            }
        }
        total = total
            .checked_add(output.value)
            .ok_or(TransactionError::AmountOverflow)?;
        if total > params.max_money {
            return Err(TransactionError::AmountExceedsMaximum);
        }
    }
    Ok(total)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionError {
    InvalidFounderMigration,
    FounderMigrationRequired,
    NoInputs,
    NoOutputs,
    TooManyInputs,
    TooManyOutputs,
    TransactionTooLarge,
    UnexpectedCoinbase,
    MissingCoinbase,
    CoinbaseInputInRegularTransaction,
    CoinbaseDataTooLarge,
    GenesisCreatesValue,
    ZeroValueOutput(usize),
    InvalidRecipient(usize),
    PostQuantumOutputRequired(usize),
    MissingUtxo(OutPoint),
    AlreadySpent(OutPoint),
    DuplicateInput(OutPoint),
    DuplicateTransactionId(Hash256),
    OutPointCollision(OutPoint),
    ImmatureCoinbase {
        outpoint: OutPoint,
        mature_height: u64,
        spend_height: u64,
    },
    AmountOverflow,
    AmountUnderflow,
    AmountExceedsMaximum,
    HeightOverflow,
    OutputsExceedInputs {
        inputs: Amount,
        outputs: Amount,
    },
    MalformedUnlockingData(usize),
    PublicKeyHashMismatch(usize),
    InvalidSigningPreimage,
    InvalidSignature(usize),
    ReceiptVerificationDivergence(usize),
    PostQuantumNotActive,
    PostQuantumInputRequired(usize),
    PostQuantumInputLimit,
    PostQuantumBlockInputLimit,
    GroupNotActive,
    GroupBlockResourceLimit,
    ExcessiveCoinbase {
        allowed: Amount,
        actual: Amount,
    },
    /// An activated terminal coinbase must commit exactly to the contextual
    /// block height, making its transaction identifier height-distinct.
    InvalidTerminalCoinbaseHeight,
    /// Empty-output coinbases are permitted only when both subsidy and fees
    /// are zero; a miner may still use a normal coinbase to claim less than a
    /// positive available reward.
    EmptyCoinbaseHasAvailableReward(Amount),
    /// OMEGA: consensus-authenticated state commitment is missing from the
    /// coinbase input when state commitments are active at this height.
    MissingParentStateCommitment,
    /// OMEGA: the parent-state commitment in the coinbase does not match the
    /// independently computed parent state.
    InvalidParentStateCommitment,
    #[cfg(feature = "witness")]
    InsufficientWitness(MembershipKey),
}

impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFounderMigration => {
                f.write_str("invalid one-time founder hybrid migration")
            }
            Self::FounderMigrationRequired => {
                f.write_str("height 100 requires the owner-signed founder hybrid migration")
            }
            Self::NoInputs => f.write_str("transaction has no inputs"),
            Self::NoOutputs => f.write_str("transaction has no outputs"),
            Self::TooManyInputs => f.write_str("transaction has too many inputs"),
            Self::TooManyOutputs => f.write_str("transaction has too many outputs"),
            Self::TransactionTooLarge => f.write_str("transaction exceeds the byte limit"),
            Self::UnexpectedCoinbase => f.write_str("coinbase is not valid in this position"),
            Self::MissingCoinbase => f.write_str("block is missing its first coinbase transaction"),
            Self::CoinbaseInputInRegularTransaction => {
                f.write_str("regular transaction contains a coinbase input")
            }
            Self::CoinbaseDataTooLarge => f.write_str("coinbase data exceeds 100 bytes"),
            Self::GenesisCreatesValue => f.write_str("genesis coinbase creates value"),
            Self::ZeroValueOutput(index) => write!(f, "output {index} has zero value"),
            Self::InvalidRecipient(index) => {
                write!(
                    f,
                    "output {index} is not locked to a 20-byte public-key hash"
                )
            }
            Self::PostQuantumOutputRequired(index) => {
                write!(
                    f,
                    "output {index} must use a post-quantum ownership condition"
                )
            }
            Self::MissingUtxo(outpoint) => {
                write!(f, "referenced UTXO does not exist: {outpoint:?}")
            }
            Self::AlreadySpent(outpoint) => {
                write!(f, "referenced UTXO is already spent: {outpoint:?}")
            }
            Self::DuplicateInput(outpoint) => write!(f, "transaction repeats input: {outpoint:?}"),
            Self::DuplicateTransactionId(txid) => write!(f, "duplicate transaction id: {txid}"),
            Self::OutPointCollision(outpoint) => write!(f, "outpoint collision: {outpoint:?}"),
            Self::ImmatureCoinbase {
                mature_height,
                spend_height,
                ..
            } => write!(
                f,
                "coinbase matures at height {mature_height}, not spend height {spend_height}"
            ),
            Self::AmountOverflow => f.write_str("amount arithmetic overflow"),
            Self::AmountUnderflow => f.write_str("amount arithmetic underflow"),
            Self::AmountExceedsMaximum => f.write_str("amount exceeds configured maximum money"),
            Self::HeightOverflow => f.write_str("block height overflow"),
            Self::OutputsExceedInputs { inputs, outputs } => {
                write!(f, "outputs {outputs} exceed inputs {inputs}")
            }
            Self::MalformedUnlockingData(index) => {
                write!(f, "input {index} has malformed unlocking data")
            }
            Self::PublicKeyHashMismatch(index) => {
                write!(f, "input {index} public key does not own its UTXO")
            }
            Self::InvalidSigningPreimage => f.write_str("transaction signing preimage is invalid"),
            Self::InvalidSignature(index) => write!(f, "input {index} signature is invalid"),
            Self::ReceiptVerificationDivergence(index) => {
                write!(
                    f,
                    "local verification receipt comparison failed at input {index}"
                )
            }
            Self::PostQuantumNotActive => {
                f.write_str("post-quantum ownership is not active on this network at this height")
            }
            Self::PostQuantumInputRequired(index) => write!(
                f,
                "input {index} requires post-quantum authorization at the active mandatory-spending height"
            ),
            Self::PostQuantumInputLimit => {
                f.write_str("transaction exceeds the post-quantum verification limit")
            }
            Self::GroupNotActive => f.write_str("GROUP is inactive at this height"),
            Self::GroupBlockResourceLimit => f.write_str("block exceeds the GROUP state-work limit"),
            Self::PostQuantumBlockInputLimit => {
                f.write_str("block exceeds the post-quantum verification limit")
            }
            Self::ExcessiveCoinbase { allowed, actual } => {
                write!(f, "coinbase creates {actual}, above allowed {allowed}")
            }
            Self::InvalidTerminalCoinbaseHeight => {
                f.write_str("terminal coinbase height commitment is invalid")
            }
            Self::EmptyCoinbaseHasAvailableReward(available) => {
                write!(f, "empty coinbase leaves available reward {available}")
            }
            Self::MissingParentStateCommitment => {
                f.write_str("parent-state commitment missing from coinbase input")
            }
            Self::InvalidParentStateCommitment => {
                f.write_str("parent-state commitment does not match computed parent state")
            }
            #[cfg(feature = "witness")]
            Self::InsufficientWitness(key) => write!(f, "insufficient witness for {key:?}"),
        }
    }
}

impl std::error::Error for TransactionError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        HybridUnlockingData, KeyPair, PROTOCOL_VERSION, PqAlgorithm, PqKeyPair, PqOutputCondition,
        PqUnlockingData, TxInput,
        post_quantum::{
            PQ_UNLOCKING_DATA_LENGTH, pq_signature_verifications, reset_pq_signature_verifications,
        },
    };

    #[test]
    fn cold_state_tree_matches_incremental_roots_across_rebuild_batches() {
        let mut entries = BTreeMap::new();
        let mut spent = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let entry = UtxoEntry {
            output: TxOutput {
                value: Amount::from_base_units(1),
                recipient: vec![0x11; 20],
            },
            is_coinbase: false,
            block_height: 1,
        };
        let mut incremental = MembershipTree::new(Domain::LiveUtxo);
        let value = crate::authenticated_utxo::value_hash(&entry).unwrap();
        for index in 0_u32..4097 {
            let txid = double_sha256(&index.to_le_bytes());
            let point = OutPoint { txid, output_index: 0 };
            entries.insert(point.clone(), entry.clone());
            incremental
                .apply_delta(&[MembershipChange::Put(MembershipKey::live_utxo(&point), value)])
                .unwrap();
            if index % 97 == 0 {
                spent.insert(OutPoint { txid, output_index: 1 });
                seen.insert(txid);
            }
        }
        let spent_root = MembershipTree::from_keys(
            Domain::SpentOutPoint,
            spent.iter().map(MembershipKey::spent_outpoint),
        )
        .unwrap()
        .root_hash();
        let seen_root = MembershipTree::from_keys(
            Domain::SeenTransactionId,
            seen.iter().copied().map(MembershipKey::seen_transaction),
        )
        .unwrap()
        .root_hash();
        let state = UtxoSet::from_parts(entries, spent, seen, Amount::from_base_units(4097));
        assert_eq!(state.utxo_root(), incremental.root_hash());
        assert_eq!(state.spent_root(), spent_root);
        assert_eq!(state.seen_root(), seen_root);
    }

    fn signed_spend(
        params: &NetworkParams,
        key_pair: &KeyPair,
        previous_output: OutPoint,
        previous_entry: &UtxoEntry,
        value: Amount,
    ) -> Transaction {
        let mut transaction = Transaction {
            version: PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(previous_output),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value,
                recipient: previous_entry.output.recipient.clone(),
            }],
            lock_time: 0,
        };
        let digest = transaction
            .signing_digest(
                0,
                std::slice::from_ref(&previous_entry.output),
                params.magic,
            )
            .unwrap();
        transaction.inputs[0].unlocking_data = UnlockingData {
            signature: key_pair.sign_digest(digest).unwrap(),
            public_key: key_pair.public_key_bytes(),
        }
        .encode();
        transaction
    }

    #[test]
    fn phase17d_large_output_undo_matches_previous_algorithm() {
        // The optimization must preserve every logical journal field, including
        // pre-existing outputs, spent membership and seen IDs.
        let p = NetworkParams::post_quantum_devnet();
        let mut t = Transaction::coinbase(
            3,
            Amount::from_base_units(1024),
            vec![0x42; 20],
            b"17D undo",
        );
        t.outputs = vec![
            TxOutput {
                value: Amount::from_base_units(1),
                recipient: vec![0x42; 20]
            };
            1024
        ];
        let id = t.txid();
        let point = OutPoint {
            txid: id,
            output_index: 7,
        };
        let base = UtxoSet::from_parts(
            BTreeMap::from([(
                point.clone(),
                UtxoEntry {
                    output: t.outputs[7].clone(),
                    is_coinbase: true,
                    block_height: 1,
                },
            )]),
            BTreeSet::from([OutPoint {
                txid: id,
                output_index: 8,
            }]),
            BTreeSet::from([id]),
            Amount::from_base_units(17),
        );
        let b = Block::new(
            3,
            Hash256::ZERO,
            p.genesis_timestamp + 1800,
            p.pow_limit,
            vec![t],
        );
        let overlay = UtxoOverlay::new(&base);
        let actual = overlay.undo_for_block(&b);
        // Deliberately retain the old algorithm as an independent equality
        // regression, not as a timing assertion or production fallback.
        let mut entries = BTreeMap::new();
        let mut spent = BTreeMap::new();
        let mut seen = BTreeMap::new();
        for transaction in &b.transactions {
            seen.entry(transaction.txid())
                .or_insert_with(|| overlay.has_seen(&transaction.txid()).unwrap());
            for (index, output) in transaction.outputs.iter().enumerate() {
                if output.value == Amount::ZERO {
                    continue;
                }
                let outpoint = OutPoint {
                    txid: transaction.txid(),
                    output_index: index as u32,
                };
                entries
                    .entry(outpoint.clone())
                    .or_insert_with(|| overlay.entry(&outpoint).unwrap().cloned());
                spent
                    .entry(outpoint.clone())
                    .or_insert_with(|| overlay.is_spent(&outpoint).unwrap());
            }
        }
        let expected = UtxoUndo {
            entries: entries.into_iter().collect(),
            spent: spent.into_iter().collect(),
            seen: seen.into_iter().collect(),
            issued_subsidy: base.issued_subsidy,
        };
        assert_eq!(actual.entries, expected.entries);
        assert_eq!(actual.spent, expected.spent);
        assert_eq!(actual.seen, expected.seen);
        assert_eq!(actual.issued_subsidy, expected.issued_subsidy);
    }

    fn pq_signed_spend(
        params: &NetworkParams,
        key_pair: &PqKeyPair,
        previous_output: OutPoint,
        previous_entry: &UtxoEntry,
        recipient: Vec<u8>,
    ) -> Transaction {
        let mut transaction = Transaction {
            version: PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(previous_output),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: previous_entry.output.value,
                recipient,
            }],
            lock_time: 0,
        };
        let digest = transaction
            .signing_digest(
                0,
                std::slice::from_ref(&previous_entry.output),
                params.magic,
            )
            .unwrap();
        transaction.inputs[0].unlocking_data = PqUnlockingData {
            algorithm: crate::PqAlgorithm::MlDsa65,
            public_key: key_pair.public_key_bytes(),
            signature: key_pair
                .sign_transaction_digest(params.magic, 0, digest)
                .unwrap(),
        }
        .encode();
        transaction
    }

    fn hybrid_signed_spend(
        params: &NetworkParams,
        classical_key: &KeyPair,
        pq_key: &PqKeyPair,
        previous_output: OutPoint,
        previous_entry: &UtxoEntry,
        recipient: Vec<u8>,
    ) -> Transaction {
        let mut transaction = Transaction {
            version: PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(previous_output),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: previous_entry.output.value,
                recipient,
            }],
            lock_time: 0,
        };
        let digest = transaction
            .signing_digest(
                0,
                std::slice::from_ref(&previous_entry.output),
                params.magic,
            )
            .unwrap();
        transaction.inputs[0].unlocking_data = HybridUnlockingData {
            algorithm: PqAlgorithm::MlDsa65,
            classical_signature: classical_key.sign_digest(digest).unwrap(),
            classical_public_key: classical_key.public_key_bytes(),
            pq_public_key: pq_key.public_key_bytes(),
            pq_signature: pq_key
                .sign_transaction_digest(params.magic, 0, digest)
                .unwrap(),
        }
        .encode();
        transaction
    }

    #[test]
    fn pq_only_spend_is_bound_to_its_input_and_rejects_algorithm_substitution() {
        let params = NetworkParams::post_quantum_devnet();
        let key_pair = PqKeyPair::generate().unwrap();
        let condition = PqOutputCondition::pq_only(&key_pair);
        let source = OutPoint {
            txid: Hash256::from_bytes([0x51; 32]),
            output_index: 0,
        };
        let source_entry = UtxoEntry {
            output: TxOutput {
                value: Amount::from_base_units(12),
                recipient: condition.recipient(),
            },
            is_coinbase: false,
            block_height: 1,
        };
        let mut utxos = UtxoSet::new();
        utxos.entries.insert(source.clone(), source_entry.clone());
        let transaction = pq_signed_spend(
            &params,
            &key_pair,
            source.clone(),
            &source_entry,
            condition.recipient(),
        );
        assert_eq!(
            utxos.apply_transaction(&transaction, 1, &params).unwrap(),
            Amount::ZERO
        );

        let mut rejecting_utxos = UtxoSet::new();
        rejecting_utxos
            .entries
            .insert(source.clone(), source_entry.clone());
        let mut substituted = pq_signed_spend(
            &params,
            &key_pair,
            source,
            &source_entry,
            condition.recipient(),
        );
        substituted.inputs[0].unlocking_data[1] = 99;
        assert!(matches!(
            rejecting_utxos.apply_transaction(&substituted, 1, &params),
            Err(TransactionError::MalformedUnlockingData(0))
        ));
    }

    #[test]
    fn cross_suite_witnesses_and_versions_cannot_replace_the_committed_suites() {
        let params = NetworkParams::post_quantum_devnet();
        let classical_key = KeyPair::from_secret_bytes([0x31; 32]).unwrap();
        let pq_key = PqKeyPair::generate().unwrap();

        let pq_source = OutPoint {
            txid: Hash256::from_bytes([0x71; 32]),
            output_index: 0,
        };
        let pq_entry = UtxoEntry {
            output: TxOutput {
                value: Amount::from_base_units(20),
                recipient: PqOutputCondition::pq_only(&pq_key).recipient(),
            },
            is_coinbase: false,
            block_height: 1,
        };
        let valid_pq = pq_signed_spend(
            &params,
            &pq_key,
            pq_source.clone(),
            &pq_entry,
            pq_entry.output.recipient.clone(),
        );

        let hybrid_source = OutPoint {
            txid: Hash256::from_bytes([0x72; 32]),
            output_index: 0,
        };
        let hybrid_condition = PqOutputCondition::Hybrid {
            algorithm: PqAlgorithm::MlDsa65,
            public_key_commitment: pq_key.public_key_commitment(),
            classical_public_key_hash: *PublicKeyHash::from_compressed_public_key(
                &classical_key.public_key_bytes(),
            )
            .as_bytes(),
        };
        let hybrid_entry = UtxoEntry {
            output: TxOutput {
                value: Amount::from_base_units(20),
                recipient: hybrid_condition.recipient(),
            },
            is_coinbase: false,
            block_height: 1,
        };
        let valid_hybrid = hybrid_signed_spend(
            &params,
            &classical_key,
            &pq_key,
            hybrid_source.clone(),
            &hybrid_entry,
            pq_entry.output.recipient.clone(),
        );

        let apply = |source: &OutPoint, entry: &UtxoEntry, transaction: &Transaction| {
            let mut state = UtxoSet::new();
            state.entries.insert(source.clone(), entry.clone());
            state.apply_transaction(transaction, 1, &params)
        };
        assert!(apply(&pq_source, &pq_entry, &valid_pq).is_ok());
        assert!(apply(&hybrid_source, &hybrid_entry, &valid_hybrid).is_ok());

        // A witness shape is not an authorization fallback. Substituting a
        // complete hybrid witness into a PQ-only spend, or vice versa, fails
        // at the fixed ownership-specific decoder.
        let mut hybrid_into_pq = valid_pq.clone();
        hybrid_into_pq.inputs[0].unlocking_data = valid_hybrid.inputs[0].unlocking_data.clone();
        assert_eq!(
            apply(&pq_source, &pq_entry, &hybrid_into_pq),
            Err(TransactionError::MalformedUnlockingData(0))
        );
        let mut pq_into_hybrid = valid_hybrid.clone();
        pq_into_hybrid.inputs[0].unlocking_data = valid_pq.inputs[0].unlocking_data.clone();
        assert_eq!(
            apply(&hybrid_source, &hybrid_entry, &pq_into_hybrid),
            Err(TransactionError::MalformedUnlockingData(0))
        );

        for (source, entry, transaction, witness_version) in [
            (
                &pq_source,
                &pq_entry,
                &valid_pq,
                crate::post_quantum::PQ_UNLOCKING_DATA_VERSION,
            ),
            (
                &hybrid_source,
                &hybrid_entry,
                &valid_hybrid,
                crate::post_quantum::HYBRID_UNLOCKING_DATA_VERSION,
            ),
        ] {
            let mut unsupported_version = (*transaction).clone();
            unsupported_version.inputs[0].unlocking_data[0] = witness_version + 1;
            assert_eq!(
                apply(source, entry, &unsupported_version),
                Err(TransactionError::MalformedUnlockingData(0))
            );
        }
    }

    #[test]
    fn pq_recipient_is_rejected_on_ordinary_devnet_and_mainnet() {
        let classical_key = KeyPair::from_secret_bytes([9; 32]).unwrap();
        let pq_key = PqKeyPair::generate().unwrap();
        let mut incomplete_pq_activation = NetworkParams::post_quantum_devnet();
        incomplete_pq_activation.max_post_quantum_inputs = 0;
        // An activation height without capacity to validate the supported
        // ownership conditions must not accept a migration output. Otherwise
        // a future deployment could create funds that no valid transaction
        // can spend.
        for params in [
            NetworkParams::devnet(),
            NetworkParams::for_historical_mainnet_replay(),
            incomplete_pq_activation,
        ] {
            let source = OutPoint {
                txid: Hash256::from_bytes([0x52; 32]),
                output_index: 0,
            };
            let source_entry = UtxoEntry {
                output: TxOutput {
                    value: Amount::from_base_units(12),
                    recipient: PublicKeyHash::from_compressed_public_key(
                        &classical_key.public_key_bytes(),
                    )
                    .as_bytes()
                    .to_vec(),
                },
                is_coinbase: false,
                block_height: 0,
            };
            let mut utxos = UtxoSet::new();
            utxos.entries.insert(source.clone(), source_entry.clone());
            let mut transaction = signed_spend(
                &params,
                &classical_key,
                source,
                &source_entry,
                Amount::from_base_units(12),
            );
            transaction.outputs[0].recipient = PqOutputCondition::pq_only(&pq_key).recipient();
            let digest = transaction
                .signing_digest(0, std::slice::from_ref(&source_entry.output), params.magic)
                .unwrap();
            transaction.inputs[0].unlocking_data = UnlockingData {
                signature: classical_key.sign_digest(digest).unwrap(),
                public_key: classical_key.public_key_bytes(),
            }
            .encode();
            let before = utxos.clone();
            assert!(matches!(
                utxos.apply_transaction(&transaction, 1, &params),
                Err(TransactionError::InvalidRecipient(0))
            ));
            assert_eq!(utxos, before, "rejected PQ output mutated chainstate");
        }
    }

    #[test]
    fn pq_adversarial_witnesses_and_duplicate_inputs_fail_closed() {
        let params = NetworkParams::post_quantum_devnet();
        let key_pair = PqKeyPair::generate().unwrap();
        let condition = PqOutputCondition::pq_only(&key_pair);
        let source = OutPoint {
            txid: Hash256::from_bytes([0x63; 32]),
            output_index: 0,
        };
        let source_entry = UtxoEntry {
            output: TxOutput {
                value: Amount::from_base_units(12),
                recipient: condition.recipient(),
            },
            is_coinbase: false,
            block_height: 1,
        };
        let valid = pq_signed_spend(
            &params,
            &key_pair,
            source.clone(),
            &source_entry,
            condition.recipient(),
        );
        let apply = |transaction: &Transaction| {
            let mut state = UtxoSet::new();
            state.entries.insert(source.clone(), source_entry.clone());
            state.apply_transaction(transaction, 1, &params)
        };
        assert!(apply(&valid).is_ok());

        let mut invalid_signature = valid.clone();
        invalid_signature.inputs[0].unlocking_data[PQ_UNLOCKING_DATA_LENGTH - 1] ^= 1;
        reset_pq_signature_verifications();
        assert!(matches!(
            apply(&invalid_signature),
            Err(TransactionError::InvalidSignature(0))
        ));
        assert_eq!(pq_signature_verifications(), 1);
        let mut malformed_key = valid.clone();
        malformed_key.inputs[0].unlocking_data[2] ^= 1;
        reset_pq_signature_verifications();
        assert!(matches!(
            apply(&malformed_key),
            Err(TransactionError::PublicKeyHashMismatch(0))
        ));
        assert_eq!(pq_signature_verifications(), 0);
        for malformed in [
            valid.inputs[0].unlocking_data[..17].to_vec(),
            {
                let mut bytes = valid.inputs[0].unlocking_data.clone();
                bytes.push(0);
                bytes
            },
            {
                let mut bytes = valid.inputs[0].unlocking_data.clone();
                bytes[1] = 0xff;
                bytes
            },
        ] {
            let mut transaction = valid.clone();
            transaction.inputs[0].unlocking_data = malformed;
            reset_pq_signature_verifications();
            assert!(matches!(
                apply(&transaction),
                Err(TransactionError::MalformedUnlockingData(0))
            ));
            assert_eq!(pq_signature_verifications(), 0);
        }
        let mut wrong_transaction = valid.clone();
        wrong_transaction.outputs[0].value = Amount::from_base_units(11);
        assert!(matches!(
            apply(&wrong_transaction),
            Err(TransactionError::InvalidSignature(0))
        ));
        let mut duplicate = valid.clone();
        duplicate.inputs.push(duplicate.inputs[0].clone());
        assert!(matches!(
            apply(&duplicate),
            Err(TransactionError::DuplicateInput(_))
        ));

        let mut unknown_condition = source_entry.clone();
        unknown_condition.output.recipient[2] = 0xff;
        let mut state = UtxoSet::new();
        state.entries.insert(source, unknown_condition);
        assert!(matches!(
            state.apply_transaction(&valid, 1, &params),
            Err(TransactionError::InvalidRecipient(0))
        ));
    }

    #[test]
    fn pq_block_verification_budget_rejects_aggregate_pressure() {
        let params = NetworkParams::post_quantum_devnet();
        let mut utxos = UtxoSet::new();
        let mut transactions = vec![Transaction::coinbase(
            1,
            Amount::from_base_units(1),
            vec![0x42; 20],
            b"pq-budget",
        )];
        // Each transaction stays below the eight-input transaction cap. The
        // seventeenth aggregate ML-DSA input crosses the distinct per-block
        // cap and must fail before expensive verification of that transaction.
        for index in 0..=params.max_post_quantum_inputs_per_block {
            let key_pair = PqKeyPair::generate().unwrap();
            let condition = PqOutputCondition::pq_only(&key_pair);
            let source = OutPoint {
                txid: Hash256::from_bytes([index as u8; 32]),
                output_index: 0,
            };
            let entry = UtxoEntry {
                output: TxOutput {
                    value: Amount::from_base_units(2),
                    recipient: condition.recipient(),
                },
                is_coinbase: false,
                block_height: 0,
            };
            utxos.entries.insert(source.clone(), entry.clone());
            transactions.push(pq_signed_spend(
                &params,
                &key_pair,
                source,
                &entry,
                condition.recipient(),
            ));
        }
        let block = Block::new(1, Hash256::ZERO, 1, params.pow_limit, transactions);
        reset_pq_signature_verifications();
        assert!(matches!(
            utxos.compute_block_delta(&block, &params),
            Err(TransactionError::PostQuantumBlockInputLimit)
        ));
        assert_eq!(
            pq_signature_verifications(),
            0,
            "the aggregate budget must reject before any ML-DSA provider call"
        );
    }

    #[test]
    fn hybrid_authorization_cost_cannot_bypass_the_block_budget() {
        let params = NetworkParams::post_quantum_devnet();
        let mut utxos = UtxoSet::new();
        let mut transactions = vec![Transaction::coinbase(
            1,
            Amount::from_base_units(1),
            vec![0x42; 20],
            b"pq-hybrid-budget",
        )];
        // Each hybrid input has exactly two mandatory signature checks. Nine
        // independent inputs therefore exceed the sixteen-unit block bound;
        // counting only ML-DSA inputs here would incorrectly accept it.
        for index in 0..9_u8 {
            let classical_key = KeyPair::from_secret_bytes([index + 1; 32]).unwrap();
            let pq_key = PqKeyPair::generate().unwrap();
            let condition = PqOutputCondition::Hybrid {
                algorithm: PqAlgorithm::MlDsa65,
                public_key_commitment: pq_key.public_key_commitment(),
                classical_public_key_hash: *PublicKeyHash::from_compressed_public_key(
                    &classical_key.public_key_bytes(),
                )
                .as_bytes(),
            };
            let source = OutPoint {
                txid: Hash256::from_bytes([0x80 + index; 32]),
                output_index: 0,
            };
            let entry = UtxoEntry {
                output: TxOutput {
                    value: Amount::from_base_units(2),
                    recipient: condition.recipient(),
                },
                is_coinbase: false,
                block_height: 0,
            };
            utxos.entries.insert(source.clone(), entry.clone());
            transactions.push(hybrid_signed_spend(
                &params,
                &classical_key,
                &pq_key,
                source,
                &entry,
                condition.recipient(),
            ));
        }
        let block = Block::new(1, Hash256::ZERO, 1, params.pow_limit, transactions);
        assert!(matches!(
            utxos.compute_block_delta(&block, &params),
            Err(TransactionError::PostQuantumBlockInputLimit)
        ));
    }

    #[test]
    fn failed_block_rolls_back_chained_in_block_spends() {
        let params = NetworkParams::devnet();
        let key_pair = KeyPair::from_secret_bytes([7; 32]).unwrap();
        let source = OutPoint {
            txid: Hash256::from_bytes([9; 32]),
            output_index: 0,
        };
        let source_entry = UtxoEntry {
            output: TxOutput {
                value: Amount::from_base_units(12),
                recipient: PublicKeyHash::from_compressed_public_key(&key_pair.public_key_bytes())
                    .as_bytes()
                    .to_vec(),
            },
            is_coinbase: false,
            block_height: 0,
        };
        let mut utxos = UtxoSet::new();
        utxos.entries.insert(source.clone(), source_entry.clone());
        utxos.seen_transaction_ids.insert(source.txid);

        let first = signed_spend(
            &params,
            &key_pair,
            source.clone(),
            &source_entry,
            Amount::from_base_units(10),
        );
        let first_outpoint = OutPoint {
            txid: first.txid(),
            output_index: 0,
        };
        let first_entry = UtxoEntry {
            output: first.outputs[0].clone(),
            is_coinbase: false,
            block_height: 1,
        };
        let second = signed_spend(
            &params,
            &key_pair,
            first_outpoint.clone(),
            &first_entry,
            Amount::from_base_units(8),
        );
        let excessive_reward = params
            .initial_subsidy
            .checked_add(Amount::from_base_units(5))
            .unwrap();
        let block = Block::new(
            1,
            Hash256::ZERO,
            1,
            params.pow_limit,
            vec![
                Transaction::coinbase(1, excessive_reward, vec![1; 20], b"rollback"),
                first,
                second,
            ],
        );
        let before = utxos.clone();

        assert!(matches!(
            utxos.apply_block(&block, &params),
            Err(TransactionError::ExcessiveCoinbase { .. })
        ));
        assert_eq!(utxos, before);
        assert_eq!(
            utxos.status(&source),
            OutPointStatus::Unspent(&source_entry)
        );
        assert_eq!(utxos.status(&first_outpoint), OutPointStatus::Nonexistent);
    }

    #[test]
    fn reorganization_overlay_replaces_existing_entry_metadata() {
        let outpoint = OutPoint {
            txid: Hash256::from_bytes([3; 32]),
            output_index: 0,
        };
        let output = TxOutput {
            value: Amount::from_base_units(7),
            recipient: vec![1; 20],
        };
        let old = UtxoEntry {
            output: output.clone(),
            is_coinbase: false,
            block_height: 4,
        };
        let new = UtxoEntry {
            output,
            is_coinbase: false,
            block_height: 5,
        };
        let mut base = UtxoSet::new();
        base.entries.insert(outpoint.clone(), old);

        // A reorganization can restore an outpoint and re-create it at a
        // different height. The overlay must emit an explicit replacement, not
        // silently keep the base entry.
        let mut overlay = UtxoOverlay::new(&base);
        overlay.apply_undo(&UtxoUndo::from_parts(
            vec![(outpoint.clone(), Some(new.clone()))],
            vec![(outpoint.clone(), false)],
            Vec::new(),
            base.issued_subsidy,
        ));
        let delta = overlay.into_delta();
        assert_eq!(delta.removed_outpoints(), std::slice::from_ref(&outpoint));
        assert_eq!(
            delta.inserted_entries(),
            std::slice::from_ref(&(outpoint.clone(), new.clone()))
        );

        let mut committed = base.clone();
        committed.commit_delta(delta);
        let mut expected = base.clone();
        expected.entries.insert(outpoint, new);
        assert_eq!(committed, expected);
    }
}

#[cfg(test)]
#[path = "../tests/support/apex_parallel.rs"]
mod apex_parallel;
