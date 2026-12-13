use std::collections::{BTreeSet, VecDeque};

use crate::{
    Address, Amount, Block, ConsensusError, Hash256, NetworkParams, PublicKeyHash, Transaction,
    TransactionError, TxOutput, UtxoSet, block_subsidy,
    consensus::{
        WorkScore, has_more_work, target_work_score, try_next_work_required,
        validate_block_structure, validate_genesis_identity, validate_successor_with_history,
    },
    utxo::{UtxoDelta, UtxoOverlay, UtxoUndo},
};

const GENESIS_RECIPIENT: &[u8] = b"UNSPENDABLE-GENESIS";
const DEV_MINER_PUBLIC_KEY_HASH: PublicKeyHash = PublicKeyHash::from_bytes([0x42; 20]);
/// Recent active blocks retain enough reversible state for common shallow
/// reorganizations.  It is intentionally bounded and never persisted; a deep
/// reorganization, or a journal unavailable after a future storage change,
/// keeps the proven full-replay path.
pub(crate) const MAX_INCREMENTAL_REORG_DEPTH: usize = 64;

#[derive(Clone, Debug)]
pub struct Blockchain {
    params: NetworkParams,
    blocks: Vec<Block>,
    utxos: UtxoSet,
    // This is derived exclusively from `blocks`.  Keeping it beside the active
    // state makes ordinary extension independent of total chain height.
    cumulative_work: WorkScore,
    /// Cumulative work through each active height, derived from `blocks`.
    ///
    /// A deep-fork admission needs the active chain's work at an arbitrary
    /// ancestor height to decide whether a header-valid candidate can yet win.
    /// Summing that suffix per candidate would make one peer block cost work
    /// proportional to chain height, so the prefix is maintained incrementally
    /// beside the chain it describes. It is never persisted; restart rebuilds
    /// it from the same authoritative blocks that rebuild the chain.
    cumulative_work_by_height: Vec<WorkScore>,
    reorg_journal: VecDeque<(Hash256, UtxoUndo)>,
    pending_transactions: Vec<Transaction>,
}

impl Blockchain {
    pub fn new(params: NetworkParams) -> Self {
        let genesis = deterministic_genesis(&params);
        let (utxos, _) = UtxoSet::new()
            .transitioned_for_block(&genesis, &params)
            .expect("deterministic genesis must produce a valid UTXO state");
        let cumulative_work = target_work_score(genesis.header.target);
        Self {
            params,
            cumulative_work,
            cumulative_work_by_height: vec![cumulative_work],
            blocks: vec![genesis],
            utxos,
            reorg_journal: VecDeque::new(),
            pending_transactions: Vec::new(),
        }
    }

    pub fn validated_from_blocks(
        params: NetworkParams,
        blocks: Vec<Block>,
    ) -> Result<Self, ConsensusError> {
        let first = blocks.first().ok_or(ConsensusError::GenesisMismatch)?;
        let expected_genesis = deterministic_genesis(&params);
        validate_genesis_identity(first, expected_genesis.hash())?;
        validate_block_structure(first, &params)?;
        let (mut utxos, _) = UtxoSet::new().transitioned_for_block(first, &params)?;
        let mut cumulative_work = target_work_score(first.header.target);
        let mut cumulative_work_by_height = vec![cumulative_work];
        let mut reorg_journal = VecDeque::new();
        for index in 1..blocks.len() {
            validate_successor_with_history(&blocks[index], &blocks[..index], &params)?;
            let (delta, undo, _) = utxos.compute_block_transition(&blocks[index], &params)?;
            utxos.commit_delta(delta);
            reorg_journal.push_back((blocks[index].hash(), undo));
            while reorg_journal.len() > MAX_INCREMENTAL_REORG_DEPTH {
                reorg_journal.pop_front();
            }
            cumulative_work = cumulative_work
                .checked_add(target_work_score(blocks[index].header.target))
                .expect("u320 work score cannot overflow for an in-memory block vector");
            cumulative_work_by_height.push(cumulative_work);
        }
        Ok(Self {
            params,
            blocks,
            utxos,
            cumulative_work,
            cumulative_work_by_height,
            reorg_journal,
            pending_transactions: Vec::new(),
        })
    }

    pub fn params(&self) -> &NetworkParams {
        &self.params
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn height(&self) -> u64 {
        self.blocks
            .last()
            .expect("chain always has genesis")
            .header
            .height
    }

    pub fn tip(&self) -> &Block {
        self.blocks.last().expect("chain always has genesis")
    }

    pub fn genesis_hash(&self) -> Hash256 {
        self.blocks[0].hash()
    }

    /// Height of the highest block shared by `self` and `other`.
    ///
    /// Both chains are validated in-memory chains, so they always share the
    /// deterministic genesis block and the walk terminates. A block commits to
    /// its parent hash, so a match at one height proves every lower block is
    /// shared. Comparing two chains therefore costs one recomputed header hash
    /// per divergent height: an ordinary tip extension costs one comparison.
    pub(crate) fn common_ancestor_height(&self, other: &Self) -> u64 {
        let mut height = self.height().min(other.height());
        loop {
            if self.blocks[height as usize].hash() == other.blocks[height as usize].hash() {
                return height;
            }
            if height == 0 {
                // Unreachable for two validated chains: both start from the
                // deterministic genesis block.
                return 0;
            }
            height -= 1;
        }
    }

    pub fn cumulative_work(&self) -> crate::consensus::WorkScore {
        self.cumulative_work
    }

    /// Cumulative active-chain work through `height`, or `None` when the height
    /// is not on the active chain. This is an `O(1)` lookup over derived state;
    /// it performs no hashing, signature verification or chainstate work.
    pub(crate) fn cumulative_work_at(&self, height: u64) -> Option<crate::consensus::WorkScore> {
        usize::try_from(height)
            .ok()
            .and_then(|height| self.cumulative_work_by_height.get(height).copied())
    }

    pub fn utxos(&self) -> &UtxoSet {
        &self.utxos
    }

    pub fn pending_transactions(&self) -> &[Transaction] {
        &self.pending_transactions
    }

    pub fn validate(&self) -> Result<(), ConsensusError> {
        let expected_genesis = deterministic_genesis(&self.params);
        validate_genesis_identity(&self.blocks[0], expected_genesis.hash())?;
        validate_block_structure(&self.blocks[0], &self.params)?;
        let (mut rebuilt, _) =
            UtxoSet::new().transitioned_for_block(&self.blocks[0], &self.params)?;
        for index in 1..self.blocks.len() {
            validate_successor_with_history(
                &self.blocks[index],
                &self.blocks[..index],
                &self.params,
            )?;
            rebuilt = rebuilt
                .transitioned_for_block(&self.blocks[index], &self.params)?
                .0;
        }
        if rebuilt != self.utxos {
            return Err(ConsensusError::UtxoStateMismatch);
        }
        if crate::consensus::chain_work_score(&self.blocks) != self.cumulative_work {
            return Err(ConsensusError::UtxoStateMismatch);
        }
        if self.cumulative_work_by_height.len() != self.blocks.len()
            || self.cumulative_work_by_height.last().copied() != Some(self.cumulative_work)
        {
            return Err(ConsensusError::UtxoStateMismatch);
        }
        Ok(())
    }

    pub fn add_block(&mut self, block: Block) -> Result<(), ConsensusError> {
        validate_successor_with_history(&block, &self.blocks, &self.params)?;
        // Both validation lanes use private overlays from this chain's
        // parent. Only the canonical result can reach the writer below.
        let (delta, undo, _) = self.utxos.compute_block_transition(&block, &self.params)?;
        self.utxos.commit_delta(delta);
        let next_work = self
            .cumulative_work
            .checked_add(target_work_score(block.header.target))
            .expect("u320 work score cannot overflow for an in-memory block vector");
        let mined_transaction_ids: BTreeSet<Hash256> = block
            .transactions
            .iter()
            .skip(1)
            .map(Transaction::txid)
            .collect();
        self.blocks.push(block);
        self.push_undo(self.tip().hash(), undo);
        self.cumulative_work = next_work;
        self.cumulative_work_by_height.push(next_work);
        self.pending_transactions
            .retain(|transaction| !mined_transaction_ids.contains(&transaction.txid()));
        Ok(())
    }

    /// Publishes an already-validated active-chain extension.
    ///
    /// The caller validated `extension` against a snapshot of this chain, so
    /// `extension[0]` directly extends the current tip and every later block
    /// extends its predecessor.  `delta` is the block-scoped chainstate
    /// transition that same validation computed for the whole suffix, and
    /// `cumulative_work` is the resulting total work.  Applying the delta
    /// consumes exactly the confirmed outpoints the suffix spends and inserts
    /// exactly the outputs it creates; it never rewrites an unrelated entry.
    ///
    /// This is the single mutation that publishes an extension, so the chain
    /// gains the blocks, their chainstate effects, and their cumulative work
    /// together, exactly as [`Blockchain::add_block`] does one block at a time.
    pub(crate) fn commit_extension(
        &mut self,
        extension: Vec<Block>,
        delta: UtxoDelta,
        cumulative_work: WorkScore,
        undos: Vec<UtxoUndo>,
    ) {
        if extension.is_empty() {
            debug_assert!(delta.is_empty(), "an empty extension carries no delta");
            return;
        }
        debug_assert_eq!(
            extension[0].header.previous_block_hash,
            self.tip().hash(),
            "an extension must connect to the active tip"
        );
        let mined_transaction_ids: BTreeSet<Hash256> = extension
            .iter()
            .flat_map(|block| block.transactions.iter().skip(1))
            .map(Transaction::txid)
            .collect();
        debug_assert_eq!(extension.len(), undos.len());
        self.utxos.commit_delta(delta);
        let mut running_work = self.cumulative_work;
        for block in &extension {
            running_work = running_work
                .checked_add(target_work_score(block.header.target))
                .expect("u320 work score cannot overflow for an in-memory block vector");
            self.cumulative_work_by_height.push(running_work);
        }
        debug_assert_eq!(running_work, cumulative_work);
        self.blocks.extend(extension);
        self.cumulative_work = cumulative_work;
        let first_undo_height = self.blocks.len().saturating_sub(undos.len());
        let hashes: Vec<Hash256> = self.blocks[first_undo_height..]
            .iter()
            .map(Block::hash)
            .collect();
        for (hash, undo) in hashes.into_iter().zip(undos) {
            self.push_undo(hash, undo);
        }
        self.pending_transactions
            .retain(|transaction| !mined_transaction_ids.contains(&transaction.txid()));
    }

    fn push_undo(&mut self, hash: Hash256, undo: UtxoUndo) {
        self.reorg_journal.push_back((hash, undo));
        while self.reorg_journal.len() > MAX_INCREMENTAL_REORG_DEPTH {
            self.reorg_journal.pop_front();
        }
    }

    /// Returns newest-first undo entries for an active suffix, if that suffix
    /// is wholly covered by the bounded journal.
    pub(crate) fn undos_to_ancestor(&self, ancestor_height: u64) -> Option<Vec<&UtxoUndo>> {
        let detach = usize::try_from(self.height().checked_sub(ancestor_height)?).ok()?;
        if detach > self.reorg_journal.len() {
            return None;
        }
        let mut undos = Vec::with_capacity(detach);
        for (offset, (hash, undo)) in self.reorg_journal.iter().rev().take(detach).enumerate() {
            let block_index = self.blocks.len().checked_sub(offset + 1)?;
            if self.blocks.get(block_index).map(Block::hash) != Some(*hash) {
                return None;
            }
            undos.push(undo);
        }
        Some(undos)
    }

    /// Test-only identity view of the bounded journal. It proves that a failed
    /// persistence attempt cannot change which active blocks an undo record
    /// belongs to, without exposing journal internals to production callers.
    #[cfg(test)]
    pub(crate) fn reorg_journal_hashes(&self) -> Vec<Hash256> {
        self.reorg_journal.iter().map(|(hash, _)| *hash).collect()
    }

    /// Bounded undo-journal view for persistent chainstate checkpoints.
    pub(crate) fn journal(&self) -> &VecDeque<(Hash256, UtxoUndo)> {
        &self.reorg_journal
    }

    /// Reconstructs the active chain from a locally authenticated checkpoint at
    /// `checkpoint_height` plus a fully validated replay of the remaining
    /// active suffix.
    ///
    /// `blocks` is the complete active chain (already decoded from the
    /// authoritative block table); the checkpoint supplies the chainstate,
    /// cumulative work and bounded journal at that height. Every block after
    /// the checkpoint is validated exactly as
    /// [`Blockchain::validated_from_blocks`] validates it — the same
    /// `validate_successor_with_history` and `compute_block_transition` calls —
    /// so consensus semantics cannot diverge between the checkpoint path and
    /// full replay. Only the UTXO application and transaction signature
    /// verification of blocks up to `checkpoint_height` are skipped, and those
    /// are supplied by the checkpoint instead.
    pub(crate) fn resume_from_checkpoint(
        params: NetworkParams,
        blocks: Vec<Block>,
        checkpoint_height: u64,
        utxos: UtxoSet,
        cumulative_work: WorkScore,
        reorg_journal: VecDeque<(Hash256, UtxoUndo)>,
    ) -> Result<Self, ConsensusError> {
        let first = blocks.first().ok_or(ConsensusError::GenesisMismatch)?;
        let expected_genesis = deterministic_genesis(&params);
        validate_genesis_identity(first, expected_genesis.hash())?;
        validate_block_structure(first, &params)?;
        let start = usize::try_from(checkpoint_height)
            .ok()
            .and_then(|height| height.checked_add(1))
            .ok_or(ConsensusError::HeightOverflow)?;
        if start > blocks.len() {
            return Err(ConsensusError::InvalidHeight {
                expected: checkpoint_height.saturating_add(1),
                actual: blocks.len() as u64,
            });
        }
        // The checkpoint supplies cumulative work only at its own height. The
        // deep-fork preflight needs work at arbitrary active heights, so rebuild
        // the O(1) prefix from the authoritative headers and prove it agrees
        // with the authenticated checkpoint claim. This reads headers only; it
        // does not re-run UTXO transitions or signatures.
        let mut cumulative_work_by_height = Vec::with_capacity(blocks.len());
        let mut prefix_work = WorkScore::ZERO;
        for block in &blocks[..start] {
            prefix_work = prefix_work
                .checked_add(target_work_score(block.header.target))
                .expect("u320 work score cannot overflow for an in-memory block vector");
            cumulative_work_by_height.push(prefix_work);
        }
        if prefix_work != cumulative_work {
            return Err(ConsensusError::UtxoStateMismatch);
        }
        let mut chain = Self {
            params,
            blocks,
            utxos,
            cumulative_work,
            cumulative_work_by_height,
            reorg_journal,
            pending_transactions: Vec::new(),
        };
        for index in start..chain.blocks.len() {
            let block = &chain.blocks[index];
            validate_successor_with_history(block, &chain.blocks[..index], &chain.params)?;
            let (delta, undo, _) = chain.utxos.compute_block_transition(block, &chain.params)?;
            chain.utxos.commit_delta(delta);
            let hash = block.hash();
            let work = target_work_score(block.header.target);
            chain.reorg_journal.push_back((hash, undo));
            while chain.reorg_journal.len() > MAX_INCREMENTAL_REORG_DEPTH {
                chain.reorg_journal.pop_front();
            }
            chain.cumulative_work = chain
                .cumulative_work
                .checked_add(work)
                .expect("u320 work score cannot overflow for an in-memory block vector");
            chain.cumulative_work_by_height.push(chain.cumulative_work);
        }
        Ok(chain)
    }

    pub(crate) fn commit_reorganization(
        &mut self,
        ancestor_height: u64,
        suffix: Vec<Block>,
        delta: UtxoDelta,
        cumulative_work: WorkScore,
        undos: Vec<UtxoUndo>,
    ) {
        debug_assert_eq!(suffix.len(), undos.len());
        self.blocks.truncate(ancestor_height as usize + 1);
        self.cumulative_work_by_height
            .truncate(ancestor_height as usize + 1);
        // The journal holds at most `MAX_INCREMENTAL_REORG_DEPTH` entries and
        // every entry names one of the most recent active blocks, so only that
        // bounded tail can still be active after the truncation. Rehashing the
        // whole (possibly million-block) prefix on every reorganization would
        // make a remote-triggered shallow reorg cost O(chain height); proving
        // membership against the retained tail costs O(MAX_INCREMENTAL_REORG_DEPTH).
        let retained_from = self
            .blocks
            .len()
            .saturating_sub(MAX_INCREMENTAL_REORG_DEPTH);
        let active_tail: BTreeSet<Hash256> = self.blocks[retained_from..]
            .iter()
            .map(Block::hash)
            .collect();
        self.reorg_journal
            .retain(|(hash, _)| active_tail.contains(hash));
        self.utxos.commit_delta(delta);
        let mut running_work = self
            .cumulative_work_by_height
            .last()
            .copied()
            .expect("every active chain has genesis work");
        for block in &suffix {
            running_work = running_work
                .checked_add(target_work_score(block.header.target))
                .expect("u320 work score cannot overflow for an in-memory block vector");
            self.cumulative_work_by_height.push(running_work);
        }
        debug_assert_eq!(running_work, cumulative_work);
        self.blocks.extend(suffix);
        self.cumulative_work = cumulative_work;
        let first_undo_height = self.blocks.len().saturating_sub(undos.len());
        let hashes: Vec<Hash256> = self.blocks[first_undo_height..]
            .iter()
            .map(Block::hash)
            .collect();
        for (hash, undo) in hashes.into_iter().zip(undos) {
            self.push_undo(hash, undo);
        }
    }

    pub fn mine_next_block(&mut self) -> Result<&Block, Box<dyn std::error::Error>> {
        self.mine_pending_to(DEV_MINER_PUBLIC_KEY_HASH)
    }

    pub fn mine_to(
        &mut self,
        recipient: PublicKeyHash,
    ) -> Result<&Block, Box<dyn std::error::Error>> {
        self.mine_pending_to(recipient)
    }

    pub fn submit_transaction(
        &mut self,
        transaction: Transaction,
    ) -> Result<Hash256, TransactionError> {
        let height = self
            .height()
            .checked_add(1)
            .ok_or(TransactionError::HeightOverflow)?;
        // Validate against a borrowed overlay, not a clone of the whole
        // confirmed UTXO set: the set is neither copied nor mutated, and only
        // the transaction's own inputs and outputs are touched.
        let mut preview = UtxoOverlay::new(&self.utxos);
        for pending in &self.pending_transactions {
            preview.apply_transaction(pending, height, &self.params)?;
        }
        preview.apply_transaction(&transaction, height, &self.params)?;
        let transaction_id = transaction.txid();
        self.pending_transactions.push(transaction);
        Ok(transaction_id)
    }

    pub fn mine_pending_to(
        &mut self,
        recipient: PublicKeyHash,
    ) -> Result<&Block, Box<dyn std::error::Error>> {
        self.mine_transactions_to(recipient, self.pending_transactions.clone())
    }

    pub fn mine_transactions_to(
        &mut self,
        recipient: PublicKeyHash,
        transactions: Vec<Transaction>,
    ) -> Result<&Block, Box<dyn std::error::Error>> {
        let mut block = self.prepare_mining_block(recipient, transactions)?;
        block
            .mine()
            .map_err(|error| format!("mining failed: {error:?}"))?;
        self.add_block(block)?;
        Ok(self.tip())
    }

    /// Builds a fully contextualized candidate without doing proof-of-work or
    /// mutating the chain. Callers may search the candidate off the chain-state
    /// synchronization path, then validate it again before accepting it.
    pub fn prepare_mining_block(
        &self,
        recipient: PublicKeyHash,
        transactions: Vec<Transaction>,
    ) -> Result<Block, Box<dyn std::error::Error>> {
        self.prepare_mining_block_for_recipient(recipient.as_bytes().to_vec(), transactions)
    }

    /// Builds a candidate to a verified recipient commitment. Legacy callers
    /// retain the HASH160 wrapper above; an activated PQ miner
    /// can use a PQ-only recipient without creating an invalid reward output.
    pub fn prepare_mining_block_for_recipient(
        &self,
        recipient: Vec<u8>,
        transactions: Vec<Transaction>,
    ) -> Result<Block, Box<dyn std::error::Error>> {
        let block = self.build_mining_candidate(recipient, transactions)?;
        if let Some(migration) = &self.params.founder_migration {
            migration.validate_block(&block)?;
        }
        Ok(block)
    }

    /// Empty reward encoding for internal resource sizing only. This is not a
    /// mining template and must never be exposed to a proof-of-work caller.
    pub(crate) fn prepare_mining_sizing_block(
        &self,
        recipient: Vec<u8>,
    ) -> Result<Block, Box<dyn std::error::Error>> {
        self.build_mining_candidate(recipient, Vec::new())
    }

    fn build_mining_candidate(
        &self,
        recipient: Vec<u8>,
        transactions: Vec<Transaction>,
    ) -> Result<Block, Box<dyn std::error::Error>> {
        let height = self
            .height()
            .checked_add(1)
            .ok_or("block height exhausted")?;
        // The candidate is built against a borrowed overlay, so constructing a
        // mining template costs what the template's transactions touch rather
        // than the size of the confirmed UTXO set.
        let mut preview = UtxoOverlay::new(&self.utxos);
        let mut fees = Amount::ZERO;
        let mut work = 0_usize;
        let has_group = self.params.group_active_at(height)
            && transactions.iter().any(crate::group::is_grouped);
        for transaction in &transactions {
            if has_group {
                let units = if crate::group::is_grouped(transaction) {
                    crate::group::Witness::decode(transaction)?.work()
                } else {
                    let mut units = 0;
                    for point in transaction.inputs.iter().filter_map(|input| input.previous_output.as_ref()) {
                        if let Some(condition) = preview.entry(point)?
                            .and_then(|entry| crate::PqOutputCondition::decode(&entry.output.recipient).ok())
                        {
                            units += condition.verification_cost();
                        }
                    }
                    units
                };
                work = work.checked_add(units).ok_or(crate::TransactionError::PostQuantumBlockInputLimit)?;
                if work > self.params.max_post_quantum_inputs_per_block_at(height) {
                    return Err(crate::TransactionError::PostQuantumBlockInputLimit.into());
                }
            }
            fees = fees
                .checked_add(preview.apply_transaction(transaction, height, &self.params)?)
                .ok_or("pending transaction fee overflow")?;
        }
        let remaining_subsidy = self
            .params
            .max_money
            .checked_sub(preview.issued_subsidy())
            .ok_or("issued subsidy exceeds maximum money")?;
        // Mining construction uses the same authoritative subsidy as validation.
        let subsidy = block_subsidy(&self.params, height).min(remaining_subsidy);
        let reward = subsidy
            .checked_add(fees)
            .ok_or("coinbase reward overflow")?;
        // Template construction must fail before proof-of-work when the
        // selected reward recipient violates the contextual State-C rule.
        // This is the same output validator used by block acceptance.
        if reward != Amount::ZERO {
            crate::utxo::validate_outputs(
                &[TxOutput {
                    value: reward,
                    recipient: recipient.clone(),
                }],
                &self.params,
                height,
            )?;
        }
        let mut coinbase = if reward == Amount::ZERO {
            if !self.params.terminal_zero_reward_coinbase_active_at(height) {
                // Do not expose a template that the active consensus rules
                // reject. Networks without a terminal-form activation keep
                // this path disabled.
                return Err("zero-subsidy mining requires at least one base unit of fees".into());
            }
            Transaction::terminal_coinbase(height)
        } else {
            Transaction::coinbase(
                height,
                reward,
                recipient,
                b"Gensye Chain DEVNET mined block",
            )
        };
        // OMEGA: when state commitments are active, the coinbase input commits
        // to the independently computed parent state. The commitment digest is
        // appended after the height prefix already present in the coinbase
        // input's unlocking data. Miners construct this from the current UTXO
        // state before proof-of-work, and validators independently recompute
        // it during block acceptance.
        if self.params.state_commitment_active_at(height) {
            let context = crate::authenticated_utxo::IndexContext {
                network: crate::hash::double_sha256(self.params.network_id.as_bytes()),
                consensus_profile: self.params.commitment_profile_for_child(height),
            };
            let commitment = self.utxos.parent_state_commitment(
                &context,
                self.tip().hash(),
                height.saturating_sub(1),
            );
            commitment.attach_to_coinbase(&mut coinbase)?;
        }
        let timestamp = if self
            .params
            .asert_recovery
            .is_some_and(|p| height >= p.activation_height)
        {
            let mtp = crate::consensus::median_time_past_for_next_block(&self.blocks, &self.params);
            let floor = crate::consensus::minimum_successor_timestamp(
                height,
                self.tip().header.timestamp,
                mtp,
                &self.params,
            )?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            if floor > now.saturating_add(self.params.max_future_time_drift_secs) {
                return Err("no timestamp satisfies consensus bounds; wait for the clock".into());
            }
            now.max(floor)
        } else {
            self.tip()
                .header
                .timestamp
                .checked_add(self.params.target_block_interval_secs)
                .ok_or("mining timestamp exhausted")?
        };
        let target = try_next_work_required(&self.blocks, &self.params)?;
        let block = Block::new(
            height,
            self.tip().hash(),
            timestamp,
            target,
            std::iter::once(coinbase).chain(transactions).collect(),
        );
        if has_group {
            crate::group::check_block_resources(&block, &self.params)?;
        }
        Ok(block)
    }

    pub fn replace_if_more_work(&mut self, candidate: Vec<Block>) -> Result<bool, ConsensusError> {
        if !has_more_work(&candidate, &self.blocks) {
            return Ok(false);
        }
        let replacement = Self::validated_from_blocks(self.params.clone(), candidate)?;
        self.blocks = replacement.blocks;
        self.utxos = replacement.utxos;
        self.cumulative_work = replacement.cumulative_work;
        self.cumulative_work_by_height = replacement.cumulative_work_by_height;
        self.reorg_journal = replacement.reorg_journal;
        self.pending_transactions.clear();
        Ok(true)
    }
}

pub fn deterministic_genesis(params: &NetworkParams) -> Block {
    let (value, recipient) = if params.genesis_allocation > Amount::ZERO {
        let address = Address::decode(
            params
                .genesis_founder_address
                .expect("genesis allocation requires a founder address"),
            params.address_prefix,
        )
        .expect("configured founder address must be valid for network");
        (
            params.genesis_allocation,
            address.public_key_hash().as_bytes().to_vec(),
        )
    } else {
        (Amount::ZERO, GENESIS_RECIPIENT.to_vec())
    };
    let coinbase = Transaction::coinbase(0, value, recipient, params.genesis_message.as_bytes());
    let mut genesis = Block::new(
        0,
        Hash256::ZERO,
        params.genesis_timestamp,
        params.pow_limit,
        vec![coinbase],
    );
    if let Some(nonce) = params.genesis_nonce {
        genesis.header.nonce = nonce;
        if !genesis.header.satisfies_pow() {
            genesis.mine().expect("genesis nonce space exhausted");
        }
    } else {
        genesis.mine().expect("genesis nonce space exhausted");
    }
    genesis
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_is_deterministic_and_valid() {
        let params = NetworkParams::devnet();
        let first = deterministic_genesis(&params);
        let second = deterministic_genesis(&params);
        assert_eq!(first, second);
        assert!(first.header.satisfies_pow());
        assert_eq!(first.transactions[0].outputs[0].value, Amount::ZERO);
        assert_eq!(first.header.nonce, 384);
        assert_eq!(
            first.hash().to_hex(),
            "000e97cfd8f91b1ea9f9410004191a262ab7c025d51c0370cec497c21f8fbb7b"
        );
        assert!(Blockchain::new(params).validate().is_ok());
    }

    #[test]
    fn mainnet_genesis_is_frozen() {
        let params = NetworkParams::mainnet_candidate();
        let genesis = deterministic_genesis(&params);
        assert_eq!(genesis.header.timestamp, 1_791_357_640);
        assert_eq!(
            params.genesis_message,
            "Gensye Chain — Genesis — 06 October 2026"
        );
        assert_eq!(
            params.genesis_founder_address,
            Some("GkpU85CT1yVECnGdQSdQtJnQzBBeZL7eiC")
        );
        assert_eq!(genesis.header.nonce, 407_553_766);
        assert_eq!(genesis.transactions.len(), 1);
        assert_eq!(genesis.transactions[0].outputs.len(), 1);
        assert_eq!(
            genesis.transactions[0].outputs[0].value.as_base_units(),
            12_000_000_000_000_000
        );
        assert_eq!(
            genesis.header.merkle_root.to_hex(),
            "e75ad055a27b60a8eac993c1e72edcca8dea2e99650af7a8f95aab1c4493861f"
        );
        assert_eq!(
            genesis.hash().to_hex(),
            "000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a"
        );
        assert!(genesis.header.satisfies_pow());
        assert!(Blockchain::new(params).validate().is_ok());
    }

    #[test]
    fn mines_and_links_multiple_blocks() {
        let mut chain = Blockchain::new(NetworkParams::devnet());
        chain.mine_next_block().unwrap();
        chain.mine_next_block().unwrap();
        assert_eq!(chain.height(), 2);
        assert_eq!(
            chain.blocks()[2].header.previous_block_hash,
            chain.blocks()[1].hash()
        );
        assert!(chain.validate().is_ok());
    }

    #[test]
    fn common_ancestor_height_is_exact_for_extensions_and_forks() {
        let params = NetworkParams::devnet();
        let miner = PublicKeyHash::from_bytes([0x31; 20]);
        let other = PublicKeyHash::from_bytes([0x32; 20]);
        let mut chain = Blockchain::new(params);
        for _ in 0..3 {
            chain.mine_to(miner).unwrap();
        }
        assert_eq!(
            chain.common_ancestor_height(&chain),
            3,
            "a chain matches itself at its tip"
        );

        let mut extended = chain.clone();
        extended.mine_to(miner).unwrap();
        assert_eq!(
            extended.common_ancestor_height(&chain),
            3,
            "an extension shares the whole prefix"
        );
        assert_eq!(chain.common_ancestor_height(&extended), 3);

        let mut sibling = chain.clone();
        sibling.mine_to(other).unwrap();
        assert_eq!(
            sibling.common_ancestor_height(&extended),
            3,
            "sibling branches diverge at the fork point"
        );

        let mut deep = chain.clone();
        deep.mine_to(other).unwrap();
        deep.mine_to(other).unwrap();
        assert_eq!(deep.common_ancestor_height(&extended), 3);
    }

    #[test]
    fn cached_work_matches_full_historical_calculation_after_each_extension() {
        let mut chain = Blockchain::new(NetworkParams::devnet());
        for _ in 0..4 {
            chain.mine_next_block().unwrap();
            assert_eq!(
                chain.cumulative_work(),
                crate::consensus::chain_work_score(chain.blocks())
            );
        }
    }

    #[test]
    fn rejects_invalid_previous_hash() {
        let mut chain = Blockchain::new(NetworkParams::devnet());
        let height = 1;
        let coinbase = Transaction::coinbase(
            height,
            block_subsidy(chain.params(), height),
            vec![1; 20],
            b"",
        );
        let mut block = Block::new(
            height,
            Hash256::from_bytes([7; 32]),
            chain.tip().header.timestamp + 1,
            chain.params().pow_limit,
            vec![coinbase],
        );
        block.mine().unwrap();
        assert_eq!(
            chain.add_block(block),
            Err(ConsensusError::InvalidPreviousBlockHash)
        );
    }

    #[test]
    fn rejects_invalid_pow() {
        let mut chain = Blockchain::new(NetworkParams::devnet());
        let height = 1;
        let coinbase = Transaction::coinbase(
            height,
            block_subsidy(chain.params(), height),
            vec![1; 20],
            b"",
        );
        let mut block = Block::new(
            height,
            chain.tip().hash(),
            chain.tip().header.timestamp + 1,
            chain.params().pow_limit,
            vec![coinbase],
        );
        while block.header.satisfies_pow() {
            block.header.nonce += 1;
        }
        assert_eq!(
            chain.add_block(block),
            Err(ConsensusError::InvalidProofOfWork)
        );
    }

    #[test]
    fn rejects_excessive_coinbase_reward() {
        let mut chain = Blockchain::new(NetworkParams::devnet());
        let height = 1;
        let excessive = Amount::from_base_units(chain.params().initial_subsidy.as_base_units() + 1);
        let coinbase = Transaction::coinbase(height, excessive, vec![1; 20], b"");
        let mut block = Block::new(
            height,
            chain.tip().hash(),
            chain.tip().header.timestamp + 1,
            chain.params().pow_limit,
            vec![coinbase],
        );
        block.mine().unwrap();
        assert!(matches!(
            chain.add_block(block),
            Err(ConsensusError::ExcessiveCoinbase { .. })
        ));
        assert_eq!(chain.height(), 0);
        assert!(chain.validate().is_ok());
    }

    #[test]
    fn replaces_only_with_valid_higher_work_chain() {
        let mut current = Blockchain::new(NetworkParams::devnet());
        let mut candidate = current.clone();
        candidate.mine_next_block().unwrap();
        assert!(
            current
                .replace_if_more_work(candidate.blocks.clone())
                .unwrap()
        );
        assert_eq!(current.height(), 1);
        assert!(
            !current
                .replace_if_more_work(vec![current.blocks[0].clone()])
                .unwrap()
        );
    }
}
