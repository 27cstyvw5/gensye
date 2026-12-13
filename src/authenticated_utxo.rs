//! Derived, exact live-UTXO authentication. Canonical chainstate remains authority.
//! No root in this module is committed by the current block-header encoding.
use std::{collections::BTreeSet, fmt, path::Path};

use crate::{
    Amount, Hash256, OutPoint, TxOutput,
    hash::double_sha256,
    membership::{
        Domain, MembershipChange, MembershipKey, MembershipProof, Node, ProofOutcome,
        empty_root_hash,
    },
    membership_store::{
        CollectReport, MembershipStore, MembershipStoreError, NODES_TABLE, PINS_TABLE, root_key,
    },
    utxo::{UtxoDelta, UtxoEntry, UtxoSet},
};
use redb::{ReadableTable, TableDefinition};

const VALUES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("janus_live_utxo_values_v1");
const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("janus_live_utxo_head_v1");
const HEAD: &[u8] = b"head";
pub const MAX_RECIPIENT_BYTES: usize = 4096;
const COMMITMENT_BYTES: usize = 137;
const MAX_RETAINED_ROOTS: usize = 1024;

fn db(error: impl std::error::Error) -> MembershipStoreError {
    MembershipStoreError::Database(error.to_string())
}
fn corrupt(reason: &'static str) -> MembershipStoreError {
    MembershipStoreError::Corrupt(reason)
}

/// Context digest inputs are supplied by the canonical node profile, never inferred
/// from this cache. `consensus_profile` should hash checkpoint_consensus_profile().
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexContext {
    pub network: Hash256,
    pub consensus_profile: Hash256,
}

/// Explicit versioned commitment prototype. It is NOT an activated header field.
/// Authenticity requires a separately trusted commitment (or a future, explicitly
/// activated consensus header rule). The current chain headers do not supply one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateCommitment {
    pub context: IndexContext,
    pub tip: Hash256,
    pub height: u64,
    pub utxo_root: Hash256,
}
impl StateCommitment {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend_from_slice(self.context.network.as_bytes());
        bytes.extend_from_slice(self.context.consensus_profile.as_bytes());
        bytes.extend_from_slice(self.tip.as_bytes());
        bytes.extend_from_slice(&self.height.to_be_bytes());
        bytes.extend_from_slice(self.utxo_root.as_bytes());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, MembershipStoreError> {
        if bytes.len() != COMMITMENT_BYTES || bytes[0] != 1 {
            return Err(corrupt("invalid live state commitment version/length"));
        }
        Ok(Self {
            context: IndexContext {
                network: hash_at(bytes, 1),
                consensus_profile: hash_at(bytes, 33),
            },
            tip: hash_at(bytes, 65),
            height: u64::from_be_bytes(bytes[97..105].try_into().map_err(|_| corrupt("height"))?),
            utxo_root: hash_at(bytes, 105),
        })
    }
    pub fn digest(&self) -> Hash256 {
        let mut bytes = b"gensye/janus-ii/state-commitment/v1".to_vec();
        bytes.extend_from_slice(&self.encode());
        double_sha256(&bytes)
    }
}
/// Pre-PoW commitment prototype for a POSSIBLE future header rule. The current
/// block hash is deliberately excluded: including it would be circular. This
/// commits only live UTXOs, not issued subsidy or spent/seen history. It is not
/// serialized into any existing block/header and has no consensus activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeaderUtxoCommitmentPrototype {
    pub context: IndexContext,
    pub parent_hash: Hash256,
    pub height: u64,
    pub utxo_root: Hash256,
}
impl HeaderUtxoCommitmentPrototype {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = b"gensye/janus-ii/proposed-header-live-utxo/v1".to_vec();
        bytes.push(1);
        bytes.extend_from_slice(self.context.network.as_bytes());
        bytes.extend_from_slice(self.context.consensus_profile.as_bytes());
        bytes.extend_from_slice(self.parent_hash.as_bytes());
        bytes.extend_from_slice(&self.height.to_be_bytes());
        bytes.extend_from_slice(self.utxo_root.as_bytes());
        bytes
    }
    pub fn digest(&self) -> Hash256 {
        double_sha256(&self.encode())
    }
}

fn hash_at(bytes: &[u8], offset: usize) -> Hash256 {
    let mut hash = [0; 32];
    hash.copy_from_slice(&bytes[offset..offset + 32]);
    Hash256::from_bytes(hash)
}

/// Canonical value binding: version || amount_u64_be || recipient_len_u32_be ||
/// exact recipient bytes || coinbase_boolean || creation_height_u64_be.
/// These are all UtxoEntry fields; maturity is derived from height/coinbase under
/// the commitment's consensus profile. No ownership classification is substituted
/// for the recipient payload.
pub fn encode_value(entry: &UtxoEntry) -> Result<Vec<u8>, MembershipStoreError> {
    if entry.output.recipient.len() > MAX_RECIPIENT_BYTES {
        return Err(corrupt("live UTXO recipient exceeds derived index bound"));
    }
    let mut bytes = vec![1];
    bytes.extend_from_slice(&entry.output.value.as_base_units().to_be_bytes());
    bytes.extend_from_slice(&(entry.output.recipient.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&entry.output.recipient);
    bytes.push(u8::from(entry.is_coinbase));
    bytes.extend_from_slice(&entry.block_height.to_be_bytes());
    Ok(bytes)
}
pub fn decode_value(bytes: &[u8]) -> Result<UtxoEntry, MembershipStoreError> {
    if bytes.len() < 22 || bytes.len() > 22 + MAX_RECIPIENT_BYTES || bytes[0] != 1 {
        return Err(corrupt("invalid live UTXO value version/length"));
    }
    let length = u32::from_be_bytes(
        bytes[9..13]
            .try_into()
            .map_err(|_| corrupt("recipient length"))?,
    ) as usize;
    if length > MAX_RECIPIENT_BYTES || bytes.len() != 22 + length {
        return Err(corrupt("noncanonical live UTXO recipient length"));
    }
    let is_coinbase = match bytes[13 + length] {
        0 => false,
        1 => true,
        _ => return Err(corrupt("noncanonical live UTXO coinbase boolean")),
    };
    Ok(UtxoEntry {
        output: TxOutput {
            value: Amount::from_base_units(u64::from_be_bytes(
                bytes[1..9].try_into().map_err(|_| corrupt("amount"))?,
            )),
            recipient: bytes[13..13 + length].to_vec(),
        },
        is_coinbase,
        block_height: u64::from_be_bytes(
            bytes[14 + length..22 + length]
                .try_into()
                .map_err(|_| corrupt("creation height"))?,
        ),
    })
}
pub fn value_hash(entry: &UtxoEntry) -> Result<Hash256, MembershipStoreError> {
    let mut bytes = b"gensye/janus-ii/live-utxo-value/v1".to_vec();
    bytes.extend_from_slice(&encode_value(entry)?);
    Ok(double_sha256(&bytes))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UtxoProof {
    pub commitment: StateCommitment,
    pub outpoint: OutPoint,
    pub value: Option<UtxoEntry>,
    pub membership: MembershipProof,
}
impl UtxoProof {
    /// Portable bounded canonical proof envelope; membership itself uses v2.
    pub fn encode(&self) -> Result<Vec<u8>, MembershipStoreError> {
        self.verify(&self.commitment)?;
        let mut bytes = vec![1];
        bytes.extend_from_slice(&self.commitment.encode());
        bytes.extend_from_slice(self.outpoint.txid.as_bytes());
        bytes.extend_from_slice(&self.outpoint.output_index.to_le_bytes());
        let value = self
            .value
            .as_ref()
            .map(encode_value)
            .transpose()?
            .unwrap_or_default();
        bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&value);
        let proof = self.membership.encode();
        bytes.extend_from_slice(&(proof.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&proof);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, MembershipStoreError> {
        const MAX_BYTES: usize = 1
            + COMMITMENT_BYTES
            + 36
            + 4
            + 22
            + MAX_RECIPIENT_BYTES
            + 4
            + crate::membership::MAX_PROOF_BYTES;
        if bytes.len() > MAX_BYTES || bytes.first() != Some(&1) {
            return Err(corrupt("invalid live proof version/length"));
        }
        let mut position = 1;
        let commitment =
            StateCommitment::decode(proof_take(bytes, &mut position, COMMITMENT_BYTES)?)?;
        let key = proof_take(bytes, &mut position, 36)?;
        let outpoint = OutPoint {
            txid: hash_at(key, 0),
            output_index: u32::from_le_bytes(
                key[32..36].try_into().map_err(|_| corrupt("proof index"))?,
            ),
        };
        let length = u32::from_be_bytes(
            proof_take(bytes, &mut position, 4)?
                .try_into()
                .map_err(|_| corrupt("proof value length"))?,
        ) as usize;
        if length > 22 + MAX_RECIPIENT_BYTES {
            return Err(corrupt("proof value too large"));
        }
        let value = if length == 0 {
            None
        } else {
            Some(decode_value(proof_take(bytes, &mut position, length)?)?)
        };
        let length = u32::from_be_bytes(
            proof_take(bytes, &mut position, 4)?
                .try_into()
                .map_err(|_| corrupt("proof membership length"))?,
        ) as usize;
        let membership = MembershipProof::decode(proof_take(bytes, &mut position, length)?)?;
        if position != bytes.len() {
            return Err(corrupt("trailing live proof bytes"));
        }
        let proof = Self {
            commitment,
            outpoint,
            value,
            membership,
        };
        proof.verify(&commitment)?;
        Ok(proof)
    }

    /// A valid absence means only 'not live under this root'; it does not
    /// distinguish spent from never-created. Caller supplies a trusted anchor.
    pub fn verify(
        &self,
        expected: &StateCommitment,
    ) -> Result<Option<UtxoEntry>, MembershipStoreError> {
        if self.commitment != *expected
            || self.membership.domain() != Domain::LiveUtxo
            || self.membership.key() != MembershipKey::live_utxo(&self.outpoint)
        {
            return Err(corrupt("live UTXO proof anchor/key mismatch"));
        }
        match (self.membership.verify(expected.utxo_root)?, &self.value) {
            (ProofOutcome::Included, Some(value))
                if self.membership.included_value_hash() == Some(value_hash(value)?) =>
            {
                Ok(Some(value.clone()))
            }
            (ProofOutcome::Absent(_), None) => Ok(None),
            _ => Err(corrupt("live UTXO proof value mismatch")),
        }
    }
}

fn proof_take<'a>(
    bytes: &'a [u8],
    position: &mut usize,
    length: usize,
) -> Result<&'a [u8], MembershipStoreError> {
    let end = position
        .checked_add(length)
        .ok_or_else(|| corrupt("live proof length overflow"))?;
    let slice = bytes
        .get(*position..end)
        .ok_or_else(|| corrupt("truncated live proof"))?;
    *position = end;
    Ok(slice)
}

#[derive(Clone, Copy, Debug)]
pub struct RetentionPolicy {
    pub roots: usize,
    pub collect_every: usize,
}
impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            roots: 64,
            collect_every: 64,
        }
    }
}
impl RetentionPolicy {
    fn validate(self) -> Result<Self, MembershipStoreError> {
        if self.roots == 0
            || self.roots > MAX_RETAINED_ROOTS
            || self.collect_every == 0
            || self.collect_every > MAX_RETAINED_ROOTS
        {
            return Err(corrupt("invalid live-index retention policy"));
        }
        Ok(self)
    }
}

/// Isolated recoverable derived index, with single-writer mutable updates.
/// Each publication commits nodes, values, head, lineage and pin retirement in
/// ONE redb write transaction. Failure poisons proof service until reconstruction.
/// Node acceptance, ownership and money checks must never consult this index.
pub struct AuthenticatedUtxoIndex {
    store: MembershipStore,
    context: IndexContext,
    policy: RetentionPolicy,
    anchors: Vec<StateCommitment>,
    healthy: bool,
    since_collection: usize,
}
impl fmt::Debug for AuthenticatedUtxoIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedUtxoIndex")
            .field("anchors", &self.anchors)
            .field("healthy", &self.healthy)
            .finish()
    }
}
impl AuthenticatedUtxoIndex {
    /// Open/revalidate the isolated file. Empty stores require rebuild before
    /// serving proofs. A corrupt file is an error; caller may quarantine it and
    /// reconstruct in a fresh file from already validated canonical chainstate.
    pub fn open(
        path: impl AsRef<Path>,
        context: IndexContext,
        policy: RetentionPolicy,
    ) -> Result<Self, MembershipStoreError> {
        let policy = policy.validate()?;
        let store = MembershipStore::open(path)?;
        let anchors = {
            let write = store.db.begin_write().map_err(db)?;
            {
                write.open_table(VALUES).map_err(db)?;
                write.open_table(META).map_err(db)?;
            }
            write.commit().map_err(db)?;
            let read = store.db.begin_read().map_err(db)?;
            let table = read.open_table(META).map_err(db)?;
            let decoded = match table.get(HEAD).map_err(db)? {
                Some(row) => decode_anchors(row.value(), context)?,
                None => Vec::new(),
            };
            decoded
        };
        let mut index = Self {
            store,
            context,
            policy,
            anchors,
            healthy: true,
            since_collection: 0,
        };
        index.validate_all()?;
        if index.anchors.len() > index.policy.roots {
            let retired = index
                .anchors
                .drain(..index.anchors.len() - index.policy.roots)
                .collect::<Vec<_>>();
            let write = index.store.db.begin_write().map_err(db)?;
            for anchor in retired {
                release_pin(&write, anchor.utxo_root)?;
            }
            {
                let mut meta = write.open_table(META).map_err(db)?;
                let encoded = encode_anchors(&index.anchors);
                meta.insert(HEAD, encoded.as_slice()).map_err(db)?;
            }
            write.commit().map_err(db)?;
        }
        // A crash between publication and collection leaves only reclaimable rows.
        if !index.anchors.is_empty() {
            index.collect()?;
        }
        Ok(index)
    }
    pub fn current(&self) -> Option<StateCommitment> {
        self.healthy.then(|| self.anchors.last().copied()).flatten()
    }
    /// Reconcile the current derived root against canonical UTXOs at startup.
    /// A matching tip alone is insufficient because current headers do not
    /// commit this root. This traverses the latest trie once, compares every
    /// exact outpoint/value commitment and count, and preserves retained roots.
    pub fn matches_canonical(
        &self,
        tip: Hash256,
        height: u64,
        canonical: &UtxoSet,
    ) -> Result<bool, MembershipStoreError> {
        let Some(anchor) = self.current() else {
            return Ok(false);
        };
        if anchor.tip != tip || anchor.height != height {
            return Ok(false);
        }
        let tree = self.store.load_tree(Domain::LiveUtxo, anchor.utxo_root)?;
        if tree.len() != canonical.len() {
            return Ok(false);
        }
        for bytes in tree.export_nodes() {
            let node = Node::decode_any(&bytes)?;
            if let Some(key) = node.leaf_key() {
                let outpoint = OutPoint {
                    txid: key.transaction_id(),
                    output_index: key
                        .output_index()
                        .ok_or_else(|| corrupt("invalid live key"))?,
                };
                let Some(entry) = canonical.get(&outpoint) else {
                    return Ok(false);
                };
                if node.value_hash() != Some(value_hash(entry)?) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub fn retained(&self) -> &[StateCommitment] {
        &self.anchors
    }
    pub fn stored_nodes(&self) -> Result<usize, MembershipStoreError> {
        self.store.stored_nodes()
    }
    pub fn stored_values(&self) -> Result<usize, MembershipStoreError> {
        use redb::ReadableTableMetadata;
        let read = self.store.db.begin_read().map_err(db)?;
        let table = read.open_table(VALUES).map_err(db)?;
        usize::try_from(table.len().map_err(db)?).map_err(|_| corrupt("value row count overflow"))
    }
    /// Rebuild without trusting old derived contents. Validated canonical UTXOs
    /// supply all values; the trie editor is the same editor used for updates.
    pub fn rebuild_from_canonical(
        &mut self,
        tip: Hash256,
        height: u64,
        utxos: &UtxoSet,
    ) -> Result<StateCommitment, MembershipStoreError> {
        let entries = utxos
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<Vec<_>>();
        self.rebuild_from_entries(tip, height, &entries)
    }
    /// Caller must supply the complete already validated canonical live set.
    /// This API is useful to independent replay/import tools; duplicate keys fail.
    pub fn rebuild_from_entries(
        &mut self,
        tip: Hash256,
        height: u64,
        entries: &[(OutPoint, UtxoEntry)],
    ) -> Result<StateCommitment, MembershipStoreError> {
        self.healthy = false;
        let mut keys = BTreeSet::new();
        for (key, _) in entries {
            if !keys.insert(key.clone()) {
                return Err(corrupt("duplicate canonical live outpoint"));
            }
        }
        let empty = empty_root_hash(Domain::LiveUtxo);
        self.store.apply(Domain::LiveUtxo, empty, 0, &[])?;
        let result = self.publish(empty, tip, height, &[], entries, true);
        if result.is_ok() {
            self.healthy = true;
        }
        result
    }
    /// Invoke only AFTER canonical durable commit/install, with its exact net
    /// delta. Reorgs may change height in either direction. A base-tip mismatch
    /// disables the index, and the caller reconstructs rather than guessing.
    pub fn apply_committed_delta(
        &mut self,
        base_tip: Hash256,
        tip: Hash256,
        height: u64,
        delta: &UtxoDelta,
    ) -> Result<StateCommitment, MembershipStoreError> {
        self.apply_committed_update(
            base_tip,
            tip,
            height,
            delta.removed_outpoints(),
            delta.inserted_entries(),
        )
    }
    pub fn apply_committed_update(
        &mut self,
        base_tip: Hash256,
        tip: Hash256,
        height: u64,
        removed: &[OutPoint],
        inserted: &[(OutPoint, UtxoEntry)],
    ) -> Result<StateCommitment, MembershipStoreError> {
        let Some(base) = self.current() else {
            return Err(corrupt("live index unavailable; reconstruction required"));
        };
        self.healthy = false;
        if base.tip != base_tip {
            return Err(corrupt("live index stale canonical lineage"));
        }
        let result = self.publish(base.utxo_root, tip, height, removed, inserted, false);
        if result.is_ok() {
            self.healthy = true;
        }
        result
    }
    fn publish(
        &mut self,
        base: Hash256,
        tip: Hash256,
        height: u64,
        removed: &[OutPoint],
        inserted: &[(OutPoint, UtxoEntry)],
        rebuild: bool,
    ) -> Result<StateCommitment, MembershipStoreError> {
        let mut values = Vec::new();
        let mut seen = BTreeSet::new();
        for (key, value) in inserted {
            if !seen.insert(key.clone()) {
                return Err(corrupt("duplicate delta live outpoint"));
            }
            let hash = value_hash(value)?;
            values.push((hash, encode_value(value)?));
        }
        let changes: Vec<_> = removed
            .iter()
            .filter(|key| !seen.contains(*key))
            .map(|key| MembershipChange::Remove(MembershipKey::live_utxo(key)))
            .chain(inserted.iter().zip(&values).map(|((key, _), (hash, _))| {
                MembershipChange::Put(MembershipKey::live_utxo(key), *hash)
            }))
            .collect();
        let mut anchors = if rebuild {
            Vec::new()
        } else {
            self.anchors.clone()
        };
        // The retiring list counts pin occurrences, including repeated roots.
        let mut retiring = if rebuild {
            self.anchors.clone()
        } else {
            Vec::new()
        };
        let context = self.context;
        let capacity = self.policy.roots;
        let publication = self
            .store
            .apply_derived_delta(base, &changes, |write, record| {
                anchors.push(StateCommitment {
                    context,
                    tip,
                    height,
                    utxo_root: record.root,
                });
                while anchors.len() > capacity {
                    retiring.push(anchors.remove(0));
                }
                {
                    let mut table = write.open_table(VALUES).map_err(db)?;
                    for (hash, bytes) in &values {
                        if let Some(row) = table.get(hash.as_bytes().as_slice()).map_err(db)? {
                            if row.value() != bytes.as_slice() {
                                return Err(corrupt(
                                    "live value content-address collision/corruption",
                                ));
                            }
                        }
                        table
                            .insert(hash.as_bytes().as_slice(), bytes.as_slice())
                            .map_err(db)?;
                    }
                }
                #[cfg(test)]
                crash_fault("after-values");
                for anchor in &retiring {
                    release_pin(write, anchor.utxo_root)?;
                }
                let mut table = write.open_table(META).map_err(db)?;
                let encoded = encode_anchors(&anchors);
                table.insert(HEAD, encoded.as_slice()).map_err(db)?;
                #[cfg(test)]
                crash_fault("after-metadata");
                Ok(())
            })?;
        #[cfg(test)]
        crash_fault("after-commit");
        self.anchors = anchors;
        self.since_collection += 1;
        if rebuild || self.since_collection >= self.policy.collect_every {
            self.collect()?;
        }
        Ok(StateCommitment {
            context: self.context,
            tip,
            height,
            utxo_root: publication.record.root,
        })
    }
    /// Proof requests are bound to an exact canonical tip and retained anchor.
    /// Historical requests outside the explicit retention window are errors.
    pub fn prove(
        &self,
        expected_tip: Hash256,
        outpoint: &OutPoint,
    ) -> Result<UtxoProof, MembershipStoreError> {
        if !self.healthy {
            return Err(corrupt("live index disabled; reconstruction required"));
        }
        let commitment = self
            .anchors
            .iter()
            .rev()
            .find(|anchor| anchor.tip == expected_tip)
            .copied()
            .ok_or_else(|| corrupt("live index tip unavailable or outside retention"))?;
        let membership = self.store.proof(
            Domain::LiveUtxo,
            commitment.utxo_root,
            MembershipKey::live_utxo(outpoint),
        )?;
        let value = match membership.verify(commitment.utxo_root)? {
            ProofOutcome::Included => {
                let hash = membership
                    .included_value_hash()
                    .ok_or_else(|| corrupt("live proof missing value commitment"))?;
                Some(self.read_value(hash)?)
            }
            ProofOutcome::Absent(_) => None,
        };
        let proof = UtxoProof {
            commitment,
            outpoint: outpoint.clone(),
            value,
            membership,
        };
        proof.verify(&commitment)?;
        Ok(proof)
    }
    fn read_value(&self, hash: Hash256) -> Result<UtxoEntry, MembershipStoreError> {
        let read = self.store.db.begin_read().map_err(db)?;
        let table = read.open_table(VALUES).map_err(db)?;
        let row = table
            .get(hash.as_bytes().as_slice())
            .map_err(db)?
            .ok_or_else(|| corrupt("missing committed live UTXO value"))?;
        let value = decode_value(row.value())?;
        if value_hash(&value)? != hash {
            return Err(corrupt("live value hash mismatch"));
        }
        Ok(value)
    }
    fn validate_all(&self) -> Result<(), MembershipStoreError> {
        let read = self.store.db.begin_read().map_err(db)?;
        let values = read.open_table(VALUES).map_err(db)?;
        let mut verified_values = BTreeSet::new();
        let mut verified_roots = BTreeSet::new();
        let mut pin_counts = std::collections::BTreeMap::<Hash256, u64>::new();
        for anchor in &self.anchors {
            if anchor.context != self.context {
                return Err(corrupt("foreign live index profile"));
            }
            *pin_counts.entry(anchor.utxo_root).or_default() += 1;
            if !verified_roots.insert(anchor.utxo_root) {
                continue;
            }
            let record = self
                .store
                .root_record(Domain::LiveUtxo, anchor.utxo_root)?
                .ok_or_else(|| corrupt("missing live anchor root"))?;
            let tree = self.store.load_tree(Domain::LiveUtxo, anchor.utxo_root)?;
            let summary = tree.validate()?;
            if summary.key_count != record.key_count || summary.node_count != record.node_count {
                return Err(corrupt("live anchor metadata mismatch"));
            }
            for bytes in tree.export_nodes() {
                let node = Node::decode_any(&bytes)?;
                if let Some(hash) = node.value_hash() {
                    if !verified_values.insert(hash) {
                        continue;
                    }
                    let row = values
                        .get(hash.as_bytes().as_slice())
                        .map_err(db)?
                        .ok_or_else(|| corrupt("missing committed live value"))?;
                    if value_hash(&decode_value(row.value())?)? != hash {
                        return Err(corrupt("live value hash mismatch"));
                    }
                }
            }
        }
        let actual = self
            .store
            .retained_roots()?
            .into_iter()
            .filter(|pin| pin.domain == Domain::LiveUtxo)
            .map(|pin| (pin.root, pin.pins))
            .collect::<std::collections::BTreeMap<_, _>>();
        if actual != pin_counts {
            return Err(corrupt("live lineage pin ledger mismatch"));
        }
        Ok(())
    }
    /// Full authenticated mark/sweep. This is explicit maintenance, outside the
    /// canonical acceptance transaction. Logical node retention is bounded by the
    /// union of pinned tries plus at most collect_every transition paths.
    pub fn collect(&mut self) -> Result<CollectReport, MembershipStoreError> {
        let result = self.collect_inner();
        if result.is_err() {
            self.healthy = false;
        }
        result
    }
    fn collect_inner(&mut self) -> Result<CollectReport, MembershipStoreError> {
        let mut expected = std::collections::BTreeMap::<Hash256, u64>::new();
        for anchor in &self.anchors {
            *expected.entry(anchor.utxo_root).or_default() += 1;
        }
        let actual = self
            .store
            .retained_roots()?
            .into_iter()
            .filter(|pin| pin.domain == Domain::LiveUtxo)
            .map(|pin| (pin.root, pin.pins))
            .collect::<std::collections::BTreeMap<_, _>>();
        if actual != expected {
            return Err(corrupt("live lineage pin ledger mismatch"));
        }
        let report = self.store.collect_unreachable_with(|write| {
            let mut hashes = BTreeSet::new();
            {
                let nodes = write.open_table(NODES_TABLE).map_err(db)?;
                for row in nodes.iter().map_err(db)? {
                    let (_, bytes) = row.map_err(db)?;
                    let node = Node::decode_any(bytes.value())?;
                    if let Some(hash) = node.value_hash() {
                        hashes.insert(hash);
                    }
                }
            }
            {
                let mut values = write.open_table(VALUES).map_err(db)?;
                let mut obsolete = Vec::new();
                for row in values.iter().map_err(db)? {
                    let (key, bytes) = row.map_err(db)?;
                    if key.value().len() != 32 {
                        return Err(corrupt("invalid live value key"));
                    }
                    let hash = hash_at(key.value(), 0);
                    if hashes.contains(&hash) {
                        let entry = decode_value(bytes.value())?;
                        if value_hash(&entry)? != hash {
                            return Err(corrupt("corrupt retained live value"));
                        }
                    } else {
                        obsolete.push(hash);
                    }
                }
                for hash in &hashes {
                    if values
                        .get(hash.as_bytes().as_slice())
                        .map_err(db)?
                        .is_none()
                    {
                        return Err(corrupt("missing retained live value"));
                    }
                }
                for hash in obsolete {
                    values.remove(hash.as_bytes().as_slice()).map_err(db)?;
                }
            }
            Ok(())
        })?;
        self.since_collection = 0;
        Ok(report)
    }
    pub fn compact(&mut self) -> Result<bool, MembershipStoreError> {
        self.collect()?;
        self.store.compact()
    }
}
fn release_pin(write: &redb::WriteTransaction, root: Hash256) -> Result<(), MembershipStoreError> {
    let mut pins = write.open_table(PINS_TABLE).map_err(db)?;
    let key = root_key(Domain::LiveUtxo, root);
    let count = pins
        .get(key.as_slice())
        .map_err(db)?
        .map(|row| row.value())
        .unwrap_or(0);
    if count == 0 {
        return Err(corrupt("live lineage pin underflow"));
    }
    if count == 1 {
        pins.remove(key.as_slice()).map_err(db)?;
    } else {
        pins.insert(key.as_slice(), count - 1).map_err(db)?;
    }
    Ok(())
}
fn encode_anchors(anchors: &[StateCommitment]) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(&(anchors.len() as u32).to_be_bytes());
    for anchor in anchors {
        bytes.extend_from_slice(&anchor.encode());
    }
    bytes
}
fn decode_anchors(
    bytes: &[u8],
    context: IndexContext,
) -> Result<Vec<StateCommitment>, MembershipStoreError> {
    if bytes.len() < 5 || bytes[0] != 1 {
        return Err(corrupt("invalid live lineage metadata"));
    }
    let count = u32::from_be_bytes(
        bytes[1..5]
            .try_into()
            .map_err(|_| corrupt("lineage count"))?,
    ) as usize;
    if count == 0 || count > MAX_RETAINED_ROOTS || bytes.len() != 5 + count * COMMITMENT_BYTES {
        return Err(corrupt("invalid live lineage length"));
    }
    let mut anchors = Vec::new();
    for chunk in bytes[5..].chunks_exact(COMMITMENT_BYTES) {
        let anchor = StateCommitment::decode(chunk)?;
        if anchor.context != context {
            return Err(corrupt("live lineage network/profile mismatch"));
        }
        anchors.push(anchor);
    }
    Ok(anchors)
}
#[cfg(test)]
fn crash_fault(point: &str) {
    if std::env::var("GENSYE_JANUS_STATE_CRASH_POINT")
        .ok()
        .as_deref()
        == Some(point)
    {
        std::process::exit(73);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn context() -> IndexContext {
        IndexContext {
            network: Hash256::from_bytes([1; 32]),
            consensus_profile: Hash256::from_bytes([2; 32]),
        }
    }
    fn tip(n: u8) -> Hash256 {
        Hash256::from_bytes([n; 32])
    }
    fn point() -> OutPoint {
        OutPoint {
            txid: tip(7),
            output_index: 0,
        }
    }
    fn value(height: u64) -> UtxoEntry {
        UtxoEntry {
            output: TxOutput {
                value: Amount::from_base_units(5),
                recipient: vec![0x51],
            },
            is_coinbase: true,
            block_height: height,
        }
    }
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "janus-state-unit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn file(&self) -> PathBuf {
            self.0.join("live.redb")
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn open(path: impl AsRef<Path>) -> AuthenticatedUtxoIndex {
        AuthenticatedUtxoIndex::open(
            path,
            context(),
            RetentionPolicy {
                roots: 2,
                collect_every: 1,
            },
        )
        .unwrap()
    }

    #[test]
    fn crash_child() {
        let Some(path) = std::env::var_os("GENSYE_JANUS_STATE_CRASH_DB") else {
            return;
        };
        let mut index = open(PathBuf::from(path));
        index
            .apply_committed_update(tip(3), tip(4), 4, &[], &[(point(), value(4))])
            .unwrap();
        panic!("crash hook was not reached");
    }
    #[test]
    fn process_exit_recovers_atomic_nodes_values_lineage_and_head() {
        for phase in ["after-values", "after-metadata", "after-commit"] {
            let temp = Temp::new();
            let old;
            {
                let mut index = open(temp.file());
                old = index
                    .rebuild_from_entries(tip(3), 3, &[(point(), value(3))])
                    .unwrap();
            }
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("authenticated_utxo::tests::crash_child")
                .arg("--nocapture")
                .env("GENSYE_JANUS_STATE_CRASH_DB", temp.file())
                .env("GENSYE_JANUS_STATE_CRASH_POINT", phase)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73), "phase {phase}");
            let index = open(temp.file());
            let expected_height = if phase == "after-commit" { 4 } else { 3 };
            assert_eq!(
                index.current().unwrap().height,
                expected_height,
                "phase {phase}"
            );
            assert_eq!(
                index
                    .prove(tip(expected_height as u8), &point())
                    .unwrap()
                    .value,
                Some(value(expected_height))
            );
            assert_eq!(
                index.prove(tip(3), &point()).unwrap().verify(&old).unwrap(),
                Some(value(3))
            );
        }
    }
    #[test]
    fn committed_value_missing_or_corrupt_fails_proof_restart_and_collection() {
        for corrupt_row in [false, true] {
            let temp = Temp::new();
            let mut index = open(temp.file());
            index
                .rebuild_from_entries(tip(3), 3, &[(point(), value(3))])
                .unwrap();
            let hash = value_hash(&value(3)).unwrap();
            {
                let write = index.store.db.begin_write().unwrap();
                {
                    let mut table = write.open_table(VALUES).unwrap();
                    if corrupt_row {
                        table
                            .insert(
                                hash.as_bytes().as_slice(),
                                encode_value(&value(9)).unwrap().as_slice(),
                            )
                            .unwrap();
                    } else {
                        table.remove(hash.as_bytes().as_slice()).unwrap();
                    }
                }
                write.commit().unwrap();
            }
            assert!(index.prove(tip(3), &point()).is_err());
            assert!(index.collect().is_err());
            assert!(index.current().is_none());
            drop(index);
            assert!(
                AuthenticatedUtxoIndex::open(temp.file(), context(), RetentionPolicy::default())
                    .is_err()
            );
        }
    }
    #[test]
    fn coherent_cache_must_match_canonical_values_even_when_tip_matches() {
        let temp = Temp::new();
        let mut index = open(temp.file());
        let canonical = UtxoSet::from_parts(
            std::collections::BTreeMap::from([(point(), value(3))]),
            BTreeSet::new(),
            BTreeSet::new(),
            Amount::ZERO,
        );
        index.rebuild_from_canonical(tip(3), 3, &canonical).unwrap();
        assert!(index.matches_canonical(tip(3), 3, &canonical).unwrap());
        assert!(!index.matches_canonical(tip(3), 4, &canonical).unwrap());
        assert!(!index.matches_canonical(tip(4), 3, &canonical).unwrap());
        let different = UtxoSet::from_parts(
            std::collections::BTreeMap::from([(point(), value(9))]),
            BTreeSet::new(),
            BTreeSet::new(),
            Amount::ZERO,
        );
        assert!(!index.matches_canonical(tip(3), 3, &different).unwrap());
        assert!(!index.matches_canonical(tip(3), 3, &UtxoSet::new()).unwrap());
        index.rebuild_from_canonical(tip(3), 3, &different).unwrap();
        assert!(index.matches_canonical(tip(3), 3, &different).unwrap());
    }
    #[test]
    fn surplus_or_orphan_live_pins_reject_restart_and_retention() {
        for orphan in [false, true] {
            let temp = Temp::new();
            let mut index = open(temp.file());
            let anchor = index
                .rebuild_from_entries(tip(3), 3, &[(point(), value(3))])
                .unwrap();
            if orphan {
                let write = index.store.db.begin_write().unwrap();
                {
                    let mut table = write.open_table(META).unwrap();
                    table.remove(HEAD).unwrap();
                }
                write.commit().unwrap();
            } else {
                index
                    .store
                    .pin_root(Domain::LiveUtxo, anchor.utxo_root)
                    .unwrap();
                assert!(index.collect().is_err());
            }
            drop(index);
            assert!(
                AuthenticatedUtxoIndex::open(temp.file(), context(), RetentionPolicy::default())
                    .is_err()
            );
        }
    }

    #[test]
    fn metadata_failure_rolls_back_publication_values_and_pin() {
        let temp = Temp::new();
        let mut index = open(temp.file());
        let base = index
            .rebuild_from_entries(tip(3), 3, &[(point(), value(3))])
            .unwrap();
        let before = index.store.stored_nodes().unwrap();
        let hash = value_hash(&value(4)).unwrap();
        let key = MembershipKey::live_utxo(&point());
        let result = index.store.apply_derived_delta(
            base.utxo_root,
            &[MembershipChange::Put(key, hash)],
            |write, _| {
                let mut values = write.open_table(VALUES).map_err(db)?;
                let bytes = encode_value(&value(4))?;
                values
                    .insert(hash.as_bytes().as_slice(), bytes.as_slice())
                    .map_err(db)?;
                Err(corrupt("injected metadata failure"))
            },
        );
        assert!(result.is_err());
        assert_eq!(index.store.stored_nodes().unwrap(), before);
        assert_eq!(
            index
                .store
                .pin_count(Domain::LiveUtxo, base.utxo_root)
                .unwrap(),
            1
        );
        assert!(index.read_value(hash).is_err());
        assert_eq!(
            index
                .prove(tip(3), &point())
                .unwrap()
                .verify(&base)
                .unwrap(),
            Some(value(3))
        );
    }
}
