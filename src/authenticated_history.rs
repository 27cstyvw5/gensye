//! Paired derived indexes for active-history spent outpoints and seen txids.
//!
//! These are exact set proofs using the unchanged R4.2 tag-1/tag-2 Patricia
//! encodings. They never authorize spending and are not current-header roots.
use crate::{
    Hash256, OutPoint,
    authenticated_utxo::{IndexContext, RetentionPolicy},
    hash::double_sha256,
    membership::{
        Domain, MembershipChange, MembershipKey, MembershipProof, Node, ProofOutcome,
        empty_root_hash,
    },
    membership_store::{
        CollectReport, MembershipStore, MembershipStoreError, PINS_TABLE, root_key,
    },
    utxo::{UtxoDelta, UtxoSet},
};
use redb::{ReadableTable, TableDefinition};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
};

const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("janus_history_head_v1");
const HEAD: &[u8] = b"head";
const COMMITMENT_BYTES: usize = 169;
const MAX_ROOTS: usize = 1024;
const DOMAINS: [Domain; 2] = [Domain::SpentOutPoint, Domain::SeenTransactionId];
fn db(error: impl std::error::Error) -> MembershipStoreError {
    MembershipStoreError::Database(error.to_string())
}
fn corrupt(reason: &'static str) -> MembershipStoreError {
    MembershipStoreError::Corrupt(reason)
}
fn historical(domain: Domain) -> bool {
    DOMAINS.contains(&domain)
}
fn hash_at(bytes: &[u8], offset: usize) -> Hash256 {
    let mut hash = [0; 32];
    hash.copy_from_slice(&bytes[offset..offset + 32]);
    Hash256::from_bytes(hash)
}

/// Tip-bound pair of exact set roots. This full-node assertion is not a block
/// header commitment, a block-specific transaction Merkle proof, or live-UTXO
/// ownership evidence. Callers need an independently trusted expected envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryCommitment {
    pub context: IndexContext,
    pub tip: Hash256,
    pub height: u64,
    pub spent_root: Hash256,
    pub seen_root: Hash256,
}
impl HistoryCommitment {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend_from_slice(self.context.network.as_bytes());
        bytes.extend_from_slice(self.context.consensus_profile.as_bytes());
        bytes.extend_from_slice(self.tip.as_bytes());
        bytes.extend_from_slice(&self.height.to_be_bytes());
        bytes.extend_from_slice(self.spent_root.as_bytes());
        bytes.extend_from_slice(self.seen_root.as_bytes());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, MembershipStoreError> {
        if bytes.len() != COMMITMENT_BYTES || bytes[0] != 1 {
            return Err(corrupt("invalid history commitment version/length"));
        }
        Ok(Self {
            context: IndexContext {
                network: hash_at(bytes, 1),
                consensus_profile: hash_at(bytes, 33),
            },
            tip: hash_at(bytes, 65),
            height: u64::from_be_bytes(
                bytes[97..105]
                    .try_into()
                    .map_err(|_| corrupt("history height"))?,
            ),
            spent_root: hash_at(bytes, 105),
            seen_root: hash_at(bytes, 137),
        })
    }
    pub fn digest(&self) -> Hash256 {
        let mut bytes = b"gensye/janus-ii/history-commitment/v1".to_vec();
        bytes.extend_from_slice(&self.encode());
        double_sha256(&bytes)
    }
    pub fn root_for(&self, domain: Domain) -> Result<Hash256, MembershipStoreError> {
        match domain {
            Domain::SpentOutPoint => Ok(self.spent_root),
            Domain::SeenTransactionId => Ok(self.seen_root),
            Domain::LiveUtxo => Err(corrupt("live domain is not a history set")),
        }
    }
}

/// Portable exact set proof. Verification requires the caller's expected query;
/// substituting a proof for another key/domain is always rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryProof {
    pub commitment: HistoryCommitment,
    pub membership: MembershipProof,
}
impl HistoryProof {
    pub fn verify_for(
        &self,
        expected: &HistoryCommitment,
        expected_domain: Domain,
        expected_key: MembershipKey,
    ) -> Result<ProofOutcome, MembershipStoreError> {
        if self.commitment != *expected
            || !historical(expected_domain)
            || expected_key.domain() != expected_domain
            || self.membership.domain() != expected_domain
            || self.membership.key() != expected_key
        {
            return Err(corrupt("history proof anchor/domain/query mismatch"));
        }
        Ok(self
            .membership
            .verify(expected.root_for(expected_domain)?)?)
    }
    /// Encoding/decoding check internal consistency; external query/root trust
    /// still requires verify_for with the caller's independently expected input.
    pub fn encode(&self) -> Result<Vec<u8>, MembershipStoreError> {
        self.verify_for(
            &self.commitment,
            self.membership.domain(),
            self.membership.key(),
        )?;
        let mut bytes = vec![1];
        bytes.extend_from_slice(&self.commitment.encode());
        let proof = self.membership.encode();
        bytes.extend_from_slice(&(proof.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&proof);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, MembershipStoreError> {
        if bytes.len() < 1 + COMMITMENT_BYTES + 4
            || bytes.len() > 1 + COMMITMENT_BYTES + 4 + crate::membership::MAX_PROOF_BYTES
            || bytes[0] != 1
        {
            return Err(corrupt("invalid history proof version/length"));
        }
        let commitment = HistoryCommitment::decode(&bytes[1..1 + COMMITMENT_BYTES])?;
        let length = u32::from_be_bytes(
            bytes[1 + COMMITMENT_BYTES..1 + COMMITMENT_BYTES + 4]
                .try_into()
                .map_err(|_| corrupt("history proof length"))?,
        ) as usize;
        if bytes.len() != 1 + COMMITMENT_BYTES + 4 + length {
            return Err(corrupt("truncated/trailing history proof bytes"));
        }
        let membership = MembershipProof::decode(&bytes[1 + COMMITMENT_BYTES + 4..])?;
        let proof = Self {
            commitment,
            membership,
        };
        proof.verify_for(
            &commitment,
            proof.membership.domain(),
            proof.membership.key(),
        )?;
        Ok(proof)
    }
}

/// Isolated recoverable derived service. Both roots and the entire retention
/// ledger are committed atomically, after canonical durable commit/install.
/// The file is owned exclusively by this paired index, not by the live index.
pub struct DomainMembershipIndex {
    store: MembershipStore,
    context: IndexContext,
    policy: RetentionPolicy,
    anchors: Vec<HistoryCommitment>,
    healthy: bool,
    since_collection: usize,
}
impl fmt::Debug for DomainMembershipIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainMembershipIndex")
            .field("anchors", &self.anchors)
            .field("healthy", &self.healthy)
            .finish()
    }
}
impl DomainMembershipIndex {
    pub fn open(
        path: impl AsRef<Path>,
        context: IndexContext,
        policy: RetentionPolicy,
    ) -> Result<Self, MembershipStoreError> {
        if policy.roots == 0
            || policy.roots > MAX_ROOTS
            || policy.collect_every == 0
            || policy.collect_every > MAX_ROOTS
        {
            return Err(corrupt("invalid history retention policy"));
        }
        let store = MembershipStore::open(path)?;
        {
            let write = store.db.begin_write().map_err(db)?;
            {
                write.open_table(META).map_err(db)?;
            }
            write.commit().map_err(db)?;
        }
        let anchors = {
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
        // Collection authenticates every pinned graph in one snapshot,
        // sharing the validation of unchanged subtrees across retained tips.
        if index.anchors.is_empty() {
            index.audit_pin_ledger()?;
        } else {
            index.collect()?;
        }
        if index.anchors.len() > policy.roots {
            let excess = index.anchors.len() - policy.roots;
            let retired = index.anchors.drain(..excess).collect::<Vec<_>>();
            let write = index.store.db.begin_write().map_err(db)?;
            for anchor in retired {
                release_pair(&write, anchor)?;
            }
            {
                let mut table = write.open_table(META).map_err(db)?;
                let encoded = encode_anchors(&index.anchors);
                table.insert(HEAD, encoded.as_slice()).map_err(db)?;
            }
            write.commit().map_err(db)?;
            index.collect()?;
        }
        Ok(index)
    }
    pub fn current(&self) -> Option<HistoryCommitment> {
        if self.healthy {
            self.anchors.last().copied()
        } else {
            None
        }
    }
    pub fn retained(&self) -> &[HistoryCommitment] {
        &self.anchors
    }
    pub fn stored_nodes(&self) -> Result<usize, MembershipStoreError> {
        self.store.stored_nodes()
    }
    pub fn rebuild_from_canonical(
        &mut self,
        tip: Hash256,
        height: u64,
        utxos: &UtxoSet,
    ) -> Result<HistoryCommitment, MembershipStoreError> {
        let spent = utxos.spent_iter().cloned().collect::<Vec<_>>();
        let seen = utxos.seen_iter().copied().collect::<Vec<_>>();
        self.rebuild_from_sets(tip, height, &spent, &seen)
    }
    /// Import/replay hook: caller supplies the COMPLETE already validated sets.
    pub fn rebuild_from_sets(
        &mut self,
        tip: Hash256,
        height: u64,
        spent: &[OutPoint],
        seen: &[Hash256],
    ) -> Result<HistoryCommitment, MembershipStoreError> {
        self.healthy = false;
        if spent.iter().collect::<BTreeSet<_>>().len() != spent.len()
            || seen.iter().collect::<BTreeSet<_>>().len() != seen.len()
        {
            return Err(corrupt("duplicate canonical history key"));
        }
        let bases = [empty_root_hash(DOMAINS[0]), empty_root_hash(DOMAINS[1])];
        for (domain, root) in DOMAINS.into_iter().zip(bases) {
            self.store.apply(domain, root, 0, &[])?;
        }
        let result = self.publish(bases, tip, height, spent, &[], seen, &[], true);
        if result.is_ok() {
            self.healthy = true;
        }
        result
    }
    pub fn apply_committed_delta(
        &mut self,
        base_tip: Hash256,
        tip: Hash256,
        height: u64,
        delta: &UtxoDelta,
    ) -> Result<HistoryCommitment, MembershipStoreError> {
        self.apply_committed_update(
            base_tip,
            tip,
            height,
            delta.spent_outpoints(),
            delta.unspent_outpoints(),
            delta.seen_ids(),
            delta.unseen_ids(),
        )
    }
    /// Exact canonical net changes. Reorgs remove spent/seen keys as well as add.
    /// Overlapping or duplicate changes are rejected as an ambiguous net delta.
    pub fn apply_committed_update(
        &mut self,
        base_tip: Hash256,
        tip: Hash256,
        height: u64,
        spent: &[OutPoint],
        unspent: &[OutPoint],
        seen: &[Hash256],
        unseen: &[Hash256],
    ) -> Result<HistoryCommitment, MembershipStoreError> {
        let Some(base) = self.current() else {
            return Err(corrupt(
                "history index unavailable; reconstruction required",
            ));
        };
        self.healthy = false;
        if base.tip != base_tip {
            return Err(corrupt("history index stale canonical lineage"));
        }
        let result = self.publish(
            [base.spent_root, base.seen_root],
            tip,
            height,
            spent,
            unspent,
            seen,
            unseen,
            false,
        );
        if result.is_ok() {
            self.healthy = true;
        }
        result
    }
    fn publish(
        &mut self,
        bases: [Hash256; 2],
        tip: Hash256,
        height: u64,
        spent: &[OutPoint],
        unspent: &[OutPoint],
        seen: &[Hash256],
        unseen: &[Hash256],
        rebuild: bool,
    ) -> Result<HistoryCommitment, MembershipStoreError> {
        let spent_changes = changes(
            spent.iter().map(MembershipKey::spent_outpoint),
            unspent.iter().map(MembershipKey::spent_outpoint),
        )?;
        let seen_changes = changes(
            seen.iter().copied().map(MembershipKey::seen_transaction),
            unseen.iter().copied().map(MembershipKey::seen_transaction),
        )?;
        self.audit_pin_ledger()?;
        let mut anchors = if rebuild {
            Vec::new()
        } else {
            self.anchors.clone()
        };
        let mut retired = if rebuild {
            self.anchors.clone()
        } else {
            Vec::new()
        };
        let context = self.context;
        let capacity = self.policy.roots;
        let records = self.store.apply_history_delta(
            bases[0],
            &spent_changes,
            bases[1],
            &seen_changes,
            |write, records| {
                #[cfg(test)]
                crash_fault("before-metadata");
                anchors.push(HistoryCommitment {
                    context,
                    tip,
                    height,
                    spent_root: records[0].root,
                    seen_root: records[1].root,
                });
                while anchors.len() > capacity {
                    retired.push(anchors.remove(0));
                }
                for anchor in &retired {
                    release_pair(write, *anchor)?;
                }
                let mut table = write.open_table(META).map_err(db)?;
                let encoded = encode_anchors(&anchors);
                table.insert(HEAD, encoded.as_slice()).map_err(db)?;
                #[cfg(test)]
                crash_fault("after-metadata");
                Ok(())
            },
        )?;
        #[cfg(test)]
        crash_fault("after-commit");
        self.anchors = anchors;
        self.since_collection += 1;
        if rebuild || self.since_collection >= self.policy.collect_every {
            self.collect()?;
        }
        Ok(HistoryCommitment {
            context: self.context,
            tip,
            height,
            spent_root: records[0].root,
            seen_root: records[1].root,
        })
    }
    pub fn matches_canonical(
        &self,
        tip: Hash256,
        height: u64,
        canonical: &UtxoSet,
    ) -> Result<bool, MembershipStoreError> {
        self.matches_canonical_sets(
            tip,
            height,
            &canonical.spent_iter().cloned().collect::<Vec<_>>(),
            &canonical.seen_iter().copied().collect::<Vec<_>>(),
        )
    }
    pub fn matches_canonical_sets(
        &self,
        tip: Hash256,
        height: u64,
        spent: &[OutPoint],
        seen: &[Hash256],
    ) -> Result<bool, MembershipStoreError> {
        let Some(anchor) = self.current() else {
            return Ok(false);
        };
        if anchor.tip != tip || anchor.height != height {
            return Ok(false);
        }
        let expected = [
            spent
                .iter()
                .map(MembershipKey::spent_outpoint)
                .collect::<BTreeSet<_>>(),
            seen.iter()
                .copied()
                .map(MembershipKey::seen_transaction)
                .collect::<BTreeSet<_>>(),
        ];
        if expected[0].len() != spent.len() || expected[1].len() != seen.len() {
            return Err(corrupt("duplicate canonical history key"));
        }
        for ((domain, root), keys) in [
            (DOMAINS[0], anchor.spent_root),
            (DOMAINS[1], anchor.seen_root),
        ]
        .into_iter()
        .zip(expected)
        {
            let tree = self.store.load_tree(domain, root)?;
            if tree.len() != keys.len() {
                return Ok(false);
            }
            for bytes in tree.export_nodes() {
                let node = Node::decode_any(&bytes)?;
                if let Some(key) = node.leaf_key() {
                    if !keys.contains(&key) {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
    pub fn prove(
        &self,
        expected_tip: Hash256,
        key: MembershipKey,
    ) -> Result<HistoryProof, MembershipStoreError> {
        if !self.healthy || !historical(key.domain()) {
            return Err(corrupt("history index unavailable or invalid proof domain"));
        }
        let anchor = self
            .anchors
            .iter()
            .rev()
            .find(|anchor| anchor.tip == expected_tip)
            .copied()
            .ok_or_else(|| corrupt("history tip unavailable or outside retention"))?;
        let membership = self
            .store
            .proof(key.domain(), anchor.root_for(key.domain())?, key)?;
        let proof = HistoryProof {
            commitment: anchor,
            membership,
        };
        proof.verify_for(&anchor, key.domain(), key)?;
        Ok(proof)
    }
    pub fn prove_spent(
        &self,
        tip: Hash256,
        outpoint: &OutPoint,
    ) -> Result<HistoryProof, MembershipStoreError> {
        self.prove(tip, MembershipKey::spent_outpoint(outpoint))
    }
    pub fn prove_seen(
        &self,
        tip: Hash256,
        transaction_id: Hash256,
    ) -> Result<HistoryProof, MembershipStoreError> {
        self.prove(tip, MembershipKey::seen_transaction(transaction_id))
    }
    fn expected_pins(&self) -> BTreeMap<(Domain, Hash256), u64> {
        let mut pins = BTreeMap::new();
        for anchor in &self.anchors {
            for (domain, root) in [
                (DOMAINS[0], anchor.spent_root),
                (DOMAINS[1], anchor.seen_root),
            ] {
                *pins.entry((domain, root)).or_default() += 1;
            }
        }
        pins
    }
    fn audit_pin_ledger(&self) -> Result<(), MembershipStoreError> {
        let actual = self
            .store
            .retained_roots()?
            .into_iter()
            .map(|pin| ((pin.domain, pin.root), pin.pins))
            .collect::<BTreeMap<_, _>>();
        if actual != self.expected_pins() {
            return Err(corrupt("history lineage pin ledger mismatch"));
        }
        Ok(())
    }
    pub fn collect(&mut self) -> Result<CollectReport, MembershipStoreError> {
        let result = self
            .audit_pin_ledger()
            .and_then(|_| self.store.collect_unreachable());
        if result.is_err() {
            self.healthy = false;
        } else {
            self.since_collection = 0;
        }
        result
    }
    pub fn compact(&mut self) -> Result<bool, MembershipStoreError> {
        self.collect()?;
        self.store.compact()
    }
}
fn changes(
    insert: impl Iterator<Item = MembershipKey>,
    remove: impl Iterator<Item = MembershipKey>,
) -> Result<Vec<MembershipChange>, MembershipStoreError> {
    let mut keys = BTreeSet::new();
    let mut changes = Vec::new();
    for key in insert {
        if !keys.insert(key) {
            return Err(corrupt("duplicate history delta key"));
        }
        changes.push(MembershipChange::Insert(key));
    }
    for key in remove {
        if !keys.insert(key) {
            return Err(corrupt("overlapping or duplicate history delta key"));
        }
        changes.push(MembershipChange::Remove(key));
    }
    Ok(changes)
}
fn release_pair(
    write: &redb::WriteTransaction,
    anchor: HistoryCommitment,
) -> Result<(), MembershipStoreError> {
    let mut pins = write.open_table(PINS_TABLE).map_err(db)?;
    for (domain, root) in [
        (DOMAINS[0], anchor.spent_root),
        (DOMAINS[1], anchor.seen_root),
    ] {
        let key = root_key(domain, root);
        let count = pins
            .get(key.as_slice())
            .map_err(db)?
            .map(|row| row.value())
            .unwrap_or(0);
        if count == 0 {
            return Err(corrupt("history lineage pin underflow"));
        }
        if count == 1 {
            pins.remove(key.as_slice()).map_err(db)?;
        } else {
            pins.insert(key.as_slice(), count - 1).map_err(db)?;
        }
    }
    Ok(())
}
fn encode_anchors(anchors: &[HistoryCommitment]) -> Vec<u8> {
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
) -> Result<Vec<HistoryCommitment>, MembershipStoreError> {
    if bytes.len() < 5 || bytes[0] != 1 {
        return Err(corrupt("invalid history lineage version/length"));
    }
    let count = u32::from_be_bytes(
        bytes[1..5]
            .try_into()
            .map_err(|_| corrupt("history lineage count"))?,
    ) as usize;
    if count == 0 || count > MAX_ROOTS || bytes.len() != 5 + count * COMMITMENT_BYTES {
        return Err(corrupt("invalid history lineage length"));
    }
    let mut anchors = Vec::new();
    for chunk in bytes[5..].chunks_exact(COMMITMENT_BYTES) {
        let anchor = HistoryCommitment::decode(chunk)?;
        if anchor.context != context {
            return Err(corrupt("history network/profile mismatch"));
        }
        anchors.push(anchor);
    }
    Ok(anchors)
}
#[cfg(test)]
fn crash_fault(point: &str) {
    if std::env::var("GENSYE_JANUS_HISTORY_CRASH_POINT")
        .ok()
        .as_deref()
        == Some(point)
    {
        std::process::exit(74);
    }
}
