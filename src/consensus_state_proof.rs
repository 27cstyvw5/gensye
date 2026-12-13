//! Portable state proofs authenticated by a trusted canonical child header.
//! A proof proves parent state, never the child's resulting state or settlement.
use crate::{
    Block, BlockHeader, Hash256, NetworkParams, Transaction, UtxoEntry,
    aegis_state_commitment::{PARENT_STATE_BYTES, ParentStateCommitment},
    authenticated_utxo::{decode_value, encode_value, value_hash},
    hash::double_sha256,
    membership::{Domain, MAX_PROOF_BYTES, MembershipKey, MembershipProof, ProofOutcome},
};

pub const MAX_STATE_PROOF_BYTES: usize = 512 * 1024;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsensusStateProof {
    pub commitment: ParentStateCommitment,
    pub header: BlockHeader,
    pub coinbase: Transaction,
    pub transaction_count: u32,
    pub siblings: Vec<Hash256>,
    pub membership: MembershipProof,
    pub value: Option<UtxoEntry>,
}
impl ConsensusStateProof {
    pub fn new(
        commitment: ParentStateCommitment,
        block: &Block,
        membership: MembershipProof,
        value: Option<UtxoEntry>,
    ) -> Result<Self, &'static str> {
        if block.transactions.is_empty() {
            return Err("missing coinbase");
        }
        let mut level: Vec<_> = block.transactions.iter().map(Transaction::txid).collect();
        let mut siblings = Vec::new();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().ok_or("empty Merkle level")?);
            }
            siblings.push(level[1]);
            level = level
                .chunks_exact(2)
                .map(|pair| {
                    let mut b = [0; 64];
                    b[..32].copy_from_slice(pair[0].as_bytes());
                    b[32..].copy_from_slice(pair[1].as_bytes());
                    double_sha256(&b)
                })
                .collect();
        }
        Ok(Self {
            commitment,
            header: block.header.clone(),
            coinbase: block.transactions[0].clone(),
            transaction_count: block
                .transactions
                .len()
                .try_into()
                .map_err(|_| "transaction count")?,
            siblings,
            membership,
            value,
        })
    }
    /// Both expected hashes and the query come from the verifier's trusted chain
    /// view. A supplied self-consistent header alone establishes no chain trust.
    pub fn verify(
        &self,
        expected_child: Hash256,
        expected_parent: Hash256,
        key: MembershipKey,
        params: &NetworkParams,
    ) -> Result<ProofOutcome, &'static str> {
        let c = &self.commitment;
        let h = &self.header;
        if h.hash() != expected_child
            || h.previous_block_hash != expected_parent
            || c.parent_hash != expected_parent
            || c.parent_height.checked_add(1) != Some(h.height)
            || !params.state_commitment_active_at(h.height)
            || c.context.network != double_sha256(params.network_id.as_bytes())
            || c.context.consensus_profile != params.commitment_profile_for_child(h.height)
            || !h.satisfies_pow()
            || h.target > params.pow_limit
            || self.membership.key() != key
            || self.membership.domain() != key.domain()
        {
            return Err("state proof identity, activation, query or PoW mismatch");
        }
        if self.transaction_count == 0
            || self.transaction_count as usize > params.max_block_transactions
            || self.siblings.len()
                != (u32::BITS - (self.transaction_count - 1).leading_zeros()) as usize
            || !self.coinbase.is_coinbase()
        {
            return Err("noncanonical coinbase Merkle proof");
        }
        let data = &self.coinbase.inputs[0].unlocking_data;
        if data.len() < 48
            || data.len() > 100
            || data[..8] != h.height.to_le_bytes()
            || data[data.len() - 40..data.len() - 32] != *b"GAEGIS01"
            || data[data.len() - 32..] != c.digest().as_bytes()[..]
            || data[8..data.len() - 40]
                .windows(8)
                .any(|w| w == b"GAEGIS01")
        {
            return Err("invalid coinbase state commitment");
        }
        let mut root = self.coinbase.txid();
        for sibling in &self.siblings {
            let mut b = [0; 64];
            b[..32].copy_from_slice(root.as_bytes());
            b[32..].copy_from_slice(sibling.as_bytes());
            root = double_sha256(&b);
        }
        if root != h.merkle_root {
            return Err("coinbase not authenticated by child header");
        }
        let root = match key.domain() {
            Domain::LiveUtxo => c.utxo_root,
            Domain::SpentOutPoint => c.spent_root,
            Domain::SeenTransactionId => c.seen_root,
        };
        let result = self
            .membership
            .verify(root)
            .map_err(|_| "invalid state membership proof")?;
        match (key.domain(), result, self.value.as_ref()) {
            (Domain::LiveUtxo, ProofOutcome::Included, Some(value))
                if self.membership.included_value_hash()
                    == Some(value_hash(value).map_err(|_| "invalid UTXO value")?) => {}
            (Domain::LiveUtxo, ProofOutcome::Included, _) => {
                return Err("missing or mismatched UTXO value");
            }
            (_, _, None) => {}
            _ => return Err("unexpected UTXO value"),
        }
        Ok(result)
    }
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let mut bytes = b"GSTATE01".to_vec();
        bytes.extend_from_slice(&self.commitment.encode());
        bytes.extend_from_slice(&self.header.consensus_encode());
        bytes.extend_from_slice(&self.transaction_count.to_be_bytes());
        let coinbase = self.coinbase.consensus_encode();
        put(&mut bytes, &coinbase)?;
        bytes.push(
            self.siblings
                .len()
                .try_into()
                .map_err(|_| "Merkle proof too long")?,
        );
        for sibling in &self.siblings {
            bytes.extend_from_slice(sibling.as_bytes());
        }
        put(&mut bytes, &self.membership.encode())?;
        let value = self
            .value
            .as_ref()
            .map(encode_value)
            .transpose()
            .map_err(|_| "invalid UTXO value")?
            .unwrap_or_default();
        put(&mut bytes, &value)?;
        if bytes.len() > MAX_STATE_PROOF_BYTES {
            return Err("state proof too large");
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8], params: &NetworkParams) -> Result<Self, &'static str> {
        if bytes.len() > MAX_STATE_PROOF_BYTES {
            return Err("state proof too large");
        }
        let mut r = Reader { bytes, at: 0 };
        if r.take(8)? != b"GSTATE01" {
            return Err("state proof version");
        }
        let commitment = ParentStateCommitment::decode(r.take(PARENT_STATE_BYTES)?)?;
        let b = r.take(124)?;
        let hash = |a| Hash256::from_bytes(b[a..a + 32].try_into().expect("header size"));
        let header = BlockHeader {
            version: u32::from_le_bytes(b[..4].try_into().expect("size")),
            height: u64::from_le_bytes(b[4..12].try_into().expect("size")),
            previous_block_hash: hash(12),
            merkle_root: hash(44),
            timestamp: u64::from_le_bytes(b[76..84].try_into().expect("size")),
            target: hash(84),
            nonce: u64::from_le_bytes(b[116..124].try_into().expect("size")),
        };
        let transaction_count = r.u32()?;
        let coinbase =
            crate::network::decode_transaction(r.field(params.max_transaction_bytes)?, params)
                .map_err(|_| "invalid coinbase")?;
        let n = r.take(1)?[0] as usize;
        if n > 32 {
            return Err("Merkle branch too long");
        }
        let mut siblings = Vec::new();
        for _ in 0..n {
            siblings.push(Hash256::from_bytes(
                r.take(32)?.try_into().map_err(|_| "hash")?,
            ));
        }
        let membership = MembershipProof::decode(r.field(MAX_PROOF_BYTES)?)
            .map_err(|_| "invalid membership proof")?;
        let value = r.field(22 + 4096)?;
        let value = if value.is_empty() {
            None
        } else {
            Some(decode_value(value).map_err(|_| "invalid UTXO value")?)
        };
        if r.at != bytes.len() {
            return Err("trailing state proof bytes");
        }
        Ok(Self {
            commitment,
            header,
            coinbase,
            transaction_count,
            siblings,
            membership,
            value,
        })
    }
}
fn put(bytes: &mut Vec<u8>, field: &[u8]) -> Result<(), &'static str> {
    bytes.extend_from_slice(
        &u32::try_from(field.len())
            .map_err(|_| "field too large")?
            .to_be_bytes(),
    );
    bytes.extend_from_slice(field);
    Ok(())
}
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.at.checked_add(n).ok_or("length overflow")?;
        let out = self
            .bytes
            .get(self.at..end)
            .ok_or("truncated state proof")?;
        self.at = end;
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| "length")?,
        ))
    }
    fn field(&mut self, max: usize) -> Result<&'a [u8], &'static str> {
        let n = self.u32()? as usize;
        if n > max {
            return Err("field too large");
        }
        self.take(n)
    }
}
