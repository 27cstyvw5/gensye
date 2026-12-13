//! Source-activated parent-state coinbase commitments.
//!
//! The source-fixed activation requires this digest in a coinbase input, which the existing
//! transaction Merkle root already authenticates. Committing PARENT state
//! avoids dependence on the coinbase's own txid and the current block hash.
use crate::{
    Amount, Block, Hash256, Transaction, authenticated_utxo::IndexContext, hash::double_sha256,
};

const DOMAIN: &[u8] = b"gensye/aegis/parent-state/v1\0";
const MARKER: &[u8; 8] = b"GAEGIS01";
pub const PARENT_STATE_BYTES: usize = 1 + 32 * 6 + 8 * 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParentStateCommitment {
    pub context: IndexContext,
    pub parent_hash: Hash256,
    pub parent_height: u64,
    pub utxo_root: Hash256,
    pub spent_root: Hash256,
    pub seen_root: Hash256,
    pub issued_subsidy: Amount,
}
impl ParentStateCommitment {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![1];
        for hash in [
            self.context.network,
            self.context.consensus_profile,
            self.parent_hash,
        ] {
            bytes.extend_from_slice(hash.as_bytes());
        }
        bytes.extend_from_slice(&self.parent_height.to_be_bytes());
        for hash in [self.utxo_root, self.spent_root, self.seen_root] {
            bytes.extend_from_slice(hash.as_bytes());
        }
        bytes.extend_from_slice(&self.issued_subsidy.as_base_units().to_be_bytes());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != PARENT_STATE_BYTES || bytes[0] != 1 {
            return Err("invalid parent-state version or length");
        }
        let hash = |at| Hash256::from_bytes(bytes[at..at + 32].try_into().expect("checked length"));
        Ok(Self {
            context: IndexContext {
                network: hash(1),
                consensus_profile: hash(33),
            },
            parent_hash: hash(65),
            parent_height: u64::from_be_bytes(bytes[97..105].try_into().expect("checked length")),
            utxo_root: hash(105),
            spent_root: hash(137),
            seen_root: hash(169),
            issued_subsidy: Amount::from_base_units(u64::from_be_bytes(
                bytes[201..209].try_into().expect("checked length"),
            )),
        })
    }
    pub fn digest(&self) -> Hash256 {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&self.encode());
        double_sha256(&bytes)
    }
    /// Append to a disposable candidate coinbase, preserving all outputs and
    /// height bytes. The entire coinbase input remains within its 100-byte cap.
    pub fn attach_to_coinbase(&self, coinbase: &mut Transaction) -> Result<(), &'static str> {
        if !coinbase.is_coinbase() {
            return Err("commitment requires coinbase");
        }
        let height = self.parent_height.checked_add(1).ok_or("height overflow")?;
        let input = &mut coinbase.inputs[0].unlocking_data;
        if input.len() < 8
            || input[..8] != height.to_le_bytes()
            || input.len() + 40 > 100
            || input[8..].windows(MARKER.len()).any(|part| part == MARKER)
        {
            return Err("invalid coinbase commitment slot");
        }
        input.extend_from_slice(MARKER);
        input.extend_from_slice(self.digest().as_bytes());
        Ok(())
    }
    /// Isolated proposed rule. An independently computed expected parent state
    /// is mandatory. This verifies Merkle authentication and optional canonical
    /// CPU PoW, but does not replace full block/transaction validation.
    pub fn verify_candidate(&self, block: &Block, require_pow: bool) -> Result<(), &'static str> {
        if block.header.height != self.parent_height.checked_add(1).ok_or("height overflow")?
            || block.header.previous_block_hash != self.parent_hash
            || block.header.merkle_root != crate::merkle_root(&block.transactions)
            || (require_pow && !block.header.satisfies_pow())
        {
            return Err("parent/header/Merkle/PoW mismatch");
        }
        let coinbase = block.transactions.first().ok_or("missing coinbase")?;
        if !coinbase.is_coinbase() {
            return Err("first transaction is not coinbase");
        }
        let bytes = &coinbase.inputs[0].unlocking_data;
        if bytes.len() < 48
            || bytes.len() > 100
            || bytes[..8] != block.header.height.to_le_bytes()
            || bytes[bytes.len() - 40..bytes.len() - 32] != MARKER[..]
            || bytes[bytes.len() - 32..] != self.digest().as_bytes()[..]
            || bytes[8..bytes.len() - 40]
                .windows(MARKER.len())
                .any(|part| part == MARKER)
        {
            return Err("missing/duplicate/incorrect parent-state commitment");
        }
        Ok(())
    }
}
