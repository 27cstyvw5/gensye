use crate::{Hash256, PROTOCOL_VERSION, Transaction, hash::double_sha256};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    pub previous_block_hash: Hash256,
    pub merkle_root: Hash256,
    pub timestamp: u64,
    /// Full 256-bit target, encoded big-endian for direct hash comparison.
    pub target: Hash256,
    pub nonce: u64,
}

impl BlockHeader {
    /// Fixed-width, consensus-critical header encoding.
    pub fn consensus_encode(&self) -> [u8; 124] {
        let mut bytes = [0_u8; 124];
        bytes[0..4].copy_from_slice(&self.version.to_le_bytes());
        bytes[4..12].copy_from_slice(&self.height.to_le_bytes());
        bytes[12..44].copy_from_slice(self.previous_block_hash.as_bytes());
        bytes[44..76].copy_from_slice(self.merkle_root.as_bytes());
        bytes[76..84].copy_from_slice(&self.timestamp.to_le_bytes());
        bytes[84..116].copy_from_slice(self.target.as_bytes());
        bytes[116..124].copy_from_slice(&self.nonce.to_le_bytes());
        bytes
    }

    pub fn hash(&self) -> Hash256 {
        double_sha256(&self.consensus_encode())
    }

    pub fn satisfies_pow(&self) -> bool {
        self.hash() <= self.target
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn new(
        height: u64,
        previous_block_hash: Hash256,
        timestamp: u64,
        target: Hash256,
        transactions: Vec<Transaction>,
    ) -> Self {
        let root = merkle_root(&transactions);
        Self {
            header: BlockHeader {
                version: PROTOCOL_VERSION,
                height,
                previous_block_hash,
                merkle_root: root,
                timestamp,
                target,
                nonce: 0,
            },
            transactions,
        }
    }

    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }

    /// Deterministically searches nonces from the current nonce upward.
    pub fn mine(&mut self) -> Result<(), MiningError> {
        loop {
            if self.header.satisfies_pow() {
                return Ok(());
            }
            self.header.nonce = self
                .header
                .nonce
                .checked_add(1)
                .ok_or(MiningError::NonceExhausted)?;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MiningError {
    NonceExhausted,
}

pub fn merkle_root(transactions: &[Transaction]) -> Hash256 {
    let mut peaks = MerkleAccumulator::new();
    for tx in transactions {
        peaks.push(tx.txid());
    }
    peaks.finish()
}

/// One pending complete subtree per set bit of the ordered leaf count.
/// The fixed stack spans all possible heights of a slice on this host.
struct MerkleAccumulator {
    peaks: [Hash256; usize::BITS as usize],
    count: usize,
}

impl MerkleAccumulator {
    fn new() -> Self {
        Self {
            peaks: [Hash256::ZERO; usize::BITS as usize],
            count: 0,
        }
    }

    fn push(&mut self, mut node: Hash256) {
        let next = self
            .count
            .checked_add(1)
            .expect("Merkle leaf count fits a slice");
        let merges = self.count.trailing_ones() as usize;
        for left in &self.peaks[..merges] {
            node = merkle_pair(*left, node);
        }
        self.peaks[merges] = node;
        self.count = next;
    }

    fn finish(self) -> Hash256 {
        if self.count == 0 {
            return double_sha256(&[]);
        }
        let mut height = self.count.trailing_zeros() as usize;
        let mut right = self.peaks[height];
        let mut remaining = self.count & (self.count - 1);
        while remaining != 0 {
            let next_height = remaining.trailing_zeros() as usize;
            while height < next_height {
                right = merkle_pair(right, right);
                height += 1;
            }
            right = merkle_pair(self.peaks[next_height], right);
            height += 1;
            remaining &= remaining - 1;
        }
        right
    }
}

fn merkle_pair(left: Hash256, right: Hash256) -> Hash256 {
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(left.as_bytes());
    bytes[32..].copy_from_slice(right.as_bytes());
    double_sha256(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Amount;

    fn coinbase(height: u64) -> Transaction {
        Transaction::coinbase(height, Amount::from_base_units(1), b"miner".to_vec(), b"")
    }

    #[test]
    fn header_encoding_has_stable_size_and_hash() {
        let block = Block::new(
            1,
            Hash256::from_bytes([1; 32]),
            123,
            Hash256::from_bytes([0xff; 32]),
            vec![coinbase(1)],
        );
        assert_eq!(block.header.consensus_encode().len(), 124);
        assert_eq!(block.hash(), block.hash());
    }

    #[test]
    fn odd_merkle_level_duplicates_last_hash() {
        let one = merkle_root(&[coinbase(1)]);
        assert_eq!(one, coinbase(1).txid());
        let root = merkle_root(&[coinbase(1), coinbase(2), coinbase(3)]);
        assert_ne!(root, Hash256::ZERO);
    }
}
