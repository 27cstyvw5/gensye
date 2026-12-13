use core::fmt;

use crate::{
    Amount, Block, BlockHeader, DevnetPolicy, Hash256, NetworkParams, OutPoint, Transaction,
    TxInput, TxOutput,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObjectDecodeError {
    Truncated,
    TrailingBytes,
    InvalidFlag(u8),
    CountExceeded,
    LengthExceeded,
    LengthOverflow,
    TransactionTooLarge,
    BlockTooLarge,
}

impl fmt::Display for ObjectDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated consensus object"),
            Self::TrailingBytes => f.write_str("trailing bytes in consensus object"),
            Self::InvalidFlag(flag) => write!(f, "invalid optional-outpoint flag {flag}"),
            Self::CountExceeded => f.write_str("consensus object count exceeds configured limit"),
            Self::LengthExceeded => f.write_str("byte string exceeds configured limit"),
            Self::LengthOverflow => f.write_str("wire length does not fit this platform"),
            Self::TransactionTooLarge => f.write_str("transaction exceeds configured size limit"),
            Self::BlockTooLarge => f.write_str("block exceeds configured size limit"),
        }
    }
}

impl std::error::Error for ObjectDecodeError {}

pub fn decode_transaction(
    bytes: &[u8],
    params: &NetworkParams,
) -> Result<Transaction, ObjectDecodeError> {
    if bytes.len() > params.max_transaction_bytes {
        return Err(ObjectDecodeError::TransactionTooLarge);
    }
    let mut reader = Reader::new(bytes);
    let version = reader.u32()?;
    let input_count = reader.count(params.max_transaction_inputs)?;
    let mut inputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let previous_output = match reader.u8()? {
            0 => None,
            1 => Some(OutPoint {
                txid: reader.hash()?,
                output_index: reader.u32()?,
            }),
            flag => return Err(ObjectDecodeError::InvalidFlag(flag)),
        };
        let unlocking_data = reader.bytes(params.max_transaction_bytes)?.to_vec();
        let sequence = reader.u32()?;
        inputs.push(TxInput {
            previous_output,
            unlocking_data,
            sequence,
        });
    }
    let output_count = reader.count(params.max_transaction_outputs)?;
    let mut outputs = Vec::with_capacity(output_count);
    for _ in 0..output_count {
        let value = Amount::from_base_units(reader.u64()?);
        let recipient = reader.bytes(params.max_transaction_bytes)?.to_vec();
        outputs.push(TxOutput { value, recipient });
    }
    let lock_time = reader.u64()?;
    reader.finish()?;
    Ok(Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    })
}

pub(crate) fn encoded_block_len_checked(block: &Block) -> Option<usize> {
    u32::try_from(block.transactions.len()).ok()?;
    block.transactions.iter().try_fold(128_usize, |size, tx| {
        let tx_bytes = tx.encoded_len_checked()?;
        u32::try_from(tx_bytes).ok()?;
        size.checked_add(4)?.checked_add(tx_bytes)
    })
}

pub(crate) fn encoded_block_len(block: &Block) -> usize {
    encoded_block_len_checked(block).expect("unrepresentable block")
}

pub fn encode_block(block: &Block) -> Vec<u8> {
    let size = encoded_block_len(block);
    let mut output = Vec::with_capacity(size);
    output.extend_from_slice(&block.header.consensus_encode());
    put_u32_len(&mut output, block.transactions.len());
    for transaction in &block.transactions {
        let prefix = output.len();
        put_u32_len(&mut output, 0);
        let start = output.len();
        transaction.write_consensus(|chunk| output.extend_from_slice(chunk));
        let length = u32::try_from(output.len() - start).expect("unrepresentable transaction");
        output[prefix..start].copy_from_slice(&length.to_le_bytes());
    }
    debug_assert_eq!(size, output.len());
    output
}

pub fn decode_block(
    bytes: &[u8],
    params: &NetworkParams,
    policy: &DevnetPolicy,
) -> Result<Block, ObjectDecodeError> {
    if bytes.len() > params.max_block_bytes {
        return Err(ObjectDecodeError::BlockTooLarge);
    }
    let mut reader = Reader::new(bytes);
    let header = BlockHeader {
        version: reader.u32()?,
        height: reader.u64()?,
        previous_block_hash: reader.hash()?,
        merkle_root: reader.hash()?,
        timestamp: reader.u64()?,
        target: reader.hash()?,
        nonce: reader.u64()?,
    };
    let count = reader.count(
        params
            .max_block_transactions
            .min(policy.max_block_transactions),
    )?;
    let mut transactions = Vec::with_capacity(count);
    for _ in 0..count {
        let transaction_bytes = reader.bytes(params.max_transaction_bytes)?;
        transactions.push(decode_transaction(transaction_bytes, params)?);
    }
    reader.finish()?;
    Ok(Block {
        header,
        transactions,
    })
}

fn put_u32_len(output: &mut Vec<u8>, length: usize) {
    let length = u32::try_from(length).expect("local encoded object length exceeds u32");
    output.extend_from_slice(&length.to_le_bytes());
}

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn u8(&mut self) -> Result<u8, ObjectDecodeError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, ObjectDecodeError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().expect("fixed slice"),
        ))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, ObjectDecodeError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("fixed slice"),
        ))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, ObjectDecodeError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("fixed slice"),
        ))
    }

    pub(crate) fn hash(&mut self) -> Result<Hash256, ObjectDecodeError> {
        Ok(Hash256::from_bytes(
            self.take(32)?.try_into().expect("fixed slice"),
        ))
    }

    pub(crate) fn count(&mut self, maximum: usize) -> Result<usize, ObjectDecodeError> {
        let count = usize::try_from(self.u32()?).map_err(|_| ObjectDecodeError::LengthOverflow)?;
        if count > maximum {
            return Err(ObjectDecodeError::CountExceeded);
        }
        Ok(count)
    }

    pub(crate) fn bytes(&mut self, maximum: usize) -> Result<&'a [u8], ObjectDecodeError> {
        let length = usize::try_from(self.u32()?).map_err(|_| ObjectDecodeError::LengthOverflow)?;
        if length > maximum {
            return Err(ObjectDecodeError::LengthExceeded);
        }
        self.take(length)
    }

    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], ObjectDecodeError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ObjectDecodeError::LengthOverflow)?;
        let result = self
            .bytes
            .get(self.position..end)
            .ok_or(ObjectDecodeError::Truncated)?;
        self.position = end;
        Ok(result)
    }

    pub(crate) fn finish(self) -> Result<(), ObjectDecodeError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(ObjectDecodeError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_size_counts_each_framed_transaction() {
        let tx = |bytes| Transaction {
            version: 2,
            inputs: vec![TxInput {
                previous_output: Some(OutPoint {
                    txid: Hash256::ZERO,
                    output_index: 42,
                }),
                unlocking_data: vec![0x55; bytes],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: Amount::from_base_units(1),
                recipient: vec![0x22; 20],
            }],
            lock_time: 0,
        };
        let params = NetworkParams::devnet();
        let empty = Block::new(1, Hash256::ZERO, 0, params.pow_limit, Vec::new());
        assert_eq!(encoded_block_len(&empty), 128);
        assert_eq!(encode_block(&empty).len(), 128);

        let block = Block::new(1, Hash256::ZERO, 0, params.pow_limit, vec![tx(0), tx(8_000)]);
        let expected = 128 + 2 * 4 + (20 + 45 + 32) * 2 + 8_000;
        assert_eq!(encoded_block_len(&block), expected);
        assert_eq!(encode_block(&block).len(), expected);
    }
}
