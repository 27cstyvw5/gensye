//! The single, owner-authorized JANUS II genesis transition.
use crate::{Amount, OutPoint, PqOutputCondition, Transaction, TransactionError};

pub const MAINNET_FOUNDER_MIGRATION_HEIGHT: u64 = 100;
pub const MAINNET_FOUNDER_MIGRATION_MAX_FEE_BASE_UNITS: u64 = 100_000_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FounderMigration {
    pub outpoint: OutPoint,
    pub height: u64,
    pub allocation: Amount,
    pub max_fee: Amount,
    pub classical_public_key_hash: [u8; 20],
}

impl FounderMigration {
    /// Normal UTXO validation still checks maturity, ECDSA and double spends.
    pub fn validate_transaction(
        &self,
        transaction: &Transaction,
    ) -> Result<Amount, TransactionError> {
        if transaction.version != crate::PROTOCOL_VERSION
            || transaction.lock_time != 0
            || transaction.inputs.len() != 1
            || transaction.inputs[0].previous_output.as_ref() != Some(&self.outpoint)
            || transaction.outputs.len() != 1
            || transaction.inputs[0].sequence != u32::MAX
        {
            return Err(TransactionError::InvalidFounderMigration);
        }
        match PqOutputCondition::decode(&transaction.outputs[0].recipient) {
            Ok(PqOutputCondition::Hybrid {
                classical_public_key_hash,
                ..
            }) if classical_public_key_hash == self.classical_public_key_hash => {}
            _ => return Err(TransactionError::InvalidFounderMigration),
        }
        let value = transaction.outputs[0].value;
        if value == Amount::ZERO {
            return Err(TransactionError::InvalidFounderMigration);
        }
        let fee = self
            .allocation
            .checked_sub(value)
            .ok_or(TransactionError::InvalidFounderMigration)?;
        if fee > self.max_fee {
            return Err(TransactionError::InvalidFounderMigration);
        }
        Ok(fee)
    }

    pub fn validate_block(&self, block: &crate::Block) -> Result<(), TransactionError> {
        if block.header.height == self.height
            && !block.transactions.iter().skip(1).any(|tx| {
                tx.inputs
                    .iter()
                    .any(|input| input.previous_output.as_ref() == Some(&self.outpoint))
            })
        {
            return Err(TransactionError::FounderMigrationRequired);
        }
        Ok(())
    }

    pub(crate) fn encode_profile(&self, encoded: &mut Vec<u8>) {
        encoded.extend_from_slice(self.outpoint.txid.as_bytes());
        encoded.extend_from_slice(&self.outpoint.output_index.to_le_bytes());
        encoded.extend_from_slice(&self.height.to_le_bytes());
        encoded.extend_from_slice(&self.allocation.as_base_units().to_le_bytes());
        encoded.extend_from_slice(&self.max_fee.as_base_units().to_le_bytes());
        encoded.extend_from_slice(&self.classical_public_key_hash);
    }
}
