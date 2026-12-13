use core::{borrow::Borrow, fmt};
use sha2::{Digest, Sha256};

use crate::{
    Amount, Hash256, PROTOCOL_VERSION,
    crypto::{COMPACT_SIGNATURE_LENGTH, COMPRESSED_PUBLIC_KEY_LENGTH},
    hash::double_sha256,
};

pub const SIGHASH_ALL: u32 = 1;
pub const UNLOCKING_DATA_VERSION: u8 = 1;
pub(crate) const TRANSACTION_FIXED_BYTES: usize = 20; // version, both counts, lock time
pub(crate) const SPEND_INPUT_FIXED_BYTES: usize = 45; // tag, outpoint, length, sequence
pub(crate) const OUTPUT_FIXED_BYTES: usize = 12; // amount and recipient length

pub const UNLOCKING_DATA_LENGTH: usize =
    1 + COMPACT_SIGNATURE_LENGTH + COMPRESSED_PUBLIC_KEY_LENGTH;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OutPoint {
    pub txid: Hash256,
    pub output_index: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxInput {
    /// `None` is reserved for a coinbase input.
    pub previous_output: Option<OutPoint>,
    pub unlocking_data: Vec<u8>,
    pub sequence: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxOutput {
    pub value: Amount,
    /// A deterministic byte payload standing in for the future locking script.
    pub recipient: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u64,
}

impl Transaction {
    pub fn coinbase(height: u64, reward: Amount, recipient: Vec<u8>, message: &[u8]) -> Self {
        let mut unlocking_data = Vec::with_capacity(8 + message.len());
        unlocking_data.extend_from_slice(&height.to_le_bytes());
        unlocking_data.extend_from_slice(message);

        Self {
            version: PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: None,
                unlocking_data,
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: reward,
                recipient,
            }],
            lock_time: 0,
        }
    }

    /// Constructs the experimental terminal coinbase form. It has exactly one
    /// coinbase input, commits to its block height, and deliberately has no
    /// outputs. Contextual block validation admits it only under the explicit
    /// zero-subsidy, zero-fee terminal activation rule.
    pub fn terminal_coinbase(height: u64) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: None,
                unlocking_data: height.to_le_bytes().to_vec(),
                sequence: u32::MAX,
            }],
            outputs: Vec::new(),
            lock_time: 0,
        }
    }

    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].previous_output.is_none()
    }

    /// Consensus serialization. Integer fields are little-endian and variable
    /// byte arrays/counts use a u32 little-endian length prefix.
    pub fn consensus_encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        self.write_consensus(|chunk| bytes.extend_from_slice(chunk));
        bytes
    }

    pub(crate) fn write_consensus(&self, mut write: impl FnMut(&[u8])) {
        write(&self.version.to_le_bytes());
        write(&wire_len(self.inputs.len()));
        for input in &self.inputs {
            match &input.previous_output {
                Some(outpoint) => {
                    write(&[1]);
                    write(outpoint.txid.as_bytes());
                    write(&outpoint.output_index.to_le_bytes());
                }
                None => write(&[0]),
            }
            write(&wire_len(input.unlocking_data.len()));
            write(&input.unlocking_data);
            write(&input.sequence.to_le_bytes());
        }
        write(&wire_len(self.outputs.len()));
        for output in &self.outputs {
            write(&output.value.as_base_units().to_le_bytes());
            write(&wire_len(output.recipient.len()));
            write(&output.recipient);
        }
        write(&self.lock_time.to_le_bytes());
    }

    pub(crate) fn encoded_len(&self) -> usize {
        self.encoded_len_checked().expect("unrepresentable transaction")
    }

    /// Counts exactly the bytes written by consensus_encode, including all prefixes.
    /// None means that a wire count, a byte field, or the host length is unrepresentable.
    pub(crate) fn encoded_len_checked(&self) -> Option<usize> {
        self.encoded_len_with_unlocking_lengths(|_, input| input.unlocking_data.len())
    }

    pub(crate) fn encoded_len_with_unlocking_lengths(
        &self,
        unlocking_length: impl Fn(usize, &TxInput) -> usize,
    ) -> Option<usize> {
        u32::try_from(self.inputs.len()).ok()?;
        u32::try_from(self.outputs.len()).ok()?;
        let mut bytes = TRANSACTION_FIXED_BYTES;
        for (index, input) in self.inputs.iter().enumerate() {
            let fixed = if input.previous_output.is_some() {
                SPEND_INPUT_FIXED_BYTES
            } else {
                9 // tag, length, sequence
            };
            bytes = checked_wire_field(bytes, fixed, unlocking_length(index, input))?;
        }
        for output in &self.outputs {
            bytes = checked_wire_field(bytes, OUTPUT_FIXED_BYTES, output.recipient.len())?;
        }
        Some(bytes)
    }

    pub fn txid(&self) -> Hash256 {
        let mut first = Sha256::new();
        self.write_consensus(|chunk| first.update(chunk));
        Hash256::from_bytes(Sha256::digest(first.finalize()).into())
    }

    pub fn total_output_value(&self) -> Option<Amount> {
        self.outputs
            .iter()
            .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value))
    }

    /// Creates the only supported v0.2 signing preimage. Signature bytes are
    /// excluded; every referenced output is committed explicitly.
    pub fn signing_preimage(
        &self,
        input_index: usize,
        previous_outputs: &[TxOutput],
        network_magic: [u8; 4],
    ) -> Result<Vec<u8>, SigningError> {
        if input_index >= self.inputs.len() {
            return Err(SigningError::InputIndexOutOfRange);
        }

        let mut bytes = Vec::new();
        self.write_signing_prefix(previous_outputs, network_magic, |chunk| {
            bytes.extend_from_slice(chunk);
        })?;
        bytes.extend_from_slice(&signing_suffix(input_index)?);
        Ok(bytes)
    }

    pub(crate) fn write_signing_prefix(
        &self,
        previous_outputs: &[impl Borrow<TxOutput>],
        network_magic: [u8; 4],
        mut write: impl FnMut(&[u8]),
    ) -> Result<(), SigningError> {
        if previous_outputs.len() != self.inputs.len() {
            return Err(SigningError::PreviousOutputCountMismatch);
        }

        write(b"GENSYE-SIGHASH-ALL-V1");
        write(&network_magic);
        write(&self.version.to_le_bytes());
        write(&wire_len(self.inputs.len()));
        for (input, previous_output) in self.inputs.iter().zip(previous_outputs) {
            let outpoint = input
                .previous_output
                .as_ref()
                .ok_or(SigningError::CoinbaseInput)?;
            write(outpoint.txid.as_bytes());
            write(&outpoint.output_index.to_le_bytes());
            write_signing_output(&mut write, previous_output.borrow());
            write(&input.sequence.to_le_bytes());
        }
        write(&wire_len(self.outputs.len()));
        for output in &self.outputs {
            write_signing_output(&mut write, output);
        }
        write(&self.lock_time.to_le_bytes());
        Ok(())
    }

    /// Computes one signing digest through the complete serialized preimage.
    pub fn signing_digest(
        &self,
        input_index: usize,
        previous_outputs: &[TxOutput],
        network_magic: [u8; 4],
    ) -> Result<Hash256, SigningError> {
        self.signing_preimage(input_index, previous_outputs, network_magic)
            .map(|bytes| double_sha256(&bytes))
    }

    pub(crate) fn signing_digests<'a, T: Borrow<TxOutput>>(
        &'a self,
        previous_outputs: &'a [T],
        network_magic: [u8; 4],
    ) -> SigningDigests<'a, T> {
        SigningDigests {
            transaction: self,
            previous_outputs,
            network_magic,
            prefix: None,
        }
    }
}

/// Shares a live first-hash state for a single immutable signing context.
/// The first digest call prepares the prefix, so callers can retain their
/// per-input checks before requesting a digest.
pub(crate) struct SigningDigests<'a, T> {
    transaction: &'a Transaction,
    previous_outputs: &'a [T],
    network_magic: [u8; 4],
    prefix: Option<Sha256>,
}

impl<T: Borrow<TxOutput>> SigningDigests<'_, T> {
    pub(crate) fn digest(&mut self, input_index: usize) -> Result<Hash256, SigningError> {
        if input_index >= self.transaction.inputs.len() {
            return Err(SigningError::InputIndexOutOfRange);
        }
        let mut first = if let Some(prefix) = &self.prefix {
            prefix.clone()
        } else {
            let mut first = Sha256::new();
            self.transaction.write_signing_prefix(
                self.previous_outputs,
                self.network_magic,
                |chunk| first.update(chunk),
            )?;
            if self.transaction.inputs.len() > 1 {
                // Clone the whole context, including partial bytes and length.
                self.prefix = Some(first.clone());
            }
            first
        };
        first.update(signing_suffix(input_index)?);
        Ok(Hash256::from_bytes(Sha256::digest(first.finalize()).into()))
    }
}

fn write_signing_output(write: &mut impl FnMut(&[u8]), output: &TxOutput) {
    write(&output.value.as_base_units().to_le_bytes());
    write(&wire_len(output.recipient.len()));
    write(&output.recipient);
}

fn signing_suffix(input_index: usize) -> Result<[u8; 8], SigningError> {
    let index = u32::try_from(input_index).map_err(|_| SigningError::InputIndexOutOfRange)?;
    let mut suffix = [0; 8];
    suffix[..4].copy_from_slice(&index.to_le_bytes());
    suffix[4..].copy_from_slice(&SIGHASH_ALL.to_le_bytes());
    Ok(suffix)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnlockingData {
    pub signature: [u8; COMPACT_SIGNATURE_LENGTH],
    pub public_key: [u8; COMPRESSED_PUBLIC_KEY_LENGTH],
}

impl UnlockingData {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(UNLOCKING_DATA_LENGTH);
        bytes.push(UNLOCKING_DATA_VERSION);
        bytes.extend_from_slice(&self.signature);
        bytes.extend_from_slice(&self.public_key);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SigningError> {
        if bytes.len() != UNLOCKING_DATA_LENGTH || bytes[0] != UNLOCKING_DATA_VERSION {
            return Err(SigningError::MalformedUnlockingData);
        }
        let signature = bytes[1..1 + COMPACT_SIGNATURE_LENGTH]
            .try_into()
            .expect("signature slice length is checked");
        let public_key = bytes[1 + COMPACT_SIGNATURE_LENGTH..]
            .try_into()
            .expect("public-key slice length is checked");
        Ok(Self {
            signature,
            public_key,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningError {
    InputIndexOutOfRange,
    PreviousOutputCountMismatch,
    CoinbaseInput,
    MalformedUnlockingData,
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputIndexOutOfRange => f.write_str("signing input index is out of range"),
            Self::PreviousOutputCountMismatch => {
                f.write_str("previous output count does not match transaction inputs")
            }
            Self::CoinbaseInput => f.write_str("coinbase inputs cannot be signed"),
            Self::MalformedUnlockingData => f.write_str("malformed input unlocking data"),
        }
    }
}

impl std::error::Error for SigningError {}

fn checked_wire_field(total: usize, fixed_bytes: usize, payload: usize) -> Option<usize> {
    u32::try_from(payload).ok()?;
    total.checked_add(fixed_bytes)?.checked_add(payload)
}

#[cfg(test)]
#[test]
fn wire_field_length_rejects_host_and_wire_overflow() {
    assert_eq!(checked_wire_field(usize::MAX, 1, 0), None);
    assert_eq!(checked_wire_field(usize::MAX - 1, 1, 1), None);
    if let Some(first_unrepresentable) = (u32::MAX as usize).checked_add(1) {
        assert_eq!(checked_wire_field(0, 0, first_unrepresentable), None);
    }
}

fn wire_len(len: usize) -> [u8; 4] {
    u32::try_from(len)
        .expect("consensus collection length exceeds u32")
        .to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coinbase_encoding_and_txid_are_deterministic() {
        let transaction = Transaction::coinbase(
            42,
            Amount::from_base_units(5_000_000_000),
            b"miner".to_vec(),
            b"test",
        );
        assert!(transaction.is_coinbase());
        assert_eq!(
            transaction.consensus_encode(),
            transaction.consensus_encode()
        );
        assert_eq!(transaction.txid(), transaction.txid());
    }

    #[test]
    fn regular_input_is_not_coinbase() {
        let transaction = Transaction {
            version: PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(OutPoint {
                    txid: Hash256::from_bytes([1; 32]),
                    output_index: 0,
                }),
                unlocking_data: Vec::new(),
                sequence: 0,
            }],
            outputs: Vec::new(),
            lock_time: 0,
        };
        assert!(!transaction.is_coinbase());
    }
}

#[cfg(test)]
#[path = "../tests/support/prefix.rs"]
mod prefix_tests;
