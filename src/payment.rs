//! Wallet policy for an offline review and signing file. This file is not a
//! consensus object and its referenced outputs are claims from the preparer.

use std::collections::BTreeSet;
use std::fmt;

use crate::{
    Address, Amount, Blockchain, DEVNET_DUST_LIMIT, Hash256, NetworkParams, OutPoint,
    PublicKeyHash, Transaction, TxInput, TxOutput, UtxoEntry, Wallet,
    network::decode_transaction,
    post_quantum::{PqOutputCondition, classify_output_ownership},
    rpc::{hex_decode, hex_encode},
};

const HEADER: &str = "GENSYE-PAYMENT-V1";
const MAX_FILE_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payment {
    pub network_id: String,
    pub tip: Hash256,
    pub spend_height: u64,
    pub transaction: Transaction,
    /// In the same order as the transaction inputs.
    pub references: Vec<UtxoEntry>,
}

#[derive(Debug)]
pub struct PaymentError(pub &'static str);

impl fmt::Display for PaymentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for PaymentError {}

fn invalid(reason: &'static str) -> PaymentError {
    PaymentError(reason)
}

impl Payment {
    /// Watch-only construction for existing ML-DSA-65 and AND-hybrid owners.
    /// Conditions are public commitments, never transport or spending secrets.
    pub fn prepare_post_quantum(
        owners: &[PqOutputCondition],
        destination: &PqOutputCondition,
        amount: Amount,
        requested_fee: Amount,
        chain: &Blockchain,
    ) -> Result<Self, PaymentError> {
        let params = chain.params();
        let height = chain
            .height()
            .checked_add(1)
            .ok_or(invalid("chain height overflow"))?;
        if owners.is_empty() || amount < DEVNET_DUST_LIMIT || !params.post_quantum_active_at(height)
        {
            return Err(invalid("invalid or inactive PQ payment"));
        }
        let required = amount
            .checked_add(requested_fee)
            .ok_or(invalid("payment amount overflow"))?;
        let owned: BTreeSet<Vec<u8>> = owners.iter().map(PqOutputCondition::recipient).collect();
        let mut candidates: Vec<_> = chain
            .utxos()
            .iter()
            .filter(|(_, entry)| {
                owned.contains(&entry.output.recipient) && mature(entry, height, params)
            })
            .collect();
        candidates
            .sort_by(|(a, x), (b, y)| x.block_height.cmp(&y.block_height).then_with(|| a.cmp(b)));
        let mut selected = Vec::new();
        let mut total = Amount::ZERO;
        for (outpoint, entry) in candidates {
            total = total
                .checked_add(entry.output.value)
                .ok_or(invalid("input amount overflow"))?;
            selected.push((outpoint.clone(), entry.clone()));
            if total >= required {
                break;
            }
        }
        if total < required {
            return Err(invalid("insufficient mature confirmed funds"));
        }
        let change = total
            .checked_sub(required)
            .ok_or(invalid("payment amount underflow"))?;
        let mut outputs = vec![TxOutput {
            value: amount,
            recipient: destination.recipient(),
        }];
        if change >= DEVNET_DUST_LIMIT {
            outputs.push(TxOutput {
                value: change,
                recipient: selected[0].1.output.recipient.clone(),
            });
        }
        let payment = Self {
            network_id: params.network_id.to_owned(),
            tip: chain.tip().hash(),
            spend_height: height,
            transaction: Transaction {
                version: crate::PROTOCOL_VERSION,
                inputs: selected
                    .iter()
                    .map(|(outpoint, _)| TxInput {
                        previous_output: Some(outpoint.clone()),
                        unlocking_data: Vec::new(),
                        sequence: u32::MAX,
                    })
                    .collect(),
                outputs,
                lock_time: 0,
            },
            references: selected.into_iter().map(|(_, entry)| entry).collect(),
        };
        payment.validate(params)?;
        Ok(payment)
    }

    /// Atomic offline authorization. The independently supplied destination,
    /// amount and fee ceiling must match the imported file exactly.
    pub fn sign_post_quantum(
        &mut self,
        wallet: &crate::PqWallet,
        classical_keys: &[crate::KeyPair],
        destination: &PqOutputCondition,
        amount: Amount,
        maximum_fee: Amount,
        params: &NetworkParams,
    ) -> Result<Amount, PaymentError> {
        self.sign_post_quantum_with_preference(
            wallet, classical_keys, destination, amount, maximum_fee, params,
            crate::group::AuthorizationPreference::Automatic,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_post_quantum_with_preference(
        &mut self,
        wallet: &crate::PqWallet,
        classical_keys: &[crate::KeyPair],
        destination: &PqOutputCondition,
        amount: Amount,
        maximum_fee: Amount,
        params: &NetworkParams,
        preference: crate::group::AuthorizationPreference,
    ) -> Result<Amount, PaymentError> {
        let fee = self.validate(params)?;
        if self.transaction.outputs[0].recipient != destination.recipient()
            || self.transaction.outputs[0].value != amount
            || fee > maximum_fee
            || self
                .transaction
                .inputs
                .iter()
                .any(|input| !input.unlocking_data.is_empty())
            || self.references.iter().any(|entry| {
                PqOutputCondition::decode(&entry.output.recipient)
                    .map_or(true, |condition| !wallet.owns_condition(&condition))
            })
        {
            return Err(invalid(
                "payment differs from approved destination, amount, fee, or wallet",
            ));
        }
        let previous: Vec<_> = self
            .references
            .iter()
            .map(|entry| entry.output.clone())
            .collect();
        let mut candidate = self.clone();
        wallet
            .sign_transaction_for_height(
                &mut candidate.transaction, &previous, classical_keys, self.spend_height, params, preference,
            )
            .map_err(|_| invalid("PQ or hybrid payment signing failed"))?;
        candidate.verify_signed(params)?;
        self.transaction = candidate.transaction;
        Ok(fee)
    }
    /// Prepares only the source-bound founder outpoint migration. Preparation
    /// reads confirmed public chain state; signing is a separate local step.
    pub fn prepare_founder_migration(
        destination: &crate::HybridAddress,
        fee: Amount,
        chain: &Blockchain,
    ) -> Result<Self, PaymentError> {
        let params = chain.params();
        let rule = params
            .founder_migration
            .as_ref()
            .ok_or(invalid("founder migration is not defined for this profile"))?;
        if destination.network_prefix() != params.address_prefix || chain.height() >= rule.height {
            return Err(invalid(
                "wrong migration network or migration height already reached",
            ));
        }
        let reference = chain
            .utxos()
            .get(&rule.outpoint)
            .ok_or(invalid("founder allocation is not unspent"))?
            .clone();
        let value = rule
            .allocation
            .checked_sub(fee)
            .ok_or(invalid("fee exceeds allocation"))?;
        let transaction = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(rule.outpoint.clone()),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value,
                recipient: destination.condition().recipient(),
            }],
            lock_time: 0,
        };
        let payment = Self {
            network_id: params.network_id.to_owned(),
            tip: chain.tip().hash(),
            spend_height: rule.height,
            transaction,
            references: vec![reference],
        };
        payment.validate(params)?;
        Ok(payment)
    }

    fn validate_founder_migration(&self, params: &NetworkParams) -> Result<Amount, PaymentError> {
        let rule = params
            .founder_migration
            .as_ref()
            .ok_or(invalid("founder migration is not defined"))?;
        if self.network_id != params.network_id
            || self.spend_height != rule.height
            || self.references.len() != 1
        {
            return Err(invalid(
                "founder migration identity, height or reference mismatch",
            ));
        }
        let reference = &self.references[0];
        if !reference.is_coinbase
            || reference.block_height != 0
            || reference.output.value != rule.allocation
            || reference.output.recipient != rule.classical_public_key_hash
            || !mature(reference, rule.height, params)
        {
            return Err(invalid(
                "founder migration reference differs from original allocation",
            ));
        }
        rule.validate_transaction(&self.transaction)
            .map_err(|_| invalid("founder migration violates source-bound transaction rules"))
    }

    /// Signs only the reviewed hybrid receiver and fee, under the new network
    /// signing domain. Loading historical encrypted custody is the caller's
    /// explicit responsibility; this does not change any wallet file.
    pub fn sign_founder_migration(
        &mut self,
        wallet: &Wallet,
        destination: &crate::HybridAddress,
        maximum_fee: Amount,
        params: &NetworkParams,
    ) -> Result<Amount, PaymentError> {
        let fee = self.validate_founder_migration(params)?;
        if destination.network_prefix() != params.address_prefix
            || self.transaction.outputs[0].recipient != destination.condition().recipient()
            || fee > maximum_fee
            || self
                .transaction
                .inputs
                .iter()
                .any(|input| !input.unlocking_data.is_empty())
        {
            return Err(invalid(
                "founder migration differs from approved destination or fee",
            ));
        }
        let previous = vec![self.references[0].output.clone()];
        let mut signed = self.clone();
        wallet
            .sign_transaction(&mut signed.transaction, &previous, params)
            .map_err(|_| invalid("founder migration signing failed"))?;
        signed.verify_signed(params)?;
        self.transaction = signed.transaction;
        Ok(fee)
    }

    /// Uses only public addresses and a validated chain's UTXO set. No key is
    /// needed on the online preparer.
    pub fn prepare(
        addresses: &[Address],
        destination: &Address,
        amount: Amount,
        requested_fee: Amount,
        chain: &Blockchain,
    ) -> Result<Self, PaymentError> {
        let params = chain.params();
        let spend_height = chain
            .height()
            .checked_add(1)
            .ok_or(invalid("chain height overflow"))?;
        if addresses.is_empty()
            || addresses
                .iter()
                .any(|address| address.version() != params.address_prefix)
        {
            return Err(invalid("wallet has no valid network addresses"));
        }
        if destination.version() != params.address_prefix {
            return Err(invalid("destination belongs to another network"));
        }
        if amount < DEVNET_DUST_LIMIT {
            return Err(invalid("payment is below the wallet dust limit"));
        }
        let required = amount
            .checked_add(requested_fee)
            .ok_or(invalid("payment amount overflow"))?;
        let owners: BTreeSet<_> = addresses.iter().map(Address::public_key_hash).collect();
        let mut candidates: Vec<_> = chain
            .utxos()
            .iter()
            .filter(|(_, entry)| {
                PublicKeyHash::from_recipient_bytes(&entry.output.recipient)
                    .is_ok_and(|hash| owners.contains(&hash))
                    && mature(entry, spend_height, params)
            })
            .collect();
        candidates.sort_by(|(left_outpoint, left), (right_outpoint, right)| {
            left.block_height
                .cmp(&right.block_height)
                .then_with(|| left_outpoint.cmp(right_outpoint))
        });
        let mut selected = Vec::new();
        let mut total = Amount::ZERO;
        for (outpoint, entry) in candidates {
            total = total
                .checked_add(entry.output.value)
                .ok_or(invalid("input amount overflow"))?;
            selected.push((outpoint.clone(), entry.clone()));
            if total >= required {
                break;
            }
        }
        if total < required {
            return Err(invalid("insufficient mature confirmed funds"));
        }
        let change = total
            .checked_sub(required)
            .ok_or(invalid("payment amount underflow"))?;
        let mut outputs = vec![TxOutput {
            value: amount,
            recipient: destination.public_key_hash().as_bytes().to_vec(),
        }];
        if change >= DEVNET_DUST_LIMIT {
            outputs.push(TxOutput {
                value: change,
                recipient: selected[0].1.output.recipient.clone(),
            });
        }
        let payment = Self {
            network_id: params.network_id.to_owned(),
            tip: chain.tip().hash(),
            spend_height,
            transaction: Transaction {
                version: crate::PROTOCOL_VERSION,
                inputs: selected
                    .iter()
                    .map(|(outpoint, _)| TxInput {
                        previous_output: Some(outpoint.clone()),
                        unlocking_data: Vec::new(),
                        sequence: u32::MAX,
                    })
                    .collect(),
                outputs,
                lock_time: 0,
            },
            references: selected.into_iter().map(|(_, entry)| entry).collect(),
        };
        payment.validate(params)?;
        Ok(payment)
    }

    /// Checks every claimed reference and all payment accounting. Offline
    /// callers must still trust the source of the referenced-output claims.
    pub fn validate(&self, params: &NetworkParams) -> Result<Amount, PaymentError> {
        self.validate_authorization(params, true)
    }

    pub(crate) fn validate_ordinary(&self, params: &NetworkParams) -> Result<Amount, PaymentError> {
        self.validate_authorization(params, false)
    }

    fn validate_authorization(
        &self, params: &NetworkParams, allow_group: bool,
    ) -> Result<Amount, PaymentError> {
        if params.founder_migration.as_ref().is_some_and(|rule| {
            self.transaction
                .inputs
                .iter()
                .any(|input| input.previous_output.as_ref() == Some(&rule.outpoint))
        }) {
            return self.validate_founder_migration(params);
        }
        if self.network_id != params.network_id {
            return Err(invalid("payment belongs to another network"));
        }
        let tx = &self.transaction;
        if tx.version != crate::PROTOCOL_VERSION
            || tx.lock_time != 0
            || tx.inputs.is_empty()
            || tx.inputs.len() != self.references.len()
            || tx.inputs.len() > params.max_transaction_inputs
            || tx.outputs.is_empty()
            || tx.outputs.len() > 2
            || tx.consensus_encode().len() > params.max_transaction_bytes
        {
            return Err(invalid("payment transaction shape is invalid"));
        }
        if self.encode().len() > MAX_FILE_BYTES {
            return Err(invalid("payment file is too large"));
        }
        let mut seen = BTreeSet::<OutPoint>::new();
        let mut input_total = Amount::ZERO;
        let mut owner_hashes = BTreeSet::new();
        let mut pq_cost = 0usize;
        let grouped = crate::group::is_grouped(tx);
        if grouped {
            if !allow_group {
                return Err(invalid("payment requires ordinary authorization"));
            }
            let witness = crate::group::Witness::decode(tx)
                .map_err(|_| invalid("malformed GROUP authorization"))?;
            witness.check_height(self.spend_height, params)
                .map_err(|_| invalid("invalid GROUP authorization budget or height"))?;
        }
        let unsigned_same_owner_group = allow_group
            && params.group_active_at(self.spend_height)
            && self.references.len() > 1
            && PqOutputCondition::decode(&self.references[0].output.recipient).is_ok()
            && self.references.iter().all(|entry| {
                entry.output.recipient == self.references[0].output.recipient
            })
            && tx.inputs.iter().all(|input| input.unlocking_data.is_empty());
        for (input, entry) in tx.inputs.iter().zip(&self.references) {
            let outpoint = input
                .previous_output
                .as_ref()
                .ok_or(invalid("coinbase input in payment"))?;
            if !seen.insert(outpoint.clone())
                || input.sequence != u32::MAX
                || !mature(entry, self.spend_height, params)
                || entry.block_height >= self.spend_height
                || entry.output.value == Amount::ZERO
            {
                return Err(invalid("duplicate, immature, or malformed payment input"));
            }
            classify_output_ownership(&entry.output.recipient)
                .map_err(|_| invalid("malformed referenced output recipient"))?;
            if let Ok(condition) = PqOutputCondition::decode(&entry.output.recipient) {
                if !params.post_quantum_active_at(self.spend_height) {
                    return Err(invalid("PQ authorization is not active"));
                }
                if condition.authorization_suite().required_components
                    & crate::post_quantum::AUTHORIZATION_COMPONENT_SLH_DSA_SHA2_128S
                    != 0
                    && !params.post_quantum_slh_dsa_active_at(self.spend_height)
                {
                    return Err(invalid("SLH ownership not active"));
                }
                pq_cost = pq_cost
                    .checked_add(condition.verification_cost())
                    .ok_or(invalid("PQ authorization budget overflow"))?;
                if !grouped && !unsigned_same_owner_group
                    && pq_cost > params.max_post_quantum_inputs_at(self.spend_height)
                {
                    return Err(invalid("PQ authorization budget exceeded"));
                }
            } else if params.post_quantum_mandatory_spending_active_at(self.spend_height) {
                return Err(invalid("classical spending is disabled by this profile"));
            }
            owner_hashes.insert(entry.output.recipient.clone());
            input_total = input_total
                .checked_add(entry.output.value)
                .ok_or(invalid("input amount overflow"))?;
        }
        crate::utxo::validate_outputs(&tx.outputs, params, self.spend_height)
            .map_err(|_| invalid("inactive, unsupported or unspendable output"))?;
        let mut output_total = Amount::ZERO;
        for output in &tx.outputs {
            if output.value < DEVNET_DUST_LIMIT {
                return Err(invalid("payment output is below the wallet dust limit"));
            }
            classify_output_ownership(&output.recipient)
                .map_err(|_| invalid("malformed payment output recipient"))?;
            if params.post_quantum_new_outputs_required_at(self.spend_height)
                && PqOutputCondition::decode(&output.recipient).is_err()
            {
                return Err(invalid("new outputs require PQ ownership"));
            }
            output_total = output_total
                .checked_add(output.value)
                .ok_or(invalid("output amount overflow"))?;
        }
        if tx.outputs.len() == 2 {
            if !owner_hashes.contains(&tx.outputs[1].recipient) {
                return Err(invalid("change is not returned to an input owner"));
            }
        }
        input_total
            .checked_sub(output_total)
            .ok_or(invalid("outputs exceed inputs"))
    }

    pub fn sign(
        &mut self,
        wallet: &Wallet,
        destination: &Address,
        amount: Amount,
        maximum_fee: Amount,
        params: &NetworkParams,
    ) -> Result<Amount, PaymentError> {
        let fee = self.validate(params)?;
        if destination.version() != params.address_prefix
            || self.transaction.outputs[0].recipient != destination.public_key_hash().as_bytes()
            || self.transaction.outputs[0].value != amount
            || fee > maximum_fee
            || self
                .transaction
                .inputs
                .iter()
                .any(|input| !input.unlocking_data.is_empty())
            || self.references.iter().any(|entry| {
                !PublicKeyHash::from_recipient_bytes(&entry.output.recipient)
                    .is_ok_and(|hash| wallet.owns(hash))
            })
        {
            return Err(invalid(
                "payment differs from approved destination, amount, fee, or wallet",
            ));
        }
        let previous: Vec<_> = self
            .references
            .iter()
            .map(|entry| entry.output.clone())
            .collect();
        let mut signed = self.transaction.clone();
        wallet
            .sign_transaction(&mut signed, &previous, params)
            .map_err(|_| invalid("payment signing failed"))?;
        let mut candidate = self.clone();
        candidate.transaction = signed;
        candidate.verify_signed(params)?;
        self.transaction = candidate.transaction;
        Ok(fee)
    }

    pub fn verify_signed(&self, params: &NetworkParams) -> Result<Amount, PaymentError> {
        let fee = self.validate(params)?;
        // Reuse consensus authorization against the explicitly claimed prior
        // outputs. This verifies signatures and policy, not source authenticity.
        let entries = self
            .transaction
            .inputs
            .iter()
            .zip(&self.references)
            .map(|(input, entry)| {
                (
                    input.previous_output.clone().expect("validated input"),
                    entry.clone(),
                )
            })
            .collect();
        let claimed =
            crate::UtxoSet::from_parts(entries, BTreeSet::new(), BTreeSet::new(), Amount::ZERO);
        let checked = claimed
            .transaction_fee(&self.transaction, self.spend_height, params)
            .map_err(|_| invalid("invalid payment authorization or consensus policy"))?;
        if checked != fee {
            return Err(invalid("payment fee mismatch"));
        }
        Ok(fee)
    }
    pub fn encode(&self) -> String {
        let mut lines = vec![
            HEADER.to_owned(),
            self.network_id.clone(),
            self.tip.to_string(),
            self.spend_height.to_string(),
            hex_encode(&self.transaction.consensus_encode()),
        ];
        for entry in &self.references {
            lines.push(format!(
                "{}:{}:{}:{}",
                entry.output.value.as_base_units(),
                hex_encode(&entry.output.recipient),
                u8::from(entry.is_coinbase),
                entry.block_height
            ));
        }
        lines.join("\n") + "\n"
    }

    pub fn decode(text: &str, params: &NetworkParams) -> Result<Self, PaymentError> {
        if text.len() > MAX_FILE_BYTES {
            return Err(invalid("payment file is too large"));
        }
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(invalid("unsupported payment file"));
        }
        let network_id = lines.next().ok_or(invalid("missing network"))?.to_owned();
        let tip = Hash256::from_hex(lines.next().ok_or(invalid("missing chain tip"))?)
            .map_err(|_| invalid("invalid chain tip"))?;
        let spend_height = lines
            .next()
            .ok_or(invalid("missing spend height"))?
            .parse()
            .map_err(|_| invalid("invalid spend height"))?;
        let transaction = decode_transaction(
            &hex_decode(lines.next().ok_or(invalid("missing transaction"))?)
                .map_err(|_| invalid("invalid transaction hex"))?,
            params,
        )
        .map_err(|_| invalid("invalid transaction encoding"))?;
        let mut references = Vec::new();
        for line in lines {
            if references.len() >= params.max_transaction_inputs {
                return Err(invalid("too many referenced outputs"));
            }
            let parts: Vec<_> = line.split(':').collect();
            if parts.len() != 4 {
                return Err(invalid("malformed referenced output"));
            }
            let value = parts[0]
                .parse()
                .map_err(|_| invalid("invalid referenced value"))?;
            let recipient =
                hex_decode(parts[1]).map_err(|_| invalid("invalid referenced recipient"))?;
            let is_coinbase = match parts[2] {
                "0" => false,
                "1" => true,
                _ => return Err(invalid("invalid coinbase flag")),
            };
            let block_height = parts[3]
                .parse()
                .map_err(|_| invalid("invalid referenced height"))?;
            references.push(UtxoEntry {
                output: TxOutput {
                    value: Amount::from_base_units(value),
                    recipient,
                },
                is_coinbase,
                block_height,
            });
        }
        let payment = Self {
            network_id,
            tip,
            spend_height,
            transaction,
            references,
        };
        payment.validate(params)?;
        Ok(payment)
    }
}

fn mature(entry: &UtxoEntry, spend_height: u64, params: &NetworkParams) -> bool {
    !entry.is_coinbase
        || entry
            .block_height
            .checked_add(params.coinbase_maturity)
            .is_some_and(|height| spend_height >= height)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Blockchain, KeyPair};

    fn setup() -> (NetworkParams, Blockchain, Wallet, Wallet) {
        let params = NetworkParams::devnet();
        let sender = Wallet::create(&params).unwrap();
        let receiver = Wallet::create(&params).unwrap();
        let mut chain = Blockchain::new(params.clone());
        chain
            .mine_to(sender.primary_address().unwrap().public_key_hash())
            .unwrap();
        chain.mine_next_block().unwrap();
        (params, chain, sender, receiver)
    }

    fn prepared() -> (NetworkParams, Blockchain, Wallet, Wallet, Payment) {
        let (params, chain, sender, receiver) = setup();
        let payment = Payment::prepare(
            &sender.addresses().cloned().collect::<Vec<_>>(),
            receiver.primary_address().unwrap(),
            Amount::from_base_units(1_000_000),
            Amount::from_base_units(1_000),
            &chain,
        )
        .unwrap();
        (params, chain, sender, receiver, payment)
    }

    #[test]
    fn offline_payment_round_trip_and_consensus_fee() {
        let (params, chain, sender, receiver, payment) = prepared();
        assert!(
            payment
                .transaction
                .inputs
                .iter()
                .all(|input| input.unlocking_data.is_empty())
        );
        let encoded = payment.encode();
        let mut decoded = Payment::decode(&encoded, &params).unwrap();
        assert_eq!(decoded, payment);
        let fee = decoded
            .sign(
                &sender,
                receiver.primary_address().unwrap(),
                Amount::from_base_units(1_000_000),
                Amount::from_base_units(1_000),
                &params,
            )
            .unwrap();
        assert_eq!(fee, Amount::from_base_units(1_000));
        assert_eq!(decoded.verify_signed(&params).unwrap(), fee);
        let verified = Payment::decode(&decoded.encode(), &params).unwrap();
        assert_eq!(verified.transaction.txid(), decoded.transaction.txid());
        assert_eq!(
            chain
                .utxos()
                .transaction_fee(&verified.transaction, chain.height() + 1, &params)
                .unwrap(),
            fee
        );
    }

    #[test]
    fn offline_signer_rejects_changed_intent_and_incomplete_references() {
        let (params, _, sender, receiver, payment) = prepared();
        let mut wrong_amount = payment.clone();
        assert!(
            wrong_amount
                .sign(
                    &sender,
                    receiver.primary_address().unwrap(),
                    Amount::from_base_units(2_000_000),
                    Amount::from_base_units(1_000),
                    &params
                )
                .is_err()
        );
        let mut low_fee = payment.clone();
        assert!(
            low_fee
                .sign(
                    &sender,
                    receiver.primary_address().unwrap(),
                    Amount::from_base_units(1_000_000),
                    Amount::ZERO,
                    &params
                )
                .is_err()
        );
        let other = Wallet::create(&params).unwrap();
        let mut wrong_destination = payment.clone();
        assert!(
            wrong_destination
                .sign(
                    &sender,
                    other.primary_address().unwrap(),
                    Amount::from_base_units(1_000_000),
                    Amount::from_base_units(1_000),
                    &params
                )
                .is_err()
        );
        let mut missing = payment.clone();
        missing.references.clear();
        assert!(missing.validate(&params).is_err());
        let mut wrong_network = payment.clone();
        wrong_network.network_id = "wrong-network".into();
        assert!(wrong_network.validate(&params).is_err());
        let mut duplicate = payment.clone();
        duplicate
            .transaction
            .inputs
            .push(duplicate.transaction.inputs[0].clone());
        duplicate.references.push(duplicate.references[0].clone());
        assert!(duplicate.validate(&params).is_err());
        let mut invalid_change = payment;
        invalid_change.transaction.outputs[1].recipient = vec![7; 20];
        assert!(invalid_change.validate(&params).is_err());
    }

    #[test]
    fn tampered_signed_transaction_and_references_fail_verification() {
        let (params, _, sender, receiver, mut payment) = prepared();
        payment
            .sign(
                &sender,
                receiver.primary_address().unwrap(),
                Amount::from_base_units(1_000_000),
                Amount::from_base_units(1_000),
                &params,
            )
            .unwrap();
        let mut tampered = payment.clone();
        tampered.transaction.outputs[0].value = Amount::from_base_units(1_000_001);
        assert!(tampered.verify_signed(&params).is_err());
        let mut bad_signature = payment.clone();
        bad_signature.transaction.inputs[0].unlocking_data[1] ^= 1;
        assert!(bad_signature.verify_signed(&params).is_err());
        let mut bad_reference = payment.clone();
        bad_reference.references[0].output.value = Amount::from_base_units(1);
        assert!(bad_reference.verify_signed(&params).is_err());
        let mut wrong_magic = params;
        wrong_magic.magic = [0; 4];
        assert!(payment.verify_signed(&wrong_magic).is_err());
    }

    #[test]
    fn immature_coinbase_and_invalid_amounts_are_rejected_without_mutation() {
        let (params, mut chain, sender, receiver) = setup();
        let addresses = sender.addresses().cloned().collect::<Vec<_>>();
        let snapshot = chain.utxos().clone();
        let too_large = Amount::from_base_units(u64::MAX);
        assert!(
            Payment::prepare(
                &addresses,
                receiver.primary_address().unwrap(),
                too_large,
                Amount::from_base_units(1),
                &chain
            )
            .is_err()
        );
        assert!(
            Payment::prepare(
                &addresses,
                receiver.primary_address().unwrap(),
                Amount::ZERO,
                Amount::ZERO,
                &chain
            )
            .is_err()
        );
        assert_eq!(chain.utxos(), &snapshot);
        let mut fresh = Blockchain::new(params.clone());
        fresh
            .mine_to(sender.primary_address().unwrap().public_key_hash())
            .unwrap();
        assert!(
            Payment::prepare(
                &addresses,
                receiver.primary_address().unwrap(),
                Amount::from_base_units(1_000),
                Amount::ZERO,
                &fresh
            )
            .is_err()
        );
        chain.mine_next_block().unwrap();
        assert_ne!(chain.utxos(), &snapshot);
    }

    #[test]
    fn signer_rejects_foreign_wallet() {
        let (params, _, _, receiver, mut payment) = prepared();
        let foreign = Wallet::from_key_pair(&params, KeyPair::generate().unwrap());
        assert!(
            payment
                .sign(
                    &foreign,
                    receiver.primary_address().unwrap(),
                    Amount::from_base_units(1_000_000),
                    Amount::from_base_units(1_000),
                    &params
                )
                .is_err()
        );
    }
}
