#[cfg(test)]
use crate as gensye_chain;

use gensye_chain::{
    Amount, Block, Blockchain, ChainStore, DevnetPolicy, Hash256, Mempool, NetworkParams, OutPoint,
    PqKeyPair, PqOutputCondition, PqUnlockingData, Transaction, TxInput, TxOutput, merkle_root,
};

use std::path::Path;

pub fn params() -> NetworkParams {
    let mut params = NetworkParams::post_quantum_devnet();
    params.pow_limit = Hash256::from_bytes([0xff; 32]);
    params.genesis_nonce = None;
    params.coinbase_maturity = 1;
    params.difficulty_adjustment_window = 0;
    params.max_future_time_drift_secs = u64::MAX;
    params.post_quantum_new_output_activation_height = Some(1);
    params.post_quantum_mandatory_spending_activation_height = Some(1);
    params.post_quantum_slh_dsa_activation_height = Some(1);
    params.state_commitment_activation_height = Some(1);
    params
}

pub fn fresh_payments(
    params: &NetworkParams,
    count: usize,
    distinct: bool,
) -> (Block, Vec<Transaction>) {
    let chain = Blockchain::new(params.clone());
    let keys: Vec<_> = (0..if distinct { count } else { 1 })
        .map(|_| PqKeyPair::generate().unwrap())
        .collect();
    let owner = |index: usize| &keys[if distinct { index } else { 0 }];
    let reward = PqOutputCondition::pq_only(owner(0)).recipient();
    let mut fund = chain
        .prepare_mining_block_for_recipient(reward.clone(), vec![])
        .unwrap();
    let value = fund.transactions[0].outputs[0].value.as_base_units() / count as u64;
    fund.transactions[0].outputs = (0..count)
        .map(|index| TxOutput {
            value: Amount::from_base_units(value),
            recipient: PqOutputCondition::pq_only(owner(index)).recipient(),
        })
        .collect();
    fund.header.merkle_root = merkle_root(&fund.transactions);
    fund.mine().unwrap();
    let funding_id = fund.transactions[0].txid();
    let transactions = (0..count)
        .map(|index| {
            let key = owner(index);
            let mut tx = Transaction {
                version: fund.transactions[0].version,
                inputs: vec![TxInput {
                    previous_output: Some(OutPoint {
                        txid: funding_id,
                        output_index: index as u32,
                    }),
                    unlocking_data: Vec::new(),
                    sequence: u32::MAX,
                }],
                outputs: vec![TxOutput {
                    value: Amount::from_base_units(value - 20_000),
                    recipient: reward.clone(),
                }],
                lock_time: 0,
            };
            let digest = tx
                .signing_digest(
                    0,
                    &fund.transactions[0].outputs[index..index + 1],
                    params.magic,
                )
                .unwrap();
            tx.inputs[0].unlocking_data = PqUnlockingData {
                algorithm: key.algorithm(),
                public_key: key.public_key_bytes(),
                signature: key
                    .sign_transaction_digest(params.magic, 0, digest)
                    .unwrap(),
            }
            .encode();
            tx
        })
        .collect();
    (fund, transactions)
}

pub fn pipeline(
    params: &NetworkParams,
    directory: &Path,
    fund: &Block,
    transactions: &[Transaction],
    mut stage: impl FnMut(&str),
) -> Block {
    let policy = DevnetPolicy::for_network(params);
    let (writer, mut chain, _) =
        ChainStore::open(directory, params.clone(), policy.clone()).unwrap();
    chain.add_block(fund.clone()).unwrap();
    writer
        .commit_chain(&chain, std::slice::from_ref(fund))
        .unwrap();
    let mut pool = Mempool::new();
    stage("start");
    for tx in transactions {
        assert_eq!(pool.admit(tx.clone(), &chain, &policy).unwrap(), tx.txid());
    }
    stage("admission");
    let reward = fund.transactions[0].outputs[0].recipient.clone();
    let mut block = chain
        .prepare_mining_block_for_recipient(reward.clone(), pool.ordered_transactions())
        .unwrap();
    stage("template");
    block.mine().unwrap();
    let mut sibling = chain
        .prepare_mining_block_for_recipient(reward, pool.ordered_transactions())
        .unwrap();
    sibling.header.timestamp += 1;
    sibling.mine().unwrap();
    let mut candidate = chain.clone();
    candidate.add_block(sibling.clone()).unwrap();
    assert_ne!(sibling.hash(), block.hash());
    stage("competing_template_and_validation");
    chain.add_block(block.clone()).unwrap();
    stage("canonical_validation");
    writer
        .commit_chain(&chain, std::slice::from_ref(&block))
        .unwrap();
    stage("durable_publication");
    assert_eq!(candidate.utxos(), chain.utxos());
    assert_eq!(chain.tip(), &block);
    block
}
