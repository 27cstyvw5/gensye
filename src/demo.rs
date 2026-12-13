use crate::{
    Address, Amount, Blockchain, DEFAULT_DEVNET_FEE, Hash256, KeyPair, NetworkParams,
    TransactionError, Wallet,
};

/// Fixed-key DEVNET demonstration result. The keys are public test fixtures and
/// must never be used on a live network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferDemoResult {
    pub wallet_a_address: Address,
    pub wallet_b_address: Address,
    pub wallet_a_before: Amount,
    pub wallet_a_after: Amount,
    pub wallet_b_before: Amount,
    pub wallet_b_after: Amount,
    pub fee: Amount,
    pub transaction_id: Hash256,
    pub containing_block_hash: Hash256,
    pub double_spend_error: TransactionError,
}

pub fn run_transfer_demo() -> Result<TransferDemoResult, Box<dyn std::error::Error>> {
    let params = NetworkParams::devnet();
    let wallet_a = Wallet::from_key_pair(&params, test_key(1)?);
    let wallet_b = Wallet::from_key_pair(&params, test_key(2)?);
    let wallet_a_address = wallet_a.primary_address()?.clone();
    let wallet_b_address = wallet_b.primary_address()?.clone();

    let mut chain = Blockchain::new(params.clone());
    chain.mine_to(wallet_a_address.public_key_hash())?;
    // A second block makes the height-1 reward spendable at height 3 without
    // adding another wallet-owned reward.
    chain.mine_next_block()?;

    let wallet_a_before = wallet_a.confirmed_balance(chain.utxos())?;
    let wallet_b_before = wallet_b.confirmed_balance(chain.utxos())?;
    let payment = Amount::parse_gen("10")?;
    let created = wallet_a.create_transaction(
        &wallet_b_address,
        payment,
        DEFAULT_DEVNET_FEE,
        chain.utxos(),
        chain.height() + 1,
        &params,
    )?;
    // Prepare a distinct, valid competing spend while the UTXO is still live.
    let competing = wallet_a.create_transaction(
        &wallet_b_address,
        Amount::parse_gen("9")?,
        DEFAULT_DEVNET_FEE,
        chain.utxos(),
        chain.height() + 1,
        &params,
    )?;

    let transaction_id = chain.submit_transaction(created.transaction)?;
    let containing_block_hash = chain.mine_next_block()?.hash();
    let wallet_a_after = wallet_a.confirmed_balance(chain.utxos())?;
    let wallet_b_after = wallet_b.confirmed_balance(chain.utxos())?;
    let double_spend_error = chain
        .submit_transaction(competing.transaction)
        .expect_err("competing spend must be rejected after the UTXO is mined");

    Ok(TransferDemoResult {
        wallet_a_address,
        wallet_b_address,
        wallet_a_before,
        wallet_a_after,
        wallet_b_before,
        wallet_b_after,
        fee: created.fee,
        transaction_id,
        containing_block_hash,
        double_spend_error,
    })
}

fn test_key(value: u8) -> Result<KeyPair, crate::CryptoError> {
    let mut bytes = [0_u8; 32];
    bytes[31] = value;
    KeyPair::from_secret_bytes(bytes)
}
