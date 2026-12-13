//! Gensye Chain Milestone 2 DEVNET core library.
//!
//! The `amount`, `block`, `consensus`, `params`, and `transaction` modules contain
//! consensus-critical data and rules. Changes to their encodings or validation
//! behavior can split a network and therefore require explicit versioning.

pub mod address;
pub mod aegis_crypto;
pub mod aegis_kem;
pub mod aegis_release;
pub mod aegis_state_commitment;
#[cfg(feature = "aegis-transport")]
pub mod aegis_transport;
pub mod amount;
#[cfg(feature = "archive")]
pub mod archive;
pub mod asert;
pub mod asert_recovery;
pub mod history_recovery;
pub mod authenticated_history;
pub mod authenticated_utxo;
pub mod block;
pub mod chain;
#[cfg(feature = "quanta")]
pub mod compression;
pub mod consensus;
pub mod consensus_state_proof;
pub mod crypto;
pub mod demo;
pub mod derived_recovery;
pub mod founder_migration;
pub mod group;
pub mod hash;
pub mod launch;
pub mod membership;
pub mod membership_store;
pub mod mempool;
#[cfg(feature = "multiplex")]
pub mod multiplex;
pub mod network;
pub mod params;
pub mod payment;
#[doc(hidden)]
pub mod platform_fs;
pub mod policy;
pub mod post_quantum;
pub mod pq_wallet_store;
pub mod release;
pub mod rpc;
#[cfg(feature = "r42-shadow")]
pub mod shadow_membership;
pub mod storage;
pub mod suite_wallet;
pub mod timestamp_policy;
pub mod transaction;
pub mod utxo;
pub mod wallet;
pub mod wallet_store;
#[cfg(feature = "witness")]
pub mod witness;

pub use address::{Address, AddressError, PublicKeyHash};
pub use amount::{Amount, AmountParseError};
pub use block::{Block, BlockHeader, merkle_root};
pub use chain::Blockchain;
pub use consensus::{
    ConsensusError, WorkScore, block_subsidy, nonzero_subsidy_eras, target_work_score,
    theoretical_lifetime_issuance, theoretical_unissued_below_cap,
};
pub use crypto::{CryptoError, KeyPair, verify_signature};
pub use demo::{TransferDemoResult, run_transfer_demo};
pub use founder_migration::FounderMigration;
pub use hash::{Hash256, HashParseError};
pub use launch::{
    LaunchConfigError, LaunchValidation, probe_data_directory, validate_node_config,
    validate_startup_config,
};
pub use mempool::{FeeRate, Mempool, MempoolEntry, MempoolError};
pub use network::{
    DnsResolver, DnsSeedError, DnsSeedResolver, NetworkInfo, NodeConfig, NodeError, NodeHandle,
    NodeSnapshot, PeerInfo, start_node, start_node_with_dns_seed_resolver,
};
pub use params::{EmissionSchedule, Network, NetworkParams, ParamsError};
pub use payment::{Payment, PaymentError};
pub use policy::DevnetPolicy;
pub use post_quantum::{
    AUTHORIZATION_SUITE_PROFILE_VERSION, AuthorizationSuite, HybridAddress, HybridUnlockingData,
    ML_DSA_AND_SLH_DSA_SUITE, OutputOwnership, PqAddress, PqAlgorithm, PqError, PqKeyPair,
    PqOutputCondition, PqUnlockingData, SLH_DSA_SHA2_128S_PRIVATE_KEY_LENGTH,
    SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH, SLH_DSA_SHA2_128S_SIGNATURE_LENGTH,
    SLH_DSA_SHA2_128S_SUITE, SlhAddress, SlhHybridAddress, SlhHybridUnlockingData, SlhKeyPair,
    SlhUnlockingData, SUPPORTED_AUTHORIZATION_SUITES_V1,
    authorization_suite_profile_description, classify_output_ownership, verify_transaction_signature,
};
pub use pq_wallet_store::{
    EncryptedPqWalletStore, MAX_PQ_WALLET_BYTES, PQ_WALLET_FILE_NAME, PqBackupUpgrade,
    PqWalletMigration, PqWalletStatus, PqWalletStoreError, reencrypt_pq_backup_to_current,
};
pub use rpc::{RpcError, rpc_call, start_rpc};
pub use storage::{ChainStore, ChainStoreVerification, StoreError};
pub use transaction::{OutPoint, SigningError, Transaction, TxInput, TxOutput, UnlockingData};
pub use utxo::{OutPointStatus, TransactionError, UtxoEntry, UtxoSet};
pub use wallet::{
    CreatedTransaction, DEFAULT_DEVNET_FEE, DEVNET_DUST_LIMIT, MigrationPreflight,
    MigrationPreflightInput, MigrationPreflightStatus, MigrationReconciliation,
    MigrationReconciliationInputs, OwnedUtxo, PQ_BACKUP_CURRENT_FORMAT_VERSION,
    PQ_BACKUP_CURRENT_KDF_PROFILE_VERSION, PQ_BACKUP_KDF_PROFILES, PQ_BACKUP_MAGIC_V3,
    PQ_BACKUP_MAX_KDF_M_COST_KIB, PqBackupKdfProfile, PqOwnedUtxo, PqOwnershipKind, PqWallet,
    Wallet, WalletError, pq_backup_kdf_profile,
};
pub use wallet_store::{
    EncryptedWalletStore, WalletRecordMigration, WalletStatus, WalletStoreError,
};

/// Current consensus protocol version written into blocks and transactions.
pub const PROTOCOL_VERSION: u32 = 1;

#[cfg(test)]
mod phase17c_tests;

#[cfg(test)]
mod phase17e_tests;
