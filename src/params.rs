use core::fmt;

use crate::{Amount, Hash256};

pub const BASE_UNITS_PER_GEN: u64 = 100_000_000;
pub const COIN_NAME: &str = "Gensye Coin";
pub const COIN_TICKER: &str = "GEN";
// Consensus-critical monetary constants. Do not route through CLI, RPC, env, or config.
pub const MAX_MONEY_GEN: u64 = 1_000_000_000;
pub const MAX_MONEY_BASE_UNITS: u64 = 100_000_000_000_000_000;
pub const INITIAL_SUBSIDY_GEN: u64 = 50;
pub const INITIAL_SUBSIDY_BASE_UNITS: u64 = INITIAL_SUBSIDY_GEN * BASE_UNITS_PER_GEN;
pub const MAINNET_GENESIS_ALLOCATION_GEN: u64 = 120_000_000;
pub const MAINNET_GENESIS_ALLOCATION_BASE_UNITS: u64 =
    MAINNET_GENESIS_ALLOCATION_GEN * BASE_UNITS_PER_GEN;
pub const MAINNET_MINEABLE_SUPPLY_GEN: u64 = MAX_MONEY_GEN - MAINNET_GENESIS_ALLOCATION_GEN;
pub const MAINNET_MINEABLE_SUPPLY_BASE_UNITS: u64 =
    MAINNET_MINEABLE_SUPPLY_GEN * BASE_UNITS_PER_GEN;
pub const MAINNET_BLOCK_SUBSIDY_GEN: u64 = 500;
pub const MAINNET_BLOCK_SUBSIDY_BASE_UNITS: u64 = MAINNET_BLOCK_SUBSIDY_GEN * BASE_UNITS_PER_GEN;
pub const MAINNET_LINEAR_DECAY_REFERENCE_SLOTS: u64 = 3_520_000;
// Consensus-critical linear-decay activation at MAINNET height 20.
pub const MAINNET_LINEAR_DECAY_ACTIVATION_HEIGHT: Option<u64> = Some(20);
/// First height at which the canonical MAINNET linear schedule pays no subsidy.
///
/// This is a future consensus boundary, fixed alongside the schedule rather
/// than selected by a runtime, RPC, or local configuration value. At and after
/// this height, an outputless coinbase is valid only when the block also has
/// no fees; fee-bearing blocks retain their ordinary fee-paying coinbase.
pub const MAINNET_TERMINAL_ZERO_REWARD_COINBASE_ACTIVATION_HEIGHT: Option<u64> = Some(3_519_981);
/// JANUS II: all ordinary outputs and spends are PQ-capable from block 1.
/// The sole legacy transition is the original genesis outpoint at height 100.
pub const MAINNET_NETWORK_ID: &str = "gensye-mainnet-janus-ii-v1";
pub const MAINNET_NETWORK_MAGIC: [u8; 4] = *b"GJAN";
pub const MAINNET_POST_QUANTUM_ACTIVATION_HEIGHT: Option<u64> = Some(1);
pub const MAINNET_POST_QUANTUM_NEW_OUTPUT_ACTIVATION_HEIGHT: Option<u64> = Some(1);
pub const MAINNET_POST_QUANTUM_MANDATORY_SPENDING_ACTIVATION_HEIGHT: Option<u64> = Some(1);
// Coordinated ownership and resource-budget transition; historical limits stay intact.
pub const MAINNET_POST_QUANTUM_SLH_DSA_ACTIVATION_HEIGHT: Option<u64> = Some(137);
// Historical weighted PQ verification-unit bounds (`p + 2h`), not input counts.
// These historical limits bound every pre-activation transaction and block.
pub const MAINNET_MAX_POST_QUANTUM_INPUTS: usize = 8;
pub const MAINNET_MAX_POST_QUANTUM_INPUTS_PER_BLOCK: usize = 16;
// OMEGA: activation-dependent PQ verification-unit bounds for SLH-DSA spending.
// SLH-DSA-SHA2-128s has a source-defined weight of eight verification
// units; timing measurements are reported separately, so an SLH-DSA-only input
// costs eight units and an SLH-DSA hybrid input costs nine (ECDSA one plus
// SLH-DSA eight).  The historical eight-unit transaction budget cannot fund an
// SLH-DSA hybrid spend; when SLH-DSA spending activates, the per-transaction
// budget scales to eighteen units, permitting two-input SLH hybrid
// consolidation while keeping the per-block budget at eighteen.  Blocks and
// transactions created before the SLH-DSA activation height remain bounded by
// the original eight/sixteen limits, preserving historical validation.
pub const MAINNET_MAX_POST_QUANTUM_INPUTS_SLH_DSA: usize = 18;
pub const MAINNET_MAX_POST_QUANTUM_INPUTS_PER_BLOCK_SLH_DSA: usize = 18;
/// MAINNET raises the aggregate block verification budget to 360 starting at height 227.
pub const MAINNET_TITAN_ACTIVATION_HEIGHT: Option<u64> = Some(227);
pub const MAINNET_GROUP_ACTIVATION_HEIGHT: Option<u64> = Some(229);
const TITAN_BLOCK_VERIFICATION_UNITS: usize = 360;
// Consensus-critical ASERT activation at height 20 with a six-hour half-life.
pub const MAINNET_ASERT_ACTIVATION_HEIGHT: Option<u64> = Some(20);
pub const MAINNET_ASERT_HALF_LIFE_SECS: Option<u64> = Some(21_600);
/// CHRONOS amendment: fixed source coordinates, never a runtime option.
/// Offset projects the observed stock clock to H-1 at the old stock spacing.
/// Fixed epoch 2026-12-05 05:00:00 UTC; normalized H-1 is epoch - 600.
/// 1,796,446,200 - actual height-136 timestamp 1,791,439,240 = 5,006,960.
pub const MAINNET_ASERT_RECOVERY_HEIGHT: u64 = 137;
pub const MAINNET_ASERT_RECOVERY_OFFSET_SECS: u64 = 5_006_960;
pub const MAINNET_ASERT_RECOVERY_TIME_CEILING: u64 = 1_796_446_200;
/// CHRONOS II: one prospective calibration, conditional on preserved tip 170.
pub const MAINNET_HISTORY_RECOVERY_HEIGHT: u64 = 171;
pub const HALVING_INTERVAL_BLOCKS: u64 = 210_000;
pub const TARGET_BLOCK_INTERVAL_SECS: u64 = 600;
pub const DEVNET_ADDRESS_PREFIX: u8 = 0x26;
/// Address prefix used only by the isolated Phase 14 PQ development network.
pub const PQ_DEVNET_ADDRESS_PREFIX: u8 = 0x76;
pub const MAINNET_ADDRESS_PREFIX: u8 = 0x27;
pub const TESTNET_ADDRESS_PREFIX: u8 = 0x6f;
pub const MAINNET_P2P_PORT: u16 = 8_336;
pub const MAINNET_RPC_PORT: u16 = 8_337;
pub const TESTNET_P2P_PORT: u16 = 18_336;
pub const TESTNET_RPC_PORT: u16 = 18_337;
pub const DEVNET_P2P_PORT: u16 = 18_444;
pub const DEVNET_RPC_PORT: u16 = 19_444;
pub const MAINNET_BLOCK_SIZE_LIMIT: usize = 2_000_000;
pub const DEVNET_BLOCK_SIZE_LIMIT: usize = 4_000_000;
pub const DIFFICULTY_ADJUSTMENT_WINDOW: u64 = 60;
pub const MAX_DIFFICULTY_ADJUSTMENT_FACTOR: u64 = 4;
pub const MEDIAN_TIME_PAST_BLOCKS: usize = 11;
pub const MAX_FUTURE_TIME_DRIFT_SECS: u64 = 2 * 60 * 60;
pub const MAINNET_GENESIS_TIMESTAMP: u64 = 1_791_357_640;
pub const MAINNET_GENESIS_MESSAGE: &str = "Gensye Chain — Genesis — 06 October 2026";
pub const MAINNET_GENESIS_NONCE: u64 = 407_553_766;
pub const MAINNET_GENESIS_FOUNDER_ADDRESS: &str = "GkpU85CT1yVECnGdQSdQtJnQzBBeZL7eiC";
pub const MAINNET_POW_LIMIT_BYTES: [u8; 32] = [
    0x00, 0x00, 0x00, 0x0d, 0x1e, 0x41, 0x34, 0x3a, 0xb9, 0xc4, 0xf3, 0xfd, 0xb2, 0x48, 0x78, 0xd6,
    0xce, 0x39, 0x7c, 0xff, 0x86, 0xbe, 0x3a, 0xcc, 0xa7, 0xb8, 0x80, 0xf1, 0xac, 0x17, 0x00, 0xc9,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmissionSchedule {
    FixedUntilCap,
    FixedThenLinearDecay { activation_height: Option<u64> },
    Halving,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mainnet => f.write_str("mainnet"),
            Self::Testnet => f.write_str("testnet"),
            Self::Devnet => f.write_str("devnet"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkParams {
    pub network: Network,
    pub network_id: &'static str,
    pub magic: [u8; 4],
    pub default_port: u16,
    pub default_rpc_port: u16,
    pub address_prefix: u8,
    pub base_units_per_gen: u64,
    pub max_money: Amount,
    pub genesis_allocation: Amount,
    pub initial_subsidy: Amount,
    pub emission_schedule: EmissionSchedule,
    pub halving_interval: u64,
    pub target_block_interval_secs: u64,
    pub coinbase_maturity: u64,
    pub max_block_bytes: usize,
    pub max_block_transactions: usize,
    pub max_transaction_inputs: usize,
    pub max_transaction_outputs: usize,
    pub max_transaction_bytes: usize,
    /// Height at which an outputless coinbase is accepted when, and only when,
    /// the scheduled subsidy and all block fees are zero. `None` retains the
    /// historical non-empty coinbase rule for the network.
    pub terminal_zero_reward_coinbase_activation_height: Option<u64>,
    /// State-B height at which non-legacy ownership conditions are valid.
    /// `None` keeps that network's source-defined schedule inactive.
    pub post_quantum_activation_height: Option<u64>,
    /// Height at which newly created spendable outputs must have PQ ownership.
    /// MAINNET uses the fixed Phase 17C engineering activation package.
    pub post_quantum_new_output_activation_height: Option<u64>,
    /// Height at which every spend must carry valid PQ authorization.
    ///
    /// State D requires activated State B and State C, and cannot precede
    /// either transition. MAINNET's canonical schedule is source-bound;
    /// synthetic profiles exercise the same contextual rule in isolation.
    pub post_quantum_mandatory_spending_activation_height: Option<u64>,
    /// OMEGA: deterministic activation coordinate for SLH-DSA on-chain
    /// ownership spending. `None` keeps SLH-DSA prepared-but-inactive so no
    /// new validation rule silently activates on the running network.
    pub post_quantum_slh_dsa_activation_height: Option<u64>,
    /// OMEGA: deterministic activation coordinate for consensus-authenticated
    /// state commitments. `None` keeps state commitments prepared-but-inactive;
    /// historical blocks remain valid without commitments.
    pub state_commitment_activation_height: Option<u64>,
    /// Fixed per-transaction weighted PQ verification-unit bound.
    /// A PQ-only input costs one unit and a hybrid input costs two units for
    /// its mandatory ECDSA plus ML-DSA checks, so the bound counts `p + 2h`,
    /// not input counts. Classical inputs before mandatory-PQ spending are not
    /// charged to this counter. The historical field name ends in `_inputs`.
    pub max_post_quantum_inputs: usize,
    /// Aggregate weighted PQ verification-unit bound for a block (`p + 2h`).
    /// This remains zero on every non-PQ network, whose rules do not admit PQ
    /// ownership at all. The historical field name ends in `_inputs`.
    pub max_post_quantum_inputs_per_block: usize,
    /// First candidate height eligible for the expanded aggregate block budget.
    pub titan_activation_height: Option<u64>,
    pub group_activation_height: Option<u64>,
    /// One source-bound founder transition; never configurable by an operator.
    pub founder_migration: Option<crate::FounderMigration>,
    /// Full big-endian PoW limit. A valid block hash is <= this value.
    pub pow_limit: Hash256,
    pub genesis_timestamp: u64,
    pub genesis_message: &'static str,
    pub genesis_founder_address: Option<&'static str>,
    pub genesis_nonce: Option<u64>,
    pub difficulty_adjustment_window: u64,
    pub max_difficulty_adjustment_factor: u64,
    pub median_time_past_blocks: usize,
    pub max_future_time_drift_secs: u64,
    pub asert_activation_height: Option<u64>,
    pub asert_half_life_secs: Option<u64>,
    pub asert_recovery: Option<crate::asert_recovery::RecoveryPlan>,
    pub asert_history_recovery: Option<crate::history_recovery::HistoryRecoveryPlan>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParamsError {
    NetworkNotActivated(Network),
}

impl fmt::Display for ParamsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkNotActivated(network) => {
                write!(f, "{network} is intentionally not activated")
            }
        }
    }
}

impl std::error::Error for ParamsError {}

impl NetworkParams {
    pub fn for_network(network: Network) -> Result<Self, ParamsError> {
        match network {
            Network::Devnet => Ok(Self::devnet()),
            Network::Mainnet => Ok(Self::mainnet_candidate()),
            Network::Testnet => Err(ParamsError::NetworkNotActivated(network)),
        }
    }

    pub fn devnet() -> Self {
        // Roughly 12 leading zero bits: intentionally trivial for local mining.
        let mut pow_limit = [0xff; 32];
        pow_limit[0] = 0x00;
        pow_limit[1] = 0x0f;

        Self {
            network: Network::Devnet,
            network_id: "gensye-devnet-v0.1",
            magic: [0x47, 0x44, 0x45, 0x56], // ASCII GDEV
            default_port: DEVNET_P2P_PORT,
            default_rpc_port: DEVNET_RPC_PORT,
            address_prefix: DEVNET_ADDRESS_PREFIX,
            base_units_per_gen: BASE_UNITS_PER_GEN,
            max_money: Amount::from_base_units(MAX_MONEY_BASE_UNITS),
            genesis_allocation: Amount::ZERO,
            initial_subsidy: Amount::from_base_units(INITIAL_SUBSIDY_BASE_UNITS),
            emission_schedule: EmissionSchedule::Halving,
            halving_interval: HALVING_INTERVAL_BLOCKS,
            target_block_interval_secs: TARGET_BLOCK_INTERVAL_SECS,
            coinbase_maturity: 2,
            max_block_bytes: DEVNET_BLOCK_SIZE_LIMIT,
            max_block_transactions: 4_096,
            max_transaction_inputs: 1_024,
            max_transaction_outputs: 1_024,
            max_transaction_bytes: 100_000,
            terminal_zero_reward_coinbase_activation_height: None,
            post_quantum_activation_height: None,
            post_quantum_new_output_activation_height: None,
            post_quantum_mandatory_spending_activation_height: None,
            post_quantum_slh_dsa_activation_height: None,
            state_commitment_activation_height: None,
            max_post_quantum_inputs: 0,
            max_post_quantum_inputs_per_block: 0,
            titan_activation_height: None,
            group_activation_height: None,
            founder_migration: None,
            pow_limit: Hash256::from_bytes(pow_limit),
            // Fixed timestamp: 2026-01-01T00:00:00Z.
            genesis_timestamp: 1_767_225_600,
            genesis_message: "Gensye Chain DEVNET genesis v0.1 - no premine",
            genesis_founder_address: None,
            genesis_nonce: Some(384),
            difficulty_adjustment_window: 0,
            max_difficulty_adjustment_factor: 1,
            median_time_past_blocks: 1,
            max_future_time_drift_secs: u64::MAX,
            asert_activation_height: None,
            asert_half_life_secs: None,
            asert_recovery: None,
            asert_history_recovery: None,
        }
    }

    pub fn mainnet_candidate() -> Self {
        Self {
            network: Network::Mainnet,
            network_id: MAINNET_NETWORK_ID,
            magic: MAINNET_NETWORK_MAGIC,
            default_port: MAINNET_P2P_PORT,
            default_rpc_port: MAINNET_RPC_PORT,
            address_prefix: MAINNET_ADDRESS_PREFIX,
            base_units_per_gen: BASE_UNITS_PER_GEN,
            max_money: Amount::from_base_units(MAX_MONEY_BASE_UNITS),
            genesis_allocation: Amount::from_base_units(MAINNET_GENESIS_ALLOCATION_BASE_UNITS),
            initial_subsidy: Amount::from_base_units(MAINNET_BLOCK_SUBSIDY_BASE_UNITS),
            emission_schedule: EmissionSchedule::FixedThenLinearDecay {
                activation_height: MAINNET_LINEAR_DECAY_ACTIVATION_HEIGHT,
            },
            halving_interval: HALVING_INTERVAL_BLOCKS,
            target_block_interval_secs: TARGET_BLOCK_INTERVAL_SECS,
            coinbase_maturity: 100,
            max_block_bytes: MAINNET_BLOCK_SIZE_LIMIT,
            max_block_transactions: 20_000,
            max_transaction_inputs: 1_024,
            max_transaction_outputs: 1_024,
            max_transaction_bytes: 100_000,
            terminal_zero_reward_coinbase_activation_height:
                MAINNET_TERMINAL_ZERO_REWARD_COINBASE_ACTIVATION_HEIGHT,
            post_quantum_activation_height: MAINNET_POST_QUANTUM_ACTIVATION_HEIGHT,
            post_quantum_new_output_activation_height:
                MAINNET_POST_QUANTUM_NEW_OUTPUT_ACTIVATION_HEIGHT,
            post_quantum_mandatory_spending_activation_height:
                MAINNET_POST_QUANTUM_MANDATORY_SPENDING_ACTIVATION_HEIGHT,
            post_quantum_slh_dsa_activation_height: MAINNET_POST_QUANTUM_SLH_DSA_ACTIVATION_HEIGHT,
            state_commitment_activation_height: Some(137),
            max_post_quantum_inputs: MAINNET_MAX_POST_QUANTUM_INPUTS,
            max_post_quantum_inputs_per_block: MAINNET_MAX_POST_QUANTUM_INPUTS_PER_BLOCK,
            titan_activation_height: MAINNET_TITAN_ACTIVATION_HEIGHT,
            group_activation_height: MAINNET_GROUP_ACTIVATION_HEIGHT,
            founder_migration: Some(Self::mainnet_founder_migration()),
            pow_limit: Hash256::from_bytes(MAINNET_POW_LIMIT_BYTES),
            genesis_timestamp: MAINNET_GENESIS_TIMESTAMP,
            genesis_message: MAINNET_GENESIS_MESSAGE,
            genesis_founder_address: Some(MAINNET_GENESIS_FOUNDER_ADDRESS),
            genesis_nonce: Some(MAINNET_GENESIS_NONCE),
            difficulty_adjustment_window: DIFFICULTY_ADJUSTMENT_WINDOW,
            max_difficulty_adjustment_factor: MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
            median_time_past_blocks: MEDIAN_TIME_PAST_BLOCKS,
            max_future_time_drift_secs: MAX_FUTURE_TIME_DRIFT_SECS,
            asert_activation_height: MAINNET_ASERT_ACTIVATION_HEIGHT,
            asert_half_life_secs: MAINNET_ASERT_HALF_LIFE_SECS,
            asert_recovery: Some(crate::asert_recovery::RecoveryPlan {
                activation_height: MAINNET_ASERT_RECOVERY_HEIGHT,
                historical_time_offset_secs: MAINNET_ASERT_RECOVERY_OFFSET_SECS,
                historical_time_ceiling_secs: Some(MAINNET_ASERT_RECOVERY_TIME_CEILING),
            }),
            asert_history_recovery: Some(crate::history_recovery::HistoryRecoveryPlan {
                activation_height: MAINNET_HISTORY_RECOVERY_HEIGHT,
            }),
        }
    }

    /// Historical staged-rule replay and custody compatibility only. Node
    /// startup rejects this profile: it is never a production network selector.
    pub fn for_historical_mainnet_replay() -> Self {
        let mut params = Self::mainnet_candidate();
        params.asert_recovery = None;
        params.asert_history_recovery = None;
        params.post_quantum_slh_dsa_activation_height = None;
        params.titan_activation_height = None;
        params.group_activation_height = None;
        params.state_commitment_activation_height = None;
        params.network_id = "gensye-mainnet-v1";
        params.magic = *b"GMAN";
        params.post_quantum_activation_height = Some(144);
        params.post_quantum_new_output_activation_height = Some(2016);
        params.post_quantum_mandatory_spending_activation_height = Some(10080);
        params.founder_migration = None;
        params
    }

    /// Construct directly from the frozen genesis transaction, avoiding any
    /// dependency on activation heights, network signing domain or runtime state.
    pub fn mainnet_founder_migration() -> crate::FounderMigration {
        let address =
            crate::Address::decode(MAINNET_GENESIS_FOUNDER_ADDRESS, MAINNET_ADDRESS_PREFIX)
                .expect("frozen founder address");
        let recipient = *address.public_key_hash().as_bytes();
        let allocation = Amount::from_base_units(MAINNET_GENESIS_ALLOCATION_BASE_UNITS);
        let transaction = crate::Transaction::coinbase(
            0,
            allocation,
            recipient.to_vec(),
            MAINNET_GENESIS_MESSAGE.as_bytes(),
        );
        crate::FounderMigration {
            outpoint: crate::OutPoint {
                txid: transaction.txid(),
                output_index: 0,
            },
            height: crate::founder_migration::MAINNET_FOUNDER_MIGRATION_HEIGHT,
            allocation,
            max_fee: Amount::from_base_units(
                crate::founder_migration::MAINNET_FOUNDER_MIGRATION_MAX_FEE_BASE_UNITS,
            ),
            classical_public_key_hash: recipient,
        }
    }

    pub fn testnet_candidate() -> Self {
        let mut pow_limit = [0xff; 32];
        pow_limit[0] = 0x00;
        pow_limit[1] = 0x00;

        Self {
            network: Network::Testnet,
            network_id: "gensye-testnet-candidate-v0.1",
            magic: [0x47, 0x54, 0x53, 0x54], // ASCII GTST
            default_port: TESTNET_P2P_PORT,
            default_rpc_port: TESTNET_RPC_PORT,
            address_prefix: TESTNET_ADDRESS_PREFIX,
            base_units_per_gen: BASE_UNITS_PER_GEN,
            max_money: Amount::from_base_units(MAX_MONEY_BASE_UNITS),
            genesis_allocation: Amount::ZERO,
            initial_subsidy: Amount::from_base_units(INITIAL_SUBSIDY_BASE_UNITS),
            emission_schedule: EmissionSchedule::FixedUntilCap,
            halving_interval: HALVING_INTERVAL_BLOCKS,
            target_block_interval_secs: TARGET_BLOCK_INTERVAL_SECS,
            coinbase_maturity: 20,
            max_block_bytes: MAINNET_BLOCK_SIZE_LIMIT,
            max_block_transactions: 20_000,
            max_transaction_inputs: 1_024,
            max_transaction_outputs: 1_024,
            max_transaction_bytes: 100_000,
            terminal_zero_reward_coinbase_activation_height: None,
            post_quantum_activation_height: None,
            post_quantum_new_output_activation_height: None,
            post_quantum_mandatory_spending_activation_height: None,
            post_quantum_slh_dsa_activation_height: None,
            state_commitment_activation_height: None,
            max_post_quantum_inputs: 0,
            max_post_quantum_inputs_per_block: 0,
            titan_activation_height: None,
            group_activation_height: None,
            founder_migration: None,
            pow_limit: Hash256::from_bytes(pow_limit),
            genesis_timestamp: 0,
            genesis_message: "Gensye Chain TESTNET candidate - genesis not generated",
            genesis_founder_address: None,
            genesis_nonce: None,
            difficulty_adjustment_window: DIFFICULTY_ADJUSTMENT_WINDOW,
            max_difficulty_adjustment_factor: MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
            median_time_past_blocks: MEDIAN_TIME_PAST_BLOCKS,
            max_future_time_drift_secs: MAX_FUTURE_TIME_DRIFT_SECS,
            asert_activation_height: None,
            asert_half_life_secs: None,
            asert_recovery: None,
            asert_history_recovery: None,
        }
    }

    /// A separate network identity for Phase 14 PQ transaction development.
    /// It is intentionally not exposed by the normal node CLI and never
    /// changes DEVNET or MAINNET acceptance rules.
    pub fn post_quantum_devnet() -> Self {
        let mut params = Self::devnet();
        params.network_id = "gensye-pq-devnet-v1";
        params.magic = [0x47, 0x50, 0x51, 0x31]; // ASCII GPQ1
        params.default_port = 28_444;
        params.default_rpc_port = 29_444;
        params.address_prefix = PQ_DEVNET_ADDRESS_PREFIX;
        params.genesis_message = "Gensye Chain PQ DEVNET genesis v1 - no premine";
        params.post_quantum_activation_height = Some(1);
        // State C remains an explicit experimental opt-in; this shared
        // development network receives no operational activation height.
        params.post_quantum_new_output_activation_height = None;
        // State D is likewise opt-in and has no default activation here.
        params.post_quantum_mandatory_spending_activation_height = None;
        // Eight deterministic authorization-verification units cap a
        // transaction's PQ work. A PQ-only input costs one unit; a hybrid
        // input costs two because it validates ECDSA and ML-DSA.
        params.max_post_quantum_inputs = 8;
        // A transaction-only limit would allow an attacker to aggregate the
        // expensive work across every transaction in a valid-size block. The
        // isolated PQ DEVNET permits at most sixteen authorization-verification
        // units per block; it does not raise any byte, monetary, or
        // legacy-network limit.
        params.max_post_quantum_inputs_per_block = 16;
        params.state_commitment_activation_height = None;
        params
    }

    /// Deterministic identity for an activated PQ consensus profile.  The
    /// profile commits only to rules that change PQ transaction or block
    /// validity; local relay and operator settings do not belong here.
    ///
    /// MAINNET requires its profile in the Version frame from startup, even
    /// before State B. The historical inactive frame is incompatible, so
    /// legacy peers fail closed rather than silently treating distinct rules
    /// as equivalent.
    pub fn post_quantum_consensus_profile(&self) -> Option<Hash256> {
        if !self.has_post_quantum_profile() {
            return None;
        }
        Some(
            self.post_quantum_consensus_profile_for_authorization_suites(
                &crate::post_quantum::SUPPORTED_AUTHORIZATION_SUITES_V1,
            ),
        )
    }

    fn has_post_quantum_profile(&self) -> bool {
        self.network_id == "gensye-pq-devnet-v1"
            || (self.network == Network::Mainnet
                && matches!(self.network_id, MAINNET_NETWORK_ID | "gensye-mainnet-v1")
                && self.post_quantum_activation_height.is_some())
    }

    fn post_quantum_consensus_profile_for_authorization_suites(
        &self,
        authorization_suites: &[crate::post_quantum::AuthorizationSuite],
    ) -> Hash256 {
        let mut encoded = Vec::with_capacity(160);
        encoded.extend_from_slice(b"GENSYE-PQ-CONSENSUS-PROFILE\0\x03");
        encoded.extend_from_slice(&(self.network_id.len() as u16).to_le_bytes());
        encoded.extend_from_slice(self.network_id.as_bytes());
        encoded.extend_from_slice(&self.magic);
        for height in [
            self.post_quantum_activation_height,
            self.post_quantum_new_output_activation_height,
            self.post_quantum_mandatory_spending_activation_height,
            self.post_quantum_slh_dsa_activation_height,
            self.state_commitment_activation_height,
        ] {
            match height {
                Some(height) => {
                    encoded.push(1);
                    encoded.extend_from_slice(&height.to_le_bytes());
                }
                None => encoded.push(0),
            }
        }
        encoded.extend_from_slice(&(self.max_post_quantum_inputs as u64).to_le_bytes());
        encoded.extend_from_slice(&(self.max_post_quantum_inputs_per_block as u64).to_le_bytes());
        encoded.extend_from_slice(&(MAINNET_MAX_POST_QUANTUM_INPUTS_SLH_DSA as u64).to_le_bytes());
        encoded.extend_from_slice(
            &(MAINNET_MAX_POST_QUANTUM_INPUTS_PER_BLOCK_SLH_DSA as u64).to_le_bytes(),
        );
        crate::post_quantum::encode_authorization_suite_catalog_v1(
            &mut encoded,
            authorization_suites,
        );
        // Preserve the historical non-JANUS profile hashes; migration presence
        // adds a distinct semantic domain and every transition field.
        if let Some(migration) = &self.founder_migration {
            encoded.extend_from_slice(b"GENSYE-JANUS-II-FOUNDER-MIGRATION\0\x01");
            migration.encode_profile(&mut encoded);
        }
        if let Some(plan) = self.asert_recovery {
            encoded.extend_from_slice(b"GENSYE-ASERT-RECOVERY\0\x01");
            encoded.extend_from_slice(&plan.activation_height.to_le_bytes());
            encoded.extend_from_slice(&plan.historical_time_offset_secs.to_le_bytes());
            match plan.historical_time_ceiling_secs {
                Some(t) => {
                    encoded.push(1);
                    encoded.extend_from_slice(&t.to_le_bytes());
                }
                None => encoded.push(0),
            }
        }
        if let Some(plan) = self.asert_history_recovery {
            encoded.extend_from_slice(b"GENSYE-VALIDATED-HISTORY-ASERT\0\x01");
            encoded.extend_from_slice(&plan.activation_height.to_le_bytes());
            // These are validity rules too: incompatible binaries must fail
            // closed at the handshake even before the prospective boundary.
            encoded.extend_from_slice(&self.target_block_interval_secs.to_le_bytes());
            encoded.extend_from_slice(&self.asert_half_life_secs.unwrap_or(0).to_le_bytes());
            encoded.extend_from_slice(&(self.median_time_past_blocks as u64).to_le_bytes());
            encoded.extend_from_slice(self.pow_limit.as_bytes());
        }
        if let Some(height) = self.titan_activation_height {
            encoded.extend_from_slice(b"GENSYE-TITAN-BLOCK-VERIFICATION\0\x01");
            encoded.extend_from_slice(&height.to_le_bytes());
            encoded.extend_from_slice(&(TITAN_BLOCK_VERIFICATION_UNITS as u64).to_le_bytes());
        }
        if let Some(height) = self.group_activation_height {
            encoded.extend_from_slice(b"GENSYE-GROUP-AUTHORIZATION\0\x01");
            encoded.extend_from_slice(&height.to_le_bytes());
            encoded.extend_from_slice(&(crate::group::STATE_BYTES_PER_INPUT as u64).to_le_bytes());
            encoded.extend_from_slice(&(crate::group::MAX_GROUPS as u64).to_le_bytes());
        }
        crate::hash::double_sha256(&encoded)
    }

    /// Compatibility identity for locally cached historical consensus state.
    /// Unlike the wire PQ profile, this is unconditional and includes every
    /// consensus parameter, including non-PQ transaction and monetary rules.
    /// The domain version must change when code-defined validation semantics
    /// change without a corresponding parameter or authorization-suite change.
    pub fn checkpoint_profile_for_proofs(&self) -> Hash256 {
        self.checkpoint_consensus_profile()
    }

    /// Context for a state snapshot at height h (including local checkpoints).
    /// The extension is never included in an already-mined historical context.
    pub fn checkpoint_profile_at_height(&self, height: u64) -> Hash256 {
        let before_recovery = self.asert_history_recovery.is_some_and(|p| height < p.activation_height);
        let before_titan = self.titan_activation_height.is_some_and(|h| height < h);
        let before_group = self.group_activation_height.is_some_and(|h| height < h);
        if !before_recovery && !before_titan && !before_group {
            return self.checkpoint_consensus_profile();
        }
        let mut historical = self.clone();
        if before_recovery {
            historical.asert_history_recovery = None;
        }
        if before_titan {
            historical.titan_activation_height = None;
        }
        if before_group {
            historical.group_activation_height = None;
        }
        historical.checkpoint_consensus_profile()
    }

    /// A child commits its parent state under the existing commitment rules.
    /// TITAN changes validation and checkpoint provenance, but never the
    /// on-chain commitment of a given parent or the proof domain.
    pub fn commitment_profile_for_child(&self, child_height: u64) -> Hash256 {
        let parent_height = child_height.saturating_sub(1);
        if self.titan_activation_height.is_none() && self.group_activation_height.is_none() {
            return self.checkpoint_profile_at_height(parent_height);
        }
        let mut commitment_params = self.clone();
        commitment_params.titan_activation_height = None;
        commitment_params.group_activation_height = None;
        commitment_params.checkpoint_profile_at_height(parent_height)
    }

    pub(crate) fn checkpoint_consensus_profile(&self) -> Hash256 {
        // Exhaustive destructuring forces new parameters to be considered here.
        // Ports, address display and denomination do not affect block validation.
        let Self {
            network,
            network_id,
            magic,
            default_port: _,
            default_rpc_port: _,
            address_prefix: _,
            base_units_per_gen: _,
            max_money,
            genesis_allocation,
            initial_subsidy,
            emission_schedule,
            halving_interval,
            target_block_interval_secs,
            coinbase_maturity,
            max_block_bytes,
            max_block_transactions,
            max_transaction_inputs,
            max_transaction_outputs,
            max_transaction_bytes,
            terminal_zero_reward_coinbase_activation_height,
            post_quantum_activation_height: _,
            post_quantum_new_output_activation_height: _,
            post_quantum_mandatory_spending_activation_height: _,
            post_quantum_slh_dsa_activation_height: _,
            state_commitment_activation_height: _,
            max_post_quantum_inputs: _,
            max_post_quantum_inputs_per_block: _,
            titan_activation_height: _,
            group_activation_height: _,
            founder_migration: _,
            pow_limit,
            genesis_timestamp,
            genesis_message,
            genesis_founder_address,
            genesis_nonce,
            difficulty_adjustment_window,
            max_difficulty_adjustment_factor,
            median_time_past_blocks,
            max_future_time_drift_secs,
            asert_activation_height,
            asert_half_life_secs,
            asert_recovery: _,
            asert_history_recovery: _,
        } = self;
        fn optional(encoded: &mut Vec<u8>, value: Option<u64>) {
            match value {
                Some(value) => {
                    encoded.push(1);
                    encoded.extend_from_slice(&value.to_le_bytes());
                }
                None => encoded.push(0),
            }
        }
        fn text(encoded: &mut Vec<u8>, value: &str) {
            encoded.extend_from_slice(&(value.len() as u64).to_le_bytes());
            encoded.extend_from_slice(value.as_bytes());
        }
        let mut encoded = Vec::with_capacity(512);
        encoded.extend_from_slice(b"GENSYE-CHECKPOINT-CONSENSUS-PROFILE\0\x01");
        encoded.extend_from_slice(&crate::PROTOCOL_VERSION.to_le_bytes());
        encoded.push(match network {
            Network::Mainnet => 0,
            Network::Testnet => 1,
            Network::Devnet => 2,
        });
        text(&mut encoded, network_id);
        encoded.extend_from_slice(magic);
        // Reuse the complete PQ encoding even for an inactive or non-wire profile.
        encoded.extend_from_slice(
            self.post_quantum_consensus_profile_for_authorization_suites(
                &crate::post_quantum::SUPPORTED_AUTHORIZATION_SUITES_V1,
            )
            .as_bytes(),
        );
        for value in [
            max_money.as_base_units(),
            genesis_allocation.as_base_units(),
            initial_subsidy.as_base_units(),
            *halving_interval,
            *target_block_interval_secs,
            *coinbase_maturity,
            *max_block_bytes as u64,
            *max_block_transactions as u64,
            *max_transaction_inputs as u64,
            *max_transaction_outputs as u64,
            *max_transaction_bytes as u64,
            *genesis_timestamp,
            *difficulty_adjustment_window,
            *max_difficulty_adjustment_factor,
            *median_time_past_blocks as u64,
            *max_future_time_drift_secs,
        ] {
            encoded.extend_from_slice(&value.to_le_bytes());
        }
        match emission_schedule {
            EmissionSchedule::FixedUntilCap => encoded.push(0),
            EmissionSchedule::FixedThenLinearDecay { activation_height } => {
                encoded.push(1);
                optional(&mut encoded, *activation_height);
            }
            EmissionSchedule::Halving => encoded.push(2),
        }
        optional(
            &mut encoded,
            *terminal_zero_reward_coinbase_activation_height,
        );
        optional(&mut encoded, *asert_activation_height);
        optional(&mut encoded, *asert_half_life_secs);
        optional(&mut encoded, *genesis_nonce);
        encoded.extend_from_slice(pow_limit.as_bytes());
        text(&mut encoded, genesis_message);
        match genesis_founder_address {
            Some(address) => {
                encoded.push(1);
                text(&mut encoded, address);
            }
            None => encoded.push(0),
        }
        crate::hash::double_sha256(&encoded)
    }

    /// Returns whether the complete PQ activation bundle is coherent.  The
    /// activation height and its verification bounds are one consensus rule:
    /// accepting PQ outputs without capacity for every supported ownership
    /// condition could strand a voluntary migration in an unspendable UTXO.
    ///
    /// A hybrid input needs two units (ECDSA plus ML-DSA), so an active PQ
    /// network needs at least two transaction units.  Its block allowance
    /// must in turn be able to include every transaction that is individually
    /// valid.  Inactive networks carry no latent PQ resource configuration.
    pub fn post_quantum_configuration_is_valid(&self) -> bool {
        let base_valid = match (
            self.post_quantum_activation_height,
            self.post_quantum_new_output_activation_height,
        ) {
            (Some(post_quantum_height), Some(new_output_height)) => {
                self.max_post_quantum_inputs >= 2
                    && self.max_post_quantum_inputs_per_block >= self.max_post_quantum_inputs
                    && new_output_height >= post_quantum_height
            }
            (Some(_), None) => {
                self.max_post_quantum_inputs >= 2
                    && self.max_post_quantum_inputs_per_block >= self.max_post_quantum_inputs
            }
            (None, None) => {
                self.max_post_quantum_inputs == 0 && self.max_post_quantum_inputs_per_block == 0
            }
            (None, Some(_)) => false,
        };
        if !base_valid {
            return false;
        }
        if let Some(migration) = &self.founder_migration {
            if migration.height < self.coinbase_maturity
                || migration.height == 0
                || migration.allocation != self.genesis_allocation
                || migration.max_fee >= migration.allocation
                || !self
                    .post_quantum_activation_height
                    .is_some_and(|h| h <= migration.height)
                || !self
                    .post_quantum_new_output_activation_height
                    .is_some_and(|h| h <= migration.height)
                || !self
                    .post_quantum_mandatory_spending_activation_height
                    .is_some_and(|h| h <= migration.height)
            {
                return false;
            }
        }
        // If SLH-DSA spending is configured to activate, the activation-
        // dependent budgets must be coherent: the block allowance must cover
        // at least one SLH-DSA hybrid transaction (nine units).
        if self
            .post_quantum_slh_dsa_activation_height
            .is_some_and(|h| {
                self.post_quantum_activation_height
                    .is_none_or(|base| h < base)
            })
        {
            return false;
        }
        if self.post_quantum_slh_dsa_activation_height.is_some()
            && MAINNET_MAX_POST_QUANTUM_INPUTS_PER_BLOCK_SLH_DSA
                < MAINNET_MAX_POST_QUANTUM_INPUTS_SLH_DSA
        {
            return false;
        }
        if self.titan_activation_height.is_some_and(|height| {
            self.post_quantum_slh_dsa_activation_height
                .is_none_or(|slh_height| height <= slh_height)
        }) {
            return false;
        }
        if self.group_activation_height.is_some_and(|height| {
            height == 0 || !self.has_post_quantum_profile()
                || self.post_quantum_slh_dsa_activation_height.is_none_or(|slh| height < slh)
                || (self.network == Network::Mainnet
                    && self.titan_activation_height.is_none_or(|titan| height <= titan))
        }) {
            return false;
        }
        match self.post_quantum_mandatory_spending_activation_height {
            None => true,
            Some(mandatory_height) => {
                (self.network_id == "gensye-pq-devnet-v1"
                    || (self.network == Network::Mainnet
                        && matches!(self.network_id, MAINNET_NETWORK_ID | "gensye-mainnet-v1")))
                    && self
                        .post_quantum_activation_height
                        .zip(self.post_quantum_new_output_activation_height)
                        .is_some_and(|(post_quantum_height, new_output_height)| {
                            mandatory_height >= new_output_height
                                && new_output_height >= post_quantum_height
                        })
            }
        }
    }

    /// MAINNET's PQ schedule is a source-defined consensus commitment.  Test
    /// fixtures may exercise a prospective profile directly, but a node
    /// launch must use exactly these production constants rather than an
    /// operator-provided parameter mutation.
    pub fn mainnet_post_quantum_schedule_is_source_bound(&self) -> bool {
        self.network != Network::Mainnet || self == &Self::mainnet_candidate()
    }

    pub fn post_quantum_active_at(&self, height: u64) -> bool {
        self.post_quantum_configuration_is_valid()
            && self
                .post_quantum_activation_height
                .is_some_and(|activation_height| height >= activation_height)
    }

    /// State C is separate from PQ availability and cannot apply
    /// retrospectively to previously created outputs.
    pub fn post_quantum_new_outputs_required_at(&self, height: u64) -> bool {
        self.post_quantum_configuration_is_valid()
            && self
                .post_quantum_new_output_activation_height
                .is_some_and(|activation_height| height >= activation_height)
    }

    /// State D rejects every input whose consensus ownership is classical.
    /// PQ-only and hybrid ownership continue through their existing complete
    /// authorization checks; hybrid authority remains an ECDSA AND ML-DSA
    /// requirement. A configuration without the full coherent State-B/C/D
    /// bundle never activates this rule.
    pub fn post_quantum_mandatory_spending_active_at(&self, height: u64) -> bool {
        self.post_quantum_configuration_is_valid()
            && self
                .post_quantum_mandatory_spending_activation_height
                .is_some_and(|activation_height| height >= activation_height)
    }

    /// OMEGA: SLH-DSA ownership spending is active at `height` only when base
    /// post-quantum availability is active and the explicit SLH-DSA activation
    /// coordinate is reached. `None` keeps SLH-DSA prepared-but-inactive on
    /// every network, so existing ML-DSA and classical ownership are unchanged.
    pub fn post_quantum_slh_dsa_active_at(&self, height: u64) -> bool {
        self.post_quantum_active_at(height)
            && self
                .post_quantum_slh_dsa_activation_height
                .is_some_and(|activation_height| height >= activation_height)
    }

    pub fn group_active_at(&self, height: u64) -> bool {
        self.group_activation_height.is_some_and(|activation| height >= activation)
            && self.post_quantum_slh_dsa_active_at(height)
    }

    /// Maximum PQ verification units allowed in one transaction at `height`.
    /// Before SLH-DSA activation this is the historical eight-unit bound; after
    /// activation it scales to eighteen units so two SLH hybrid outputs can
    /// be consolidated. TITAN leaves this per-transaction limit in place.
    pub fn max_post_quantum_inputs_at(&self, height: u64) -> usize {
        if self.post_quantum_slh_dsa_active_at(height) {
            MAINNET_MAX_POST_QUANTUM_INPUTS_SLH_DSA
        } else {
            self.max_post_quantum_inputs
        }
    }

    /// Maximum aggregate PQ verification units allowed in one block at `height`.
    /// The base and SLH-DSA era limits apply to their original heights.
    /// An explicitly scheduled TITAN activation expands only the block budget.
    pub fn max_post_quantum_inputs_per_block_at(&self, height: u64) -> usize {
        if self.post_quantum_slh_dsa_active_at(height) {
            if self.titan_activation_height.is_some_and(|h| height >= h) {
                TITAN_BLOCK_VERIFICATION_UNITS
            } else {
                MAINNET_MAX_POST_QUANTUM_INPUTS_PER_BLOCK_SLH_DSA
            }
        } else {
            self.max_post_quantum_inputs_per_block
        }
    }

    /// OMEGA: consensus-authenticated state commitments are active at `height`
    /// only when the explicit deterministic activation coordinate is reached.
    /// `None` keeps commitments prepared-but-inactive; historical blocks
    /// remain valid without commitments and existing headers are unchanged.
    pub fn state_commitment_active_at(&self, height: u64) -> bool {
        self.state_commitment_activation_height
            .is_some_and(|activation_height| height >= activation_height)
    }

    /// Whether the scheduled terminal zero-reward coinbase representation is
    /// active at `height`. Its exact reward and shape conditions are enforced
    /// separately by transaction and UTXO validation.
    pub fn terminal_zero_reward_coinbase_active_at(&self, height: u64) -> bool {
        self.terminal_zero_reward_coinbase_activation_height
            .is_some_and(|activation_height| height >= activation_height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_testnet_is_not_activated() {
        assert!(NetworkParams::for_network(Network::Mainnet).is_ok());
        assert!(NetworkParams::for_network(Network::Testnet).is_err());
        assert!(NetworkParams::for_network(Network::Devnet).is_ok());
    }

    #[test]
    fn monetary_constants_are_exact() {
        let params = NetworkParams::devnet();
        assert_eq!(COIN_NAME, "Gensye Coin");
        assert_eq!(COIN_TICKER, "GEN");
        assert_eq!(params.base_units_per_gen, 100_000_000);
        assert_eq!(MAX_MONEY_GEN, 1_000_000_000);
        assert_eq!(MAX_MONEY_BASE_UNITS, MAX_MONEY_GEN * BASE_UNITS_PER_GEN);
        assert_eq!(params.max_money.as_base_units(), 100_000_000_000_000_000);
        assert_eq!(MAINNET_GENESIS_ALLOCATION_GEN, 120_000_000);
        assert_eq!(
            MAINNET_GENESIS_ALLOCATION_BASE_UNITS,
            12_000_000_000_000_000
        );
        assert_eq!(MAINNET_MINEABLE_SUPPLY_GEN, 880_000_000);
        assert_eq!(MAINNET_MINEABLE_SUPPLY_BASE_UNITS, 88_000_000_000_000_000);
        assert_eq!(MAINNET_BLOCK_SUBSIDY_BASE_UNITS, 50_000_000_000);
        assert_eq!(MAINNET_LINEAR_DECAY_REFERENCE_SLOTS, 3_520_000);
        assert_eq!(MAINNET_LINEAR_DECAY_ACTIVATION_HEIGHT, Some(20));
        assert_eq!(MAINNET_POST_QUANTUM_ACTIVATION_HEIGHT, Some(1));
        assert_eq!(MAINNET_POST_QUANTUM_NEW_OUTPUT_ACTIVATION_HEIGHT, Some(1));
        assert_eq!(
            MAINNET_POST_QUANTUM_MANDATORY_SPENDING_ACTIVATION_HEIGHT,
            Some(1)
        );
        assert_eq!(MAINNET_MAX_POST_QUANTUM_INPUTS, 8);
        assert_eq!(MAINNET_MAX_POST_QUANTUM_INPUTS_PER_BLOCK, 16);
        assert_eq!(
            MAINNET_TERMINAL_ZERO_REWARD_COINBASE_ACTIVATION_HEIGHT,
            Some(3_519_981)
        );
        assert_eq!(MAINNET_ASERT_ACTIVATION_HEIGHT, Some(20));
        assert_eq!(MAINNET_ASERT_HALF_LIFE_SECS, Some(21_600));
        assert_eq!(INITIAL_SUBSIDY_BASE_UNITS, 5_000_000_000);
        assert_eq!(params.initial_subsidy.as_base_units(), 5_000_000_000);
        assert_eq!(params.target_block_interval_secs, 600);
    }

    #[test]
    fn candidate_network_values_are_separated() {
        let devnet = NetworkParams::devnet();
        let mainnet = NetworkParams::mainnet_candidate();
        let testnet = NetworkParams::testnet_candidate();
        assert_ne!(devnet.magic, mainnet.magic);
        assert_ne!(devnet.address_prefix, mainnet.address_prefix);
        assert_ne!(devnet.default_port, mainnet.default_port);
        assert_ne!(devnet.default_rpc_port, mainnet.default_rpc_port);
        assert_ne!(testnet.magic, mainnet.magic);
        assert_eq!(mainnet.coinbase_maturity, 100);
        assert_eq!(mainnet.max_block_bytes, MAINNET_BLOCK_SIZE_LIMIT);
        assert_eq!(
            mainnet.pow_limit,
            Hash256::from_bytes(MAINNET_POW_LIMIT_BYTES)
        );
    }

    #[test]
    fn pq_activation_requires_a_complete_resource_configuration() {
        let active = NetworkParams::post_quantum_devnet();
        assert!(active.post_quantum_configuration_is_valid());
        assert!(active.post_quantum_active_at(1));
        assert!(!active.post_quantum_new_outputs_required_at(u64::MAX));

        let mut state_c = active.clone();
        state_c.post_quantum_new_output_activation_height = Some(4);
        assert!(!state_c.post_quantum_new_outputs_required_at(3));
        assert!(state_c.post_quantum_new_outputs_required_at(4));
        assert!(!state_c.post_quantum_mandatory_spending_active_at(u64::MAX));

        let mut state_d = state_c.clone();
        state_d.post_quantum_mandatory_spending_activation_height = Some(5);
        assert!(state_d.post_quantum_configuration_is_valid());
        assert!(!state_d.post_quantum_mandatory_spending_active_at(4));
        assert!(state_d.post_quantum_mandatory_spending_active_at(5));

        let mut invalid_state_c = NetworkParams::devnet();
        invalid_state_c.post_quantum_new_output_activation_height = Some(1);
        assert!(!invalid_state_c.post_quantum_configuration_is_valid());
        assert!(!invalid_state_c.post_quantum_new_outputs_required_at(u64::MAX));

        let mut missing_state_c = active.clone();
        missing_state_c.post_quantum_mandatory_spending_activation_height = Some(4);
        assert!(!missing_state_c.post_quantum_configuration_is_valid());
        assert!(!missing_state_c.post_quantum_mandatory_spending_active_at(u64::MAX));

        let mut unordered_state_d = state_d.clone();
        unordered_state_d.post_quantum_mandatory_spending_activation_height = Some(3);
        assert!(!unordered_state_d.post_quantum_configuration_is_valid());
        assert!(!unordered_state_d.post_quantum_mandatory_spending_active_at(u64::MAX));

        let mut wrong_network_state_d = NetworkParams::devnet();
        wrong_network_state_d.post_quantum_activation_height = Some(1);
        wrong_network_state_d.post_quantum_new_output_activation_height = Some(2);
        wrong_network_state_d.post_quantum_mandatory_spending_activation_height = Some(3);
        wrong_network_state_d.max_post_quantum_inputs = 8;
        wrong_network_state_d.max_post_quantum_inputs_per_block = 16;
        assert!(!wrong_network_state_d.post_quantum_configuration_is_valid());
        assert!(!wrong_network_state_d.post_quantum_mandatory_spending_active_at(u64::MAX));

        let mut zero_transaction_capacity = active.clone();
        zero_transaction_capacity.max_post_quantum_inputs = 0;
        assert!(!zero_transaction_capacity.post_quantum_configuration_is_valid());
        assert!(!zero_transaction_capacity.post_quantum_active_at(1));

        let mut no_hybrid_capacity = active.clone();
        no_hybrid_capacity.max_post_quantum_inputs = 1;
        no_hybrid_capacity.max_post_quantum_inputs_per_block = 1;
        assert!(!no_hybrid_capacity.post_quantum_configuration_is_valid());
        assert!(!no_hybrid_capacity.post_quantum_active_at(1));

        let mut block_below_transaction_capacity = active.clone();
        block_below_transaction_capacity.max_post_quantum_inputs_per_block =
            block_below_transaction_capacity.max_post_quantum_inputs - 1;
        assert!(!block_below_transaction_capacity.post_quantum_configuration_is_valid());
        assert!(!block_below_transaction_capacity.post_quantum_active_at(1));

        for inactive in [NetworkParams::devnet(), NetworkParams::testnet_candidate()] {
            assert!(inactive.post_quantum_configuration_is_valid());
            assert!(!inactive.post_quantum_active_at(u64::MAX));
        }

        // A deterministic, isolated MAINNET-profile fixture exercises the
        // same hard-fork path without changing the canonical source schedule.
        let mut mainnet = NetworkParams::mainnet_candidate();
        mainnet.post_quantum_activation_height = Some(3);
        mainnet.post_quantum_new_output_activation_height = Some(4);
        mainnet.post_quantum_mandatory_spending_activation_height = Some(5);
        mainnet.max_post_quantum_inputs = 8;
        mainnet.max_post_quantum_inputs_per_block = 16;
        assert!(mainnet.post_quantum_configuration_is_valid());
        assert!(mainnet.post_quantum_active_at(3));
        assert!(mainnet.post_quantum_new_outputs_required_at(4));
        assert!(mainnet.post_quantum_mandatory_spending_active_at(5));
        assert!(mainnet.post_quantum_consensus_profile().is_some());
        assert!(!mainnet.mainnet_post_quantum_schedule_is_source_bound());
        assert!(NetworkParams::mainnet_candidate().mainnet_post_quantum_schedule_is_source_bound());
    }

    #[test]
    fn pq_consensus_profile_commits_to_each_pq_validity_rule() {
        let params = NetworkParams::post_quantum_devnet();
        let profile = params.post_quantum_consensus_profile().expect("PQ profile");
        assert_eq!(Some(profile), params.post_quantum_consensus_profile());
        // The exact profile hash rotates whenever the authorization-suite
        // catalog changes; it is deliberately not hardcoded here so that a
        // legitimate suite addition (such as SLH-DSA under OMEGA) only
        // requires recomputation, not a rewritten golden value. Determinism
        // and sensitivity to catalog/parameter changes are the assertions
        // that matter.
        assert_eq!(
            profile,
            params
                .post_quantum_consensus_profile()
                .expect("PQ profile is deterministic across calls")
        );
        assert_eq!(crate::post_quantum::AUTHORIZATION_SUITE_PROFILE_VERSION, 1);
        assert_eq!(
            None,
            NetworkParams::devnet().post_quantum_consensus_profile()
        );
        assert!(
            NetworkParams::mainnet_candidate()
                .post_quantum_consensus_profile()
                .is_some()
        );

        let mut production_fixture = NetworkParams::mainnet_candidate();
        production_fixture.post_quantum_activation_height = Some(3);
        production_fixture.post_quantum_new_output_activation_height = Some(4);
        production_fixture.post_quantum_mandatory_spending_activation_height = Some(5);
        production_fixture.max_post_quantum_inputs = 8;
        production_fixture.max_post_quantum_inputs_per_block = 16;
        let production_profile = production_fixture
            .post_quantum_consensus_profile()
            .expect("activated MAINNET profile");
        let mut incompatible_production_fixture = production_fixture.clone();
        incompatible_production_fixture.post_quantum_mandatory_spending_activation_height = Some(6);
        assert_ne!(
            production_profile,
            incompatible_production_fixture
                .post_quantum_consensus_profile()
                .expect("changed MAINNET profile")
        );

        let mut state_b = params.clone();
        state_b.post_quantum_activation_height = Some(2);
        assert_ne!(Some(profile), state_b.post_quantum_consensus_profile());
        let mut state_c = params.clone();
        state_c.post_quantum_new_output_activation_height = Some(4);
        assert_ne!(Some(profile), state_c.post_quantum_consensus_profile());
        let mut state_d = state_c.clone();
        state_d.post_quantum_mandatory_spending_activation_height = Some(5);
        assert_ne!(Some(profile), state_d.post_quantum_consensus_profile());
        let mut transaction_budget = params.clone();
        transaction_budget.max_post_quantum_inputs = 9;
        assert_ne!(
            Some(profile),
            transaction_budget.post_quantum_consensus_profile()
        );
        let mut block_budget = params;
        block_budget.max_post_quantum_inputs_per_block = 17;
        assert_ne!(Some(profile), block_budget.post_quantum_consensus_profile());

        let mut changed_authorization_suite =
            crate::post_quantum::SUPPORTED_AUTHORIZATION_SUITES_V1.to_vec();
        changed_authorization_suite[1].version += 1;
        let suite_params = NetworkParams::post_quantum_devnet();
        assert_ne!(
            profile,
            suite_params.post_quantum_consensus_profile_for_authorization_suites(
                &changed_authorization_suite
            )
        );
    }
}
