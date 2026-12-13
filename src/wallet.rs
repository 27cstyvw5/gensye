use core::fmt;

use argon2::{Algorithm, Argon2, Params as ArgonParams, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

use crate::{
    Address, Amount, CryptoError, Hash256, KeyPair, NetworkParams, OutPoint, PublicKeyHash,
    Transaction, TransactionError, TxInput, TxOutput, UnlockingData, UtxoEntry, UtxoSet,
    post_quantum::{
        HybridUnlockingData, PqAddress, PqError, PqKeyPair, PqOutputCondition, PqUnlockingData,
    },
};
use zeroize::Zeroizing;

/// Wallet policy only. Consensus accepts any non-negative fee implied by
/// inputs minus outputs.
pub const DEFAULT_DEVNET_FEE: Amount = Amount::from_base_units(1_000);
pub const DEVNET_DUST_LIMIT: Amount = Amount::from_base_units(546);
// Versioned PQ backup envelopes.
//
// V1 stored an unauthenticated network identifier.  V2 authenticates the
// complete signing-domain identity (network identifier and transaction magic)
// as AEAD associated data.  V3 keeps the V2 layout and identity binding and
// adds an authenticated, fixed KDF-profile selector plus a materially stronger
// default Argon2id profile.  V1 and V2 remain readable for recovery; only V3 is
// ever written by [`PqWallet::export_encrypted_backup`].
pub(crate) const PQ_BACKUP_MAGIC_V1: &[u8; 8] = b"GSYPQB01";
pub(crate) const PQ_BACKUP_MAGIC_V2: &[u8; 8] = b"GSYPQB02";
/// Envelope magic written for new encrypted PQ backups.
pub const PQ_BACKUP_MAGIC_V3: &[u8; 8] = b"GSYPQB03";
pub const PQ_BACKUP_SALT_LEN: usize = 16;
pub const PQ_BACKUP_NONCE_LEN: usize = 24;
const PQ_BACKUP_KEY_LEN: usize = 32;
pub const PQ_BACKUP_MAX_KEYS: usize = 1_024;
pub const PQ_BACKUP_MAX_BYTES: usize = 5 * 1024 * 1024;

const PQ_BACKUP_FORMAT_VERSION_V1: u8 = 1;
const PQ_BACKUP_FORMAT_VERSION_V2: u8 = 2;
const PQ_BACKUP_FORMAT_VERSION_V3: u8 = 3;
/// Envelope format written by new exports and by an explicit format upgrade.
pub const PQ_BACKUP_CURRENT_FORMAT_VERSION: u8 = PQ_BACKUP_FORMAT_VERSION_V3;

/// A fixed Argon2id parameter profile for an encrypted PQ backup.
///
/// The envelope carries only the small profile index; memory cost, time cost
/// and parallelism are never read from the file. This keeps an attacker from
/// forcing an arbitrary memory/CPU allocation from a hostile backup or wallet
/// file and lets a future hardening change add a row without changing the
/// wire layout. Profiles are authenticated as AEAD associated data, so an
/// envelope cannot silently claim a different profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqBackupKdfProfile {
    /// Version index written into the V3 envelope.
    pub version: u8,
    /// Argon2 memory cost in KiB.
    pub m_cost_kib: u32,
    /// Argon2 time cost (iterations).
    pub t_cost: u32,
    /// Argon2 parallelism (lanes).
    pub p_cost: u32,
}

/// Closed, version-indexed Argon2id profile table for PQ backups.
///
/// * Profile 1 is the historical V1/V2 profile (19,456 KiB, t=2, p=1) and is
///   retained only to decrypt existing backups.
/// * Profile 2 is the current V3 profile (65,536 KiB, t=4, p=1): 3.4x the
///   memory and about 6.6x the derivation work of profile 1.
///
/// The code refuses a profile index that is not in this table and also refuses
/// any table row above [`PQ_BACKUP_MAX_KDF_M_COST_KIB`], bounding the actual
/// allocation before Argon2 is invoked.
pub const PQ_BACKUP_KDF_PROFILES: &[PqBackupKdfProfile] = &[
    PqBackupKdfProfile {
        version: 1,
        m_cost_kib: 19_456,
        t_cost: 2,
        p_cost: 1,
    },
    PqBackupKdfProfile {
        version: 2,
        m_cost_kib: 65_536,
        t_cost: 4,
        p_cost: 1,
    },
];

/// KDF profile written by new exports and selected by
/// [`EncryptedPqWalletStore::migrate_to_current_format`](crate::EncryptedPqWalletStore::migrate_to_current_format).
pub const PQ_BACKUP_CURRENT_KDF_PROFILE_VERSION: u8 = 2;
/// Hard allocation ceiling for any KDF profile row.
pub const PQ_BACKUP_MAX_KDF_M_COST_KIB: u32 = 65_536;

/// Looks up a fixed KDF profile by its envelope version index.
pub fn pq_backup_kdf_profile(version: u8) -> Option<&'static PqBackupKdfProfile> {
    PQ_BACKUP_KDF_PROFILES
        .iter()
        .find(|profile| profile.version == version)
}

fn checked_pq_backup_kdf_profile(version: u8) -> Result<&'static PqBackupKdfProfile, WalletError> {
    let profile = pq_backup_kdf_profile(version).ok_or(WalletError::InvalidBackup)?;
    if profile.m_cost_kib > PQ_BACKUP_MAX_KDF_M_COST_KIB
        || profile.m_cost_kib < 8
        || profile.t_cost == 0
        || profile.p_cost == 0
    {
        return Err(WalletError::InvalidBackup);
    }
    Ok(profile)
}

#[derive(Clone)]
struct WalletKey {
    key_pair: KeyPair,
    address: Address,
}

/// An in-memory DEVNET wallet. It deliberately has no persistence or custom
/// encryption; production key storage is outside Milestone 2.
#[derive(Clone)]
pub struct Wallet {
    address_prefix: u8,
    // Classical P2PKH addresses also carry only a prefix.  Keep the complete
    // signing domain with the custody object so an offline caller cannot
    // select a different network magic after key creation.
    network_id: &'static str,
    network_magic: [u8; 4],
    keys: Vec<WalletKey>,
}

#[derive(Clone)]
struct PqWalletKey {
    key_pair: PqKeyPair,
    address: PqAddress,
}

/// An in-memory ML-DSA-65 wallet for the separately identified PQ DEVNET.
/// It neither mutates legacy wallet records nor permits use before the
/// isolated-network activation height.
#[derive(Clone)]
pub struct PqWallet {
    address_prefix: u8,
    // Addresses carry only a prefix, so retain the full signing-domain
    // identity separately.  This prevents an offline caller from silently
    // reusing an experimental key under parameters that happen to share an
    // address prefix but have a different transaction-signing domain.
    network_id: &'static str,
    network_magic: [u8; 4],
    keys: Vec<PqWalletKey>,
    // Restoring this wallet from its authenticated encrypted payload is the
    // only operation that proves the backup is recoverable. Merely holding a
    // backup file, creating a second wallet, or exporting a payload does not.
    backup_recovery_verified: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedUtxo {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
}

/// Consensus ownership kind of a PQ custody output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PqOwnershipKind {
    /// One ML-DSA-65 signature.
    PqOnly,
    /// Mandatory ECDSA (secp256k1) AND ML-DSA-65 signatures.
    Hybrid,
}

/// A PQ custody wallet's view of one owned UTXO, including hybrid conditions.
///
/// [`PqWallet::owned_utxos`] intentionally reports only PQ-only custody and is
/// unchanged. This type is the operator-facing classification: a hybrid output
/// is owned by the PQ key but is **not** freely spendable without the matching
/// classical key, so callers must not fold it into a PQ-only spendable balance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqOwnedUtxo {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
    pub ownership: PqOwnershipKind,
    /// Classical HASH160 that must also sign when `ownership` is
    /// [`PqOwnershipKind::Hybrid`].
    pub classical_public_key_hash: Option<[u8; 20]>,
}

impl PqOwnedUtxo {
    /// Whether this output requires a matching secp256k1 key as well.
    pub const fn requires_classical_key(&self) -> bool {
        matches!(self.ownership, PqOwnershipKind::Hybrid)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatedTransaction {
    pub transaction: Transaction,
    pub fee: Amount,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MigrationPreflightStatus {
    Ready,
    /// The caller's earlier confirmed UTXO snapshot is not the current view
    /// used for this assessment.
    StaleConfirmedView,
    /// A selected classical input appears in the caller-supplied local lock
    /// set. The wallet does not create or persist locks itself.
    LockedCoin,
    /// A selected classical input is also referenced by a caller-supplied
    /// pending transaction. This is an advisory local conflict, not consensus
    /// admission or a mempool reservation.
    PendingConflict,
    AlreadyPostQuantumProtected,
    Immature,
    InsufficientFunds,
    MissingPostQuantumKey,
    ChangeDestinationNotOwned,
    BackupRecoveryNotVerified,
    WrongNetwork,
    ActivationBoundaryRisk,
    RestrictedByStateD,
    PostQuantumNotActive,
    InvalidConfiguration,
}

impl fmt::Display for MigrationPreflightStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ready => "ready",
            Self::StaleConfirmedView => "stale confirmed UTXO view",
            Self::LockedCoin => "selected coin is locally locked",
            Self::PendingConflict => "selected coin conflicts with a pending transaction",
            Self::AlreadyPostQuantumProtected => "already post-quantum protected",
            Self::Immature => "immature",
            Self::InsufficientFunds => "insufficient funds",
            Self::MissingPostQuantumKey => "missing post-quantum key",
            Self::ChangeDestinationNotOwned => "change destination not owned",
            Self::BackupRecoveryNotVerified => "backup recovery not verified",
            Self::WrongNetwork => "wrong network",
            Self::ActivationBoundaryRisk => "activation boundary risk",
            Self::RestrictedByStateD => "restricted by State D",
            Self::PostQuantumNotActive => "post-quantum ownership not active",
            Self::InvalidConfiguration => "invalid configuration",
        })
    }
}

/// One wallet-owned classical input considered by migration preparation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPreflightInput {
    pub outpoint: OutPoint,
    pub value: Amount,
    pub block_height: u64,
    pub is_coinbase: bool,
}

/// A read-only classical-to-PQ migration assessment.
///
/// `candidate_height_valid` describes whether this wallet can construct an
/// input/output shape that satisfies the contextual rules at the proposed
/// candidate height. It is not a signature check, admission decision, or a
/// promise that an unconfirmed transaction remains valid in later blocks.
/// `status` is `Ready` only when no safety blocker remains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPreflight {
    pub status: MigrationPreflightStatus,
    /// Every applicable reason preventing `Ready`, in stable priority order.
    pub blockers: Vec<MigrationPreflightStatus>,
    pub candidate_height: u64,
    pub candidate_height_valid: bool,
    /// The first next height at which this prepared shape would cease to be
    /// valid, when the candidate itself is valid.
    pub activation_boundary_risk_height: Option<u64>,
    pub selected_inputs: Vec<MigrationPreflightInput>,
    pub classical_confirmed_value: Amount,
    pub classical_spendable_value: Amount,
    pub classical_immature_value: Amount,
    pub pq_only_protected_value: Amount,
    pub hybrid_protected_value: Amount,
    pub required_value: Amount,
    pub selected_value: Amount,
    pub recipient_value: Amount,
    pub change_value: Option<Amount>,
    pub actual_fee: Option<Amount>,
    pub destination_is_owner_controlled: bool,
    pub change_destination_is_owner_controlled: bool,
    pub pq_backup_recovery_verified: bool,
}

/// Caller-supplied local context for a read-only migration reconciliation.
///
/// Wallets do not retain an authoritative chain cache, lock table, or mempool.
/// The caller must therefore supply both the earlier confirmed snapshot it was
/// using and the latest confirmed snapshot obtained from its chain source. A
/// lock or pending transaction is advisory local state only: this type neither
/// persists it nor gives it any consensus or ownership authority.
#[derive(Clone, Copy, Debug)]
pub struct MigrationReconciliationInputs<'a> {
    pub observed_confirmed_utxos: &'a UtxoSet,
    pub current_confirmed_utxos: &'a UtxoSet,
    pub locked_outpoints: &'a [OutPoint],
    pub pending_transactions: &'a [Transaction],
}

/// Read-only reconciliation of migration preflight with caller-owned local
/// chain and pending-work context.
///
/// `preflight` is always calculated from `current_confirmed_utxos`, never from
/// the earlier observed view. `status` is `Ready` only when that preflight is
/// ready, the observed view exactly matches the supplied current one, and no
/// selected input appears in the local lock or pending-conflict inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReconciliation {
    pub status: MigrationPreflightStatus,
    /// Every applicable blocker in deterministic priority order.
    pub blockers: Vec<MigrationPreflightStatus>,
    pub preflight: MigrationPreflight,
    pub confirmed_view_is_current: bool,
    pub locked_selected_inputs: Vec<OutPoint>,
    pub pending_conflicting_selected_inputs: Vec<OutPoint>,
}

impl Wallet {
    pub fn create(params: &NetworkParams) -> Result<Self, WalletError> {
        let mut wallet = Self {
            address_prefix: params.address_prefix,
            network_id: params.network_id,
            network_magic: params.magic,
            keys: Vec::new(),
        };
        wallet.new_address()?;
        Ok(wallet)
    }

    pub fn from_key_pair(params: &NetworkParams, key_pair: KeyPair) -> Self {
        let address = Address::from_public_key(params.address_prefix, &key_pair.public_key());
        Self {
            address_prefix: params.address_prefix,
            network_id: params.network_id,
            network_magic: params.magic,
            keys: vec![WalletKey { key_pair, address }],
        }
    }

    pub fn from_key_pairs(params: &NetworkParams, key_pairs: Vec<KeyPair>) -> Self {
        let keys = key_pairs
            .into_iter()
            .map(|key_pair| {
                let address =
                    Address::from_public_key(params.address_prefix, &key_pair.public_key());
                WalletKey { key_pair, address }
            })
            .collect();
        Self {
            address_prefix: params.address_prefix,
            network_id: params.network_id,
            network_magic: params.magic,
            keys,
        }
    }

    pub(crate) fn secret_key_bytes(&self) -> Vec<Zeroizing<[u8; 32]>> {
        self.keys
            .iter()
            .map(|key| key.key_pair.secret_bytes())
            .collect()
    }

    /// Returns cloned classical signing keys for explicit local signing flows.
    ///
    /// The only shipped use is producing the mandatory classical half of a
    /// hybrid (ECDSA AND ML-DSA-65) PQ input. The returned objects sign; they
    /// never serialize or format secret bytes. Callers that already hold their
    /// own [`KeyPair`]s (offline custody) can use those instead.
    pub fn classical_key_pairs(&self) -> Vec<KeyPair> {
        self.keys.iter().map(|key| key.key_pair.clone()).collect()
    }

    pub fn new_address(&mut self) -> Result<Address, WalletError> {
        let key_pair = KeyPair::generate()?;
        let address = Address::from_public_key(self.address_prefix, &key_pair.public_key());
        self.keys.push(WalletKey {
            key_pair,
            address: address.clone(),
        });
        Ok(address)
    }

    pub fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.keys.iter().map(|key| &key.address)
    }

    pub fn primary_address(&self) -> Result<&Address, WalletError> {
        self.addresses().next().ok_or(WalletError::NoKeys)
    }

    pub fn owns(&self, public_key_hash: PublicKeyHash) -> bool {
        self.keys
            .iter()
            .any(|key| key.address.public_key_hash() == public_key_hash)
    }

    pub fn owned_utxos(&self, utxos: &UtxoSet) -> Vec<OwnedUtxo> {
        utxos
            .iter()
            .filter_map(|(outpoint, entry)| {
                PublicKeyHash::from_recipient_bytes(&entry.output.recipient)
                    .ok()
                    .filter(|hash| self.owns(*hash))
                    .map(|_| OwnedUtxo {
                        outpoint: outpoint.clone(),
                        entry: entry.clone(),
                    })
            })
            .collect()
    }

    pub fn confirmed_balance(&self, utxos: &UtxoSet) -> Result<Amount, WalletError> {
        self.owned_utxos(utxos)
            .iter()
            .try_fold(Amount::ZERO, |sum, utxo| {
                sum.checked_add(utxo.entry.output.value)
                    .ok_or(WalletError::AmountOverflow)
            })
    }

    pub fn spendable_balance(
        &self,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<Amount, WalletError> {
        self.spendable_utxos(utxos, spend_height, params)
            .iter()
            .try_fold(Amount::ZERO, |sum, utxo| {
                sum.checked_add(utxo.entry.output.value)
                    .ok_or(WalletError::AmountOverflow)
            })
    }

    pub fn create_transaction(
        &self,
        destination: &Address,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<CreatedTransaction, WalletError> {
        if !self.matches_params(params) || destination.version() != params.address_prefix {
            return Err(WalletError::WrongNetworkAddress);
        }
        if amount == Amount::ZERO {
            return Err(WalletError::ZeroPayment);
        }
        let required = amount
            .checked_add(requested_fee)
            .ok_or(WalletError::AmountOverflow)?;
        if params.post_quantum_mandatory_spending_active_at(spend_height)
            && !self
                .mature_owned_utxos(utxos, spend_height, params)
                .is_empty()
        {
            return Err(WalletError::ClassicalSpendingRestricted);
        }

        let mut candidates = self.spendable_utxos(utxos, spend_height, params);
        candidates.sort_by(|left, right| {
            left.entry
                .block_height
                .cmp(&right.entry.block_height)
                .then_with(|| left.outpoint.cmp(&right.outpoint))
        });

        let mut selected = Vec::new();
        let mut selected_total = Amount::ZERO;
        for candidate in candidates {
            selected_total = selected_total
                .checked_add(candidate.entry.output.value)
                .ok_or(WalletError::AmountOverflow)?;
            selected.push(candidate);
            if selected_total >= required {
                break;
            }
        }
        if selected_total < required {
            return Err(WalletError::InsufficientFunds {
                available: selected_total,
                required,
            });
        }

        let mut outputs = vec![TxOutput {
            value: amount,
            recipient: destination.public_key_hash().as_bytes().to_vec(),
        }];
        let change = selected_total
            .checked_sub(required)
            .ok_or(WalletError::AmountUnderflow)?;
        let actual_fee = if change >= DEVNET_DUST_LIMIT {
            let change_hash =
                PublicKeyHash::from_recipient_bytes(&selected[0].entry.output.recipient)?;
            outputs.push(TxOutput {
                value: change,
                recipient: change_hash.as_bytes().to_vec(),
            });
            requested_fee
        } else {
            requested_fee
                .checked_add(change)
                .ok_or(WalletError::AmountOverflow)?
        };

        let previous_outputs: Vec<TxOutput> = selected
            .iter()
            .map(|utxo| utxo.entry.output.clone())
            .collect();
        let mut transaction = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: selected
                .iter()
                .map(|utxo| TxInput {
                    previous_output: Some(utxo.outpoint.clone()),
                    unlocking_data: Vec::new(),
                    sequence: u32::MAX,
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        self.sign_transaction(&mut transaction, &previous_outputs, params)?;

        // Consensus independently verifies what the wallet produced.
        let mut verification_state = utxos.clone();
        let verified_fee = verification_state
            .apply_transaction(&transaction, spend_height, params)
            .map_err(WalletError::ConsensusRejected)?;
        if verified_fee != actual_fee {
            return Err(WalletError::FeeMismatch);
        }
        Ok(CreatedTransaction {
            transaction,
            fee: actual_fee,
        })
    }

    /// Constructs a voluntary classical-to-PQ migration payment for the
    /// separately identified PQ DEVNET.  It is an ordinary classical spend:
    /// only its destination uses the new, already-gated ownership encoding.
    /// No historical UTXO is reinterpreted and no new consensus exception is
    /// introduced.
    pub fn create_post_quantum_migration(
        &self,
        destination: &PqAddress,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<CreatedTransaction, WalletError> {
        self.create_post_quantum_migration_with_change_wallet(
            destination,
            None,
            amount,
            requested_fee,
            utxos,
            spend_height,
            params,
        )
    }

    /// Constructs a classical-to-PQ payment with an explicitly owned PQ
    /// change destination.  At State C a partial migration must name the
    /// sender's custody wallet for change: the payment recipient is not
    /// evidence that the sender controls it.  `None` is retained only for a
    /// full-balance sweep (or dust absorbed into the fee), where no change
    /// output is created.
    ///
    /// The eight explicit inputs are intentionally kept separate: each
    /// represents a distinct security-relevant decision (destination, change
    /// wallet, amount, fee, UTXO set, spend height, network parameters).
    /// Combining them into a parameter object would not reduce coupling or
    /// improve safety, so the `too_many_arguments` lint is allowed at this
    /// function only.
    #[allow(clippy::too_many_arguments)]
    pub fn create_post_quantum_migration_with_change_wallet(
        &self,
        destination: &PqAddress,
        change_wallet: Option<&PqWallet>,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<CreatedTransaction, WalletError> {
        if !self.matches_params(params) {
            return Err(WalletError::WrongNetworkAddress);
        }
        if !params.post_quantum_active_at(spend_height) {
            return Err(WalletError::PostQuantumNotActive);
        }
        if params.post_quantum_mandatory_spending_active_at(spend_height) {
            return Err(WalletError::ClassicalSpendingRestricted);
        }
        if destination.network_prefix() != params.address_prefix {
            return Err(WalletError::WrongNetworkAddress);
        }
        if amount == Amount::ZERO {
            return Err(WalletError::ZeroPayment);
        }
        let required = amount
            .checked_add(requested_fee)
            .ok_or(WalletError::AmountOverflow)?;
        let mut candidates = self.spendable_utxos(utxos, spend_height, params);
        candidates.sort_by(|left, right| {
            left.entry
                .block_height
                .cmp(&right.entry.block_height)
                .then_with(|| left.outpoint.cmp(&right.outpoint))
        });
        let mut selected = Vec::new();
        let mut selected_total = Amount::ZERO;
        for candidate in candidates {
            selected_total = selected_total
                .checked_add(candidate.entry.output.value)
                .ok_or(WalletError::AmountOverflow)?;
            selected.push(candidate);
            if selected_total >= required {
                break;
            }
        }
        if selected_total < required {
            return Err(WalletError::InsufficientFunds {
                available: selected_total,
                required,
            });
        }
        let mut outputs = vec![TxOutput {
            value: amount,
            recipient: destination.condition().recipient(),
        }];
        let change = selected_total
            .checked_sub(required)
            .ok_or(WalletError::AmountUnderflow)?;
        let actual_fee = if change >= DEVNET_DUST_LIMIT {
            // State C cannot recreate a classical output.  More importantly,
            // the payment destination may belong to another party, so it
            // must never be reused as implicit change.  Require a wallet
            // which holds the key for the distinct PQ change address.
            let change_recipient = if params.post_quantum_new_outputs_required_at(spend_height) {
                let change_wallet =
                    change_wallet.ok_or(WalletError::PqChangeDestinationRequired)?;
                if change_wallet.address_prefix != params.address_prefix
                    || change_wallet.network_id != params.network_id
                    || change_wallet.network_magic != params.magic
                {
                    return Err(WalletError::WrongNetworkAddress);
                }
                change_wallet.primary_address()?.condition().recipient()
            } else {
                let change_hash =
                    PublicKeyHash::from_recipient_bytes(&selected[0].entry.output.recipient)?;
                change_hash.as_bytes().to_vec()
            };
            outputs.push(TxOutput {
                value: change,
                recipient: change_recipient,
            });
            requested_fee
        } else {
            requested_fee
                .checked_add(change)
                .ok_or(WalletError::AmountOverflow)?
        };
        let previous_outputs: Vec<TxOutput> = selected
            .iter()
            .map(|utxo| utxo.entry.output.clone())
            .collect();
        let mut transaction = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: selected
                .iter()
                .map(|utxo| TxInput {
                    previous_output: Some(utxo.outpoint.clone()),
                    unlocking_data: Vec::new(),
                    sequence: u32::MAX,
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        self.sign_transaction(&mut transaction, &previous_outputs, params)?;
        let mut verification_state = utxos.clone();
        let verified_fee = verification_state
            .apply_transaction(&transaction, spend_height, params)
            .map_err(WalletError::ConsensusRejected)?;
        if verified_fee != actual_fee {
            return Err(WalletError::FeeMismatch);
        }
        Ok(CreatedTransaction {
            transaction,
            fee: actual_fee,
        })
    }

    /// Reassesses and then constructs a classical-to-PQ migration against the
    /// supplied current confirmed UTXO view.
    ///
    /// This is the owner-facing execution boundary for the read-only Phase
    /// 15T preflight.  It intentionally accepts no previously returned
    /// `MigrationPreflight`: chain state, maturity, activation rules, keys,
    /// and selected inputs can all have changed since an earlier assessment.
    /// A returned transaction is only locally constructed and consensus-
    /// checked against this view; callers must still submit it through normal
    /// admission, which makes no promise of relay or future inclusion.
    ///
    /// Pass `Some(destination_wallet)` for a self-migration. Pass `None` for
    /// an intentional transfer to an external PQ recipient. At State C,
    /// material change always requires the separately supplied sender wallet.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_post_quantum_migration(
        &self,
        destination: &PqAddress,
        destination_wallet: Option<&PqWallet>,
        change_wallet: Option<&PqWallet>,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<CreatedTransaction, WalletError> {
        let assessment = self.preflight_post_quantum_migration(
            destination,
            destination_wallet,
            change_wallet,
            amount,
            requested_fee,
            utxos,
            spend_height,
            params,
        );
        if assessment.status != MigrationPreflightStatus::Ready {
            return Err(WalletError::MigrationExecutionBlocked(assessment.status));
        }

        // The existing builder remains the single construction, signing, and
        // consensus-validation implementation. Both calls observe the same
        // immutable UTXO view and deterministic selection order; no cached
        // preflight result can select or authorize inputs here.
        self.create_post_quantum_migration_with_change_wallet(
            destination,
            change_wallet,
            amount,
            requested_fee,
            utxos,
            spend_height,
            params,
        )
    }

    /// Reconciles a proposed migration with a freshly supplied confirmed UTXO
    /// view before the execution boundary is invoked.
    ///
    /// This method is deliberately read-only: it does not construct, sign,
    /// reserve, broadcast, or submit a transaction. In particular, pending
    /// transactions are caller observations and are not treated as a durable
    /// wallet lock or as a consensus decision. A caller that receives `Ready`
    /// must still use [`Self::execute_post_quantum_migration`] with the same
    /// current confirmed view; normal node admission remains authoritative.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_post_quantum_migration(
        &self,
        destination: &PqAddress,
        destination_wallet: Option<&PqWallet>,
        change_wallet: Option<&PqWallet>,
        amount: Amount,
        requested_fee: Amount,
        reconciliation: MigrationReconciliationInputs<'_>,
        candidate_height: u64,
        params: &NetworkParams,
    ) -> MigrationReconciliation {
        let preflight = self.preflight_post_quantum_migration(
            destination,
            destination_wallet,
            change_wallet,
            amount,
            requested_fee,
            reconciliation.current_confirmed_utxos,
            candidate_height,
            params,
        );
        let selected_inputs: Vec<&OutPoint> = preflight
            .selected_inputs
            .iter()
            .map(|input| &input.outpoint)
            .collect();
        let mut locked_selected_inputs: Vec<OutPoint> = reconciliation
            .locked_outpoints
            .iter()
            .filter(|outpoint| selected_inputs.contains(outpoint))
            .cloned()
            .collect();
        locked_selected_inputs.sort();
        locked_selected_inputs.dedup();

        let mut pending_conflicting_selected_inputs: Vec<OutPoint> = reconciliation
            .pending_transactions
            .iter()
            .flat_map(|transaction| transaction.inputs.iter())
            .filter_map(|input| input.previous_output.as_ref())
            .filter(|outpoint| selected_inputs.contains(outpoint))
            .cloned()
            .collect();
        pending_conflicting_selected_inputs.sort();
        pending_conflicting_selected_inputs.dedup();

        let confirmed_view_is_current =
            reconciliation.observed_confirmed_utxos == reconciliation.current_confirmed_utxos;
        let mut blockers = preflight.blockers.clone();
        if !confirmed_view_is_current {
            blockers.push(MigrationPreflightStatus::StaleConfirmedView);
        }
        if !locked_selected_inputs.is_empty() {
            blockers.push(MigrationPreflightStatus::LockedCoin);
        }
        if !pending_conflicting_selected_inputs.is_empty() {
            blockers.push(MigrationPreflightStatus::PendingConflict);
        }
        let status = blockers.first().copied().unwrap_or(preflight.status);

        MigrationReconciliation {
            status,
            blockers,
            preflight,
            confirmed_view_is_current,
            locked_selected_inputs,
            pending_conflicting_selected_inputs,
        }
    }

    /// Assesses a classical-to-PQ migration without constructing, signing,
    /// verifying, admitting, or broadcasting a transaction.
    ///
    /// `destination_wallet` is local custody evidence for a self-controlled
    /// recipient. Pass `None` for a deliberately external recipient; valid PQ
    /// address encoding alone is never reported as owner control. At State C,
    /// material change requires `change_wallet`. A wallet restored from an
    /// authenticated encrypted backup is marked as recovery-verified; a key
    /// created only in memory is not.
    #[allow(clippy::too_many_arguments)]
    pub fn preflight_post_quantum_migration(
        &self,
        destination: &PqAddress,
        destination_wallet: Option<&PqWallet>,
        change_wallet: Option<&PqWallet>,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        candidate_height: u64,
        params: &NetworkParams,
    ) -> MigrationPreflight {
        let mut blockers = Vec::new();
        let wallet_matches_network = self.matches_params(params);
        let destination_matches_network = destination.network_prefix() == params.address_prefix;
        let supplied_wallets_match_network = destination_wallet
            .into_iter()
            .chain(change_wallet)
            .all(|wallet| wallet.matches_params(params));

        if !params.post_quantum_configuration_is_valid()
            || !wallet_matches_network
            || !destination_matches_network
            || !supplied_wallets_match_network
        {
            blockers.push(
                if wallet_matches_network
                    && destination_matches_network
                    && supplied_wallets_match_network
                {
                    MigrationPreflightStatus::InvalidConfiguration
                } else {
                    MigrationPreflightStatus::WrongNetwork
                },
            );
        }
        if !params.post_quantum_active_at(candidate_height) {
            blockers.push(MigrationPreflightStatus::PostQuantumNotActive);
        }
        if params.post_quantum_mandatory_spending_active_at(candidate_height) {
            blockers.push(MigrationPreflightStatus::RestrictedByStateD);
        }
        if amount == Amount::ZERO {
            blockers.push(MigrationPreflightStatus::InvalidConfiguration);
        }

        let destination_is_owner_controlled =
            destination_wallet.is_some_and(|wallet| wallet.owns_address(destination));
        if destination_wallet.is_some() && !destination_is_owner_controlled {
            blockers.push(MigrationPreflightStatus::MissingPostQuantumKey);
        }

        let required_value = amount.checked_add(requested_fee).unwrap_or_else(|| {
            blockers.push(MigrationPreflightStatus::InvalidConfiguration);
            Amount::ZERO
        });

        let owned = self.owned_utxos(utxos);
        let classical_confirmed_value = match sum_wallet_values(&owned) {
            Some(value) => value,
            None => {
                blockers.push(MigrationPreflightStatus::InvalidConfiguration);
                Amount::ZERO
            }
        };
        let mut mature_inputs = Vec::new();
        let mut classical_immature_value = Amount::ZERO;
        if !params.post_quantum_mandatory_spending_active_at(candidate_height) {
            for utxo in owned {
                let mature = !utxo.entry.is_coinbase
                    || utxo
                        .entry
                        .block_height
                        .checked_add(params.coinbase_maturity)
                        .is_some_and(|height| candidate_height >= height);
                if mature {
                    mature_inputs.push(utxo);
                } else if let Some(total) =
                    classical_immature_value.checked_add(utxo.entry.output.value)
                {
                    classical_immature_value = total;
                } else {
                    blockers.push(MigrationPreflightStatus::InvalidConfiguration);
                }
            }
        }
        mature_inputs.sort_by(|left, right| {
            left.entry
                .block_height
                .cmp(&right.entry.block_height)
                .then_with(|| left.outpoint.cmp(&right.outpoint))
        });
        let classical_spendable_value = match sum_wallet_values(&mature_inputs) {
            Some(value) => value,
            None => {
                blockers.push(MigrationPreflightStatus::InvalidConfiguration);
                Amount::ZERO
            }
        };

        let (pq_only_protected_value, hybrid_protected_value) = protected_holdings(
            self,
            destination_wallet.into_iter().chain(change_wallet),
            utxos,
        );
        let (Some(pq_only_protected_value), Some(hybrid_protected_value)) =
            (pq_only_protected_value, hybrid_protected_value)
        else {
            blockers.push(MigrationPreflightStatus::InvalidConfiguration);
            return incomplete_preflight(
                blockers,
                candidate_height,
                amount,
                required_value,
                classical_confirmed_value,
                classical_spendable_value,
                classical_immature_value,
                destination_is_owner_controlled,
            );
        };

        let mut selected = Vec::new();
        let mut selected_value = Amount::ZERO;
        if !blockers.iter().any(|status| {
            matches!(
                status,
                MigrationPreflightStatus::WrongNetwork
                    | MigrationPreflightStatus::RestrictedByStateD
                    | MigrationPreflightStatus::PostQuantumNotActive
                    | MigrationPreflightStatus::InvalidConfiguration
            )
        }) {
            for candidate in mature_inputs {
                selected_value = match selected_value.checked_add(candidate.entry.output.value) {
                    Some(value) => value,
                    None => {
                        blockers.push(MigrationPreflightStatus::InvalidConfiguration);
                        break;
                    }
                };
                selected.push(candidate);
                if selected_value >= required_value {
                    break;
                }
            }
            if selected_value < required_value {
                blockers.push(
                    if classical_spendable_value == Amount::ZERO
                        && classical_immature_value > Amount::ZERO
                    {
                        MigrationPreflightStatus::Immature
                    } else if classical_spendable_value == Amount::ZERO
                        && pq_only_protected_value
                            .checked_add(hybrid_protected_value)
                            .is_some_and(|protected| protected > Amount::ZERO)
                    {
                        MigrationPreflightStatus::AlreadyPostQuantumProtected
                    } else {
                        MigrationPreflightStatus::InsufficientFunds
                    },
                );
                selected.clear();
                selected_value = Amount::ZERO;
            }
        }

        let mut change_value = None;
        let mut actual_fee = None;
        let mut change_destination_is_owner_controlled = false;
        let has_material_change =
            if selected_value >= required_value && selected_value > Amount::ZERO {
                let change = selected_value
                    .checked_sub(required_value)
                    .expect("selected value covers required value");
                let has_material_change = change >= DEVNET_DUST_LIMIT;
                change_value = Some(change);
                actual_fee = Some(if has_material_change {
                    requested_fee
                } else {
                    requested_fee.checked_add(change).unwrap_or_else(|| {
                        blockers.push(MigrationPreflightStatus::InvalidConfiguration);
                        requested_fee
                    })
                });
                let material_change_requires_wallet = has_material_change
                    && params.post_quantum_new_outputs_required_at(candidate_height);
                if material_change_requires_wallet {
                    match change_wallet {
                        Some(wallet) if wallet.matches_params(params) => {
                            change_destination_is_owner_controlled = true;
                        }
                        _ => blockers.push(MigrationPreflightStatus::ChangeDestinationNotOwned),
                    }
                }
                has_material_change
            } else {
                false
            };

        let mut locally_controlled_outputs = Vec::new();
        if destination_is_owner_controlled {
            locally_controlled_outputs
                .push(destination_wallet.expect("ownership evidence implies a destination wallet"));
        }
        if change_destination_is_owner_controlled {
            locally_controlled_outputs
                .push(change_wallet.expect("ownership evidence implies a change wallet"));
        }
        let pq_backup_recovery_verified = !locally_controlled_outputs.is_empty()
            && locally_controlled_outputs
                .iter()
                .all(|wallet| wallet.backup_recovery_verified);
        if !locally_controlled_outputs.is_empty() && !pq_backup_recovery_verified {
            blockers.push(MigrationPreflightStatus::BackupRecoveryNotVerified);
        }

        let current_valid = selected_value >= required_value
            && selected_value > Amount::ZERO
            && !blockers.iter().any(|status| {
                matches!(
                    status,
                    MigrationPreflightStatus::WrongNetwork
                        | MigrationPreflightStatus::RestrictedByStateD
                        | MigrationPreflightStatus::PostQuantumNotActive
                        | MigrationPreflightStatus::ChangeDestinationNotOwned
                        | MigrationPreflightStatus::InvalidConfiguration
                )
            });
        let activation_boundary_risk_height = current_valid
            .then(|| candidate_height.checked_add(1))
            .flatten()
            .filter(|next_height| {
                let next_outputs_valid = !params.post_quantum_new_outputs_required_at(*next_height)
                    || !has_material_change
                    || params.post_quantum_new_outputs_required_at(candidate_height);
                let next_inputs_valid =
                    !params.post_quantum_mandatory_spending_active_at(*next_height);
                !next_outputs_valid || !next_inputs_valid
            });
        if activation_boundary_risk_height.is_some() {
            blockers.push(MigrationPreflightStatus::ActivationBoundaryRisk);
        }

        let status = blockers
            .first()
            .copied()
            .unwrap_or(MigrationPreflightStatus::Ready);
        MigrationPreflight {
            status,
            blockers,
            candidate_height,
            candidate_height_valid: current_valid,
            activation_boundary_risk_height,
            selected_inputs: selected
                .into_iter()
                .map(|utxo| MigrationPreflightInput {
                    outpoint: utxo.outpoint,
                    value: utxo.entry.output.value,
                    block_height: utxo.entry.block_height,
                    is_coinbase: utxo.entry.is_coinbase,
                })
                .collect(),
            classical_confirmed_value,
            classical_spendable_value,
            classical_immature_value,
            pq_only_protected_value,
            hybrid_protected_value,
            required_value,
            selected_value,
            recipient_value: amount,
            change_value,
            actual_fee,
            destination_is_owner_controlled,
            change_destination_is_owner_controlled,
            pq_backup_recovery_verified,
        }
    }

    /// Signs a separately reviewed founder migration using the strict profile
    /// rule. No general State-D classical spending path is enabled.
    pub fn create_founder_migration(
        &self,
        destination: &crate::HybridAddress,
        fee: Amount,
        chain: &crate::Blockchain,
    ) -> Result<CreatedTransaction, WalletError> {
        let params = chain.params();
        let mut payment = crate::Payment::prepare_founder_migration(destination, fee, chain)
            .map_err(|_| WalletError::ForeignUtxo)?;
        payment
            .sign_founder_migration(self, destination, fee, params)
            .map_err(|_| WalletError::ForeignUtxo)?;
        Ok(CreatedTransaction {
            transaction: payment.transaction,
            fee,
        })
    }

    pub fn sign_transaction(
        &self,
        transaction: &mut Transaction,
        previous_outputs: &[TxOutput],
        params: &NetworkParams,
    ) -> Result<(), WalletError> {
        if !self.matches_params(params) {
            return Err(WalletError::WrongNetworkAddress);
        }
        if transaction.inputs.len() != previous_outputs.len() {
            return Err(WalletError::PreviousOutputCountMismatch);
        }
        // Build every witness before mutating the caller's transaction.
        let mut witnesses = Vec::with_capacity(previous_outputs.len());
        let mut digests = transaction.signing_digests(previous_outputs, params.magic);
        for (input_index, previous) in previous_outputs.iter().enumerate() {
            let digest = digests
                .digest(input_index)
                .map_err(|_| WalletError::InvalidSigningPreimage)?;
            witnesses.push(self.sign_input(&previous.recipient, digest)?);
        }
        for (input, witness) in transaction.inputs.iter_mut().zip(witnesses) {
            input.unlocking_data = witness;
        }
        Ok(())
    }

    pub(crate) fn sign_input(
        &self,
        recipient: &[u8],
        digest: Hash256,
    ) -> Result<Vec<u8>, WalletError> {
        let owner_hash = PublicKeyHash::from_recipient_bytes(recipient)?;
        let key = self
            .keys
            .iter()
            .find(|key| key.address.public_key_hash() == owner_hash)
            .ok_or(WalletError::ForeignUtxo)?;
        Ok(UnlockingData {
            signature: key.key_pair.sign_digest(digest)?,
            public_key: key.key_pair.public_key_bytes(),
        }
        .encode())
    }

    pub(crate) fn matches_params(&self, params: &NetworkParams) -> bool {
        self.address_prefix == params.address_prefix
            && self.network_id == params.network_id
            && self.network_magic == params.magic
    }

    fn spendable_utxos(
        &self,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Vec<OwnedUtxo> {
        if params.post_quantum_mandatory_spending_active_at(spend_height) {
            return Vec::new();
        }
        self.mature_owned_utxos(utxos, spend_height, params)
    }

    fn mature_owned_utxos(
        &self,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Vec<OwnedUtxo> {
        self.owned_utxos(utxos)
            .into_iter()
            .filter(|utxo| {
                !utxo.entry.is_coinbase
                    || utxo
                        .entry
                        .block_height
                        .checked_add(params.coinbase_maturity)
                        .is_some_and(|height| spend_height >= height)
            })
            .collect()
    }
}

impl PqWallet {
    pub fn create(params: &NetworkParams) -> Result<Self, WalletError> {
        let mut wallet = Self {
            address_prefix: params.address_prefix,
            network_id: params.network_id,
            network_magic: params.magic,
            keys: Vec::new(),
            backup_recovery_verified: false,
        };
        wallet.new_address()?;
        Ok(wallet)
    }

    /// Builds an in-memory experimental wallet around an already held ML-DSA
    /// key. This is intended for synthetic custody fixtures and offline
    /// signing integrations; it never serializes or exposes the private key.
    pub fn from_key_pair(params: &NetworkParams, key_pair: PqKeyPair) -> Self {
        let address = PqAddress::from_key_pair(params.address_prefix, &key_pair);
        Self {
            address_prefix: params.address_prefix,
            network_id: params.network_id,
            network_magic: params.magic,
            keys: vec![PqWalletKey { key_pair, address }],
            backup_recovery_verified: false,
        }
    }

    pub fn new_address(&mut self) -> Result<PqAddress, WalletError> {
        let key_pair = PqKeyPair::generate()?;
        let address = PqAddress::from_key_pair(self.address_prefix, &key_pair);
        self.keys.push(PqWalletKey {
            key_pair,
            address: address.clone(),
        });
        Ok(address)
    }

    pub fn addresses(&self) -> impl Iterator<Item = &PqAddress> {
        self.keys.iter().map(|key| &key.address)
    }

    pub fn primary_address(&self) -> Result<&PqAddress, WalletError> {
        self.addresses().next().ok_or(WalletError::NoKeys)
    }

    /// Produces a passphrase-encrypted, network-bound **V3** backup payload.
    ///
    /// The caller owns durable storage of the returned bytes; the plaintext
    /// never contains addresses because those are deterministically re-derived
    /// from the validated private keys during restore. The envelope authenticates
    /// the network identifier, the transaction signing magic, the format version
    /// and the fixed KDF profile index as AEAD associated data. V3 is the only
    /// format written here; V1/V2 payloads remain readable by
    /// [`Self::restore_encrypted_backup`].
    pub fn export_encrypted_backup(
        &self,
        params: &NetworkParams,
        passphrase: &str,
    ) -> Result<Vec<u8>, WalletError> {
        self.export_encrypted_backup_with_format(params, passphrase, PQ_BACKUP_FORMAT_VERSION_V3)
    }

    /// Test-only construction of historical V1/V2 envelopes.
    ///
    /// Production code always writes V3. This hook lets in-crate regression
    /// tests build genuine legacy payloads (without checked-in fixtures) so
    /// recovery and upgrade compatibility are exercised against the real
    /// historic layouts rather than synthetic lookalikes.
    #[cfg(test)]
    pub(crate) fn export_encrypted_backup_for_test(
        &self,
        params: &NetworkParams,
        passphrase: &str,
        format_version: u8,
    ) -> Result<Vec<u8>, WalletError> {
        self.export_encrypted_backup_with_format(params, passphrase, format_version)
    }

    fn export_encrypted_backup_with_format(
        &self,
        params: &NetworkParams,
        passphrase: &str,
        format_version: u8,
    ) -> Result<Vec<u8>, WalletError> {
        if self.address_prefix != params.address_prefix
            || self.network_id != params.network_id
            || self.network_magic != params.magic
            || self.keys.is_empty()
            || self.keys.len() > PQ_BACKUP_MAX_KEYS
        {
            return Err(WalletError::InvalidBackup);
        }
        // Only fixed table rows can drive Argon2. Unknown format or profile
        // versions fail before any memory is allocated.
        let kdf_profile = match format_version {
            PQ_BACKUP_FORMAT_VERSION_V3 => {
                checked_pq_backup_kdf_profile(PQ_BACKUP_CURRENT_KDF_PROFILE_VERSION)?
            }
            PQ_BACKUP_FORMAT_VERSION_V1 | PQ_BACKUP_FORMAT_VERSION_V2 => {
                checked_pq_backup_kdf_profile(1)?
            }
            _ => return Err(WalletError::InvalidBackup),
        };
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            4 + self.keys.len() * crate::post_quantum::ML_DSA_65_PRIVATE_KEY_LENGTH,
        ));
        plaintext.extend_from_slice(&(self.keys.len() as u32).to_le_bytes());
        for key in &self.keys {
            plaintext.extend_from_slice(key.key_pair.secret_key_bytes().as_ref());
        }
        let mut salt = [0_u8; PQ_BACKUP_SALT_LEN];
        let mut nonce = [0_u8; PQ_BACKUP_NONCE_LEN];
        getrandom::fill(&mut salt).map_err(|_| WalletError::BackupCrypto)?;
        getrandom::fill(&mut nonce).map_err(|_| WalletError::BackupCrypto)?;
        let key = pq_backup_key(passphrase, &salt, kdf_profile)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| WalletError::BackupCrypto)?;
        let network = params.network_id.as_bytes();
        let network_length =
            u16::try_from(network.len()).map_err(|_| WalletError::InvalidBackup)?;
        let mut encoded = Vec::new();
        match format_version {
            PQ_BACKUP_FORMAT_VERSION_V1 => encoded.extend_from_slice(PQ_BACKUP_MAGIC_V1),
            PQ_BACKUP_FORMAT_VERSION_V2 => encoded.extend_from_slice(PQ_BACKUP_MAGIC_V2),
            PQ_BACKUP_FORMAT_VERSION_V3 => encoded.extend_from_slice(PQ_BACKUP_MAGIC_V3),
            _ => return Err(WalletError::InvalidBackup),
        }
        encoded.extend_from_slice(&network_length.to_le_bytes());
        encoded.extend_from_slice(network);
        if format_version >= PQ_BACKUP_FORMAT_VERSION_V2 {
            encoded.extend_from_slice(&params.magic);
        }
        if format_version >= PQ_BACKUP_FORMAT_VERSION_V3 {
            encoded.push(kdf_profile.version);
        }
        encoded.extend_from_slice(&salt);
        encoded.extend_from_slice(&nonce);
        let ciphertext = match format_version {
            PQ_BACKUP_FORMAT_VERSION_V1 => cipher
                .encrypt(&XNonce::from(nonce), plaintext.as_slice())
                .map_err(|_| WalletError::BackupCrypto)?,
            _ => cipher
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: plaintext.as_slice(),
                        aad: &encoded,
                    },
                )
                .map_err(|_| WalletError::BackupCrypto)?,
        };
        encoded.extend_from_slice(&ciphertext);
        if encoded.len() > PQ_BACKUP_MAX_BYTES {
            return Err(WalletError::InvalidBackup);
        }
        Ok(encoded)
    }

    /// Restores a wallet only when the encrypted payload was made for these
    /// exact network parameters and every contained FIPS-204 private key is
    /// valid.
    ///
    /// Supports the current V3 envelope and the historical V1/V2 envelopes.
    /// The format version, network identifier, signing magic and KDF profile
    /// index are read before decryption and validated against compiled-in
    /// values; only a fixed table row can drive the Argon2 allocation. Wrong
    /// passwords, tampering, wrong networks and unsupported profiles
    /// intentionally share the failure surface.
    pub fn restore_encrypted_backup(
        params: &NetworkParams,
        passphrase: &str,
        encoded: &[u8],
    ) -> Result<Self, WalletError> {
        if encoded.len() > PQ_BACKUP_MAX_BYTES {
            return Err(WalletError::InvalidBackup);
        }
        let magic: [u8; 8] = encoded
            .get(..PQ_BACKUP_MAGIC_V1.len())
            .ok_or(WalletError::InvalidBackup)?
            .try_into()
            .map_err(|_| WalletError::InvalidBackup)?;
        let format_version = match &magic {
            magic if magic == PQ_BACKUP_MAGIC_V1 => PQ_BACKUP_FORMAT_VERSION_V1,
            magic if magic == PQ_BACKUP_MAGIC_V2 => PQ_BACKUP_FORMAT_VERSION_V2,
            magic if magic == PQ_BACKUP_MAGIC_V3 => PQ_BACKUP_FORMAT_VERSION_V3,
            _ => return Err(WalletError::InvalidBackup),
        };
        let mut cursor = PQ_BACKUP_MAGIC_V1.len();
        let network_length = u16::from_le_bytes(
            encoded
                .get(cursor..cursor + 2)
                .ok_or(WalletError::InvalidBackup)?
                .try_into()
                .map_err(|_| WalletError::InvalidBackup)?,
        ) as usize;
        cursor = cursor.checked_add(2).ok_or(WalletError::InvalidBackup)?;
        let network_end = cursor
            .checked_add(network_length)
            .ok_or(WalletError::InvalidBackup)?;
        if encoded.get(cursor..network_end) != Some(params.network_id.as_bytes()) {
            return Err(WalletError::InvalidBackup);
        }
        cursor = network_end;
        // V2 and V3 authenticate the transaction signing magic. Reject a
        // substituted identity before deriving any key.
        if format_version >= PQ_BACKUP_FORMAT_VERSION_V2 {
            let magic_end = cursor
                .checked_add(params.magic.len())
                .ok_or(WalletError::InvalidBackup)?;
            if encoded.get(cursor..magic_end) != Some(params.magic.as_slice()) {
                return Err(WalletError::InvalidBackup);
            }
            cursor = magic_end;
        }
        // V3 selects a fixed, version-indexed KDF profile. The index is
        // authenticated as AAD below; an out-of-table index is rejected before
        // any memory is allocated.
        let kdf_profile = if format_version >= PQ_BACKUP_FORMAT_VERSION_V3 {
            let profile_version = *encoded.get(cursor).ok_or(WalletError::InvalidBackup)?;
            cursor = cursor.checked_add(1).ok_or(WalletError::InvalidBackup)?;
            checked_pq_backup_kdf_profile(profile_version)?
        } else {
            checked_pq_backup_kdf_profile(1)?
        };
        let fixed_end = cursor
            .checked_add(PQ_BACKUP_SALT_LEN + PQ_BACKUP_NONCE_LEN)
            .ok_or(WalletError::InvalidBackup)?;
        // Require at least one ciphertext byte beyond the fixed envelope in
        // addition to the AEAD tag; bounds-check before slicing.
        if fixed_end >= encoded.len() {
            return Err(WalletError::InvalidBackup);
        }
        let salt: [u8; PQ_BACKUP_SALT_LEN] = encoded[cursor..cursor + PQ_BACKUP_SALT_LEN]
            .try_into()
            .map_err(|_| WalletError::InvalidBackup)?;
        let nonce: [u8; PQ_BACKUP_NONCE_LEN] = encoded[cursor + PQ_BACKUP_SALT_LEN..fixed_end]
            .try_into()
            .map_err(|_| WalletError::InvalidBackup)?;
        let key = pq_backup_key(passphrase, &salt, kdf_profile)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| WalletError::BackupCrypto)?;
        let plaintext = Zeroizing::new(match format_version {
            PQ_BACKUP_FORMAT_VERSION_V1 => cipher
                .decrypt(&XNonce::from(nonce), &encoded[fixed_end..])
                .map_err(|_| WalletError::InvalidBackup)?,
            _ => cipher
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &encoded[fixed_end..],
                        aad: &encoded[..fixed_end],
                    },
                )
                .map_err(|_| WalletError::InvalidBackup)?,
        });
        if plaintext.len() < 4 {
            return Err(WalletError::InvalidBackup);
        }
        let count = u32::from_le_bytes(
            plaintext[..4]
                .try_into()
                .map_err(|_| WalletError::InvalidBackup)?,
        ) as usize;
        let expected = 4usize
            .checked_add(
                count
                    .checked_mul(crate::post_quantum::ML_DSA_65_PRIVATE_KEY_LENGTH)
                    .ok_or(WalletError::InvalidBackup)?,
            )
            .ok_or(WalletError::InvalidBackup)?;
        if count == 0 || count > PQ_BACKUP_MAX_KEYS || plaintext.len() != expected {
            return Err(WalletError::InvalidBackup);
        }
        let mut keys = Vec::with_capacity(count);
        for secret in plaintext[4..].chunks_exact(crate::post_quantum::ML_DSA_65_PRIVATE_KEY_LENGTH)
        {
            let secret = secret.try_into().map_err(|_| WalletError::InvalidBackup)?;
            let key_pair = PqKeyPair::from_secret_bytes(secret)?;
            let address = PqAddress::from_key_pair(params.address_prefix, &key_pair);
            keys.push(PqWalletKey { key_pair, address });
        }
        Ok(Self {
            address_prefix: params.address_prefix,
            network_id: params.network_id,
            network_magic: params.magic,
            keys,
            backup_recovery_verified: true,
        })
    }

    /// The header format version of `encoded`, without decrypting it.
    ///
    /// Returns `None` for an unknown magic. This is a structural probe only; it
    /// is not authentication and must never be used to infer a passphrase or
    /// payload validity.
    pub fn backup_format_version(encoded: &[u8]) -> Option<u8> {
        match encoded.get(..PQ_BACKUP_MAGIC_V1.len())? {
            magic if magic == PQ_BACKUP_MAGIC_V1 => Some(PQ_BACKUP_FORMAT_VERSION_V1),
            magic if magic == PQ_BACKUP_MAGIC_V2 => Some(PQ_BACKUP_FORMAT_VERSION_V2),
            magic if magic == PQ_BACKUP_MAGIC_V3 => Some(PQ_BACKUP_FORMAT_VERSION_V3),
            _ => None,
        }
    }

    /// True only when this object was reconstructed from an authenticated,
    /// network-bound encrypted backup. Exporting a new backup does not mark
    /// the source wallet as recovery-verified.
    pub const fn backup_recovery_verified(&self) -> bool {
        self.backup_recovery_verified
    }

    /// Returns whether this custody wallet holds the key for `address` on the
    /// same complete network/signing identity.
    pub fn owns_address(&self, address: &PqAddress) -> bool {
        self.address_prefix == address.network_prefix()
            && self.keys.iter().any(|key| {
                key.address.public_key_commitment() == address.public_key_commitment()
                    && key.address.algorithm() == address.algorithm()
            })
    }

    pub fn owned_utxos(&self, utxos: &UtxoSet) -> Vec<OwnedUtxo> {
        utxos
            .iter()
            .filter_map(|(outpoint, entry)| {
                match PqOutputCondition::decode(&entry.output.recipient) {
                    Ok(PqOutputCondition::PqOnly {
                        public_key_commitment,
                        ..
                    }) if self.keys.iter().any(|key| {
                        key.address.public_key_commitment() == public_key_commitment
                    }) =>
                    {
                        Some(OwnedUtxo {
                            outpoint: outpoint.clone(),
                            entry: entry.clone(),
                        })
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// All UTXOs whose consensus condition this wallet's ML-DSA-65 key can
    /// satisfy, classified as PQ-only or hybrid.
    ///
    /// Unlike [`Self::owned_utxos`] (kept as the PQ-only custody view), this
    /// includes hybrid outputs. A hybrid output is owned but additionally
    /// requires its committed secp256k1 key, so it must not be counted as
    /// freely spendable PQ-only funds.
    pub fn owned_pq_utxos(&self, utxos: &UtxoSet) -> Vec<PqOwnedUtxo> {
        utxos
            .iter()
            .filter_map(|(outpoint, entry)| {
                let condition = PqOutputCondition::decode(&entry.output.recipient).ok()?;
                if !self.owns_condition(&condition) {
                    return None;
                }
                let (ownership, classical_public_key_hash) = match condition {
                    PqOutputCondition::MlDsaAndSlh { .. } => return None,
                    PqOutputCondition::PqOnly { .. } => (PqOwnershipKind::PqOnly, None),
                    PqOutputCondition::Hybrid {
                        classical_public_key_hash,
                        ..
                    } => (PqOwnershipKind::Hybrid, Some(classical_public_key_hash)),
                };
                Some(PqOwnedUtxo {
                    outpoint: outpoint.clone(),
                    entry: entry.clone(),
                    ownership,
                    classical_public_key_hash,
                })
            })
            .collect()
    }

    /// Confirmed `(pq_only, hybrid)` values of this wallet's PQ custody,
    /// regardless of coinbase maturity. Hybrid value is owned by the PQ key but
    /// is only spendable with the matching classical key.
    pub fn owned_values(&self, utxos: &UtxoSet) -> Result<(Amount, Amount), WalletError> {
        let mut pq_only = Amount::ZERO;
        let mut hybrid = Amount::ZERO;
        for owned in self.owned_pq_utxos(utxos) {
            let slot = match owned.ownership {
                PqOwnershipKind::PqOnly => &mut pq_only,
                PqOwnershipKind::Hybrid => &mut hybrid,
            };
            *slot = slot
                .checked_add(owned.entry.output.value)
                .ok_or(WalletError::AmountOverflow)?;
        }
        Ok((pq_only, hybrid))
    }

    /// Mature spend candidates for a PQ transaction.
    ///
    /// PQ-only outputs are always eligible. Hybrid outputs are eligible only
    /// when `classical_keys` contains the secp256k1 key committed by the
    /// output, because spending one requires the mandatory ECDSA AND ML-DSA-65
    /// witness pair. Immature coinbase outputs are excluded.
    pub fn spendable_pq_utxos(
        &self,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
        classical_keys: &[KeyPair],
    ) -> Vec<PqOwnedUtxo> {
        self.owned_pq_utxos(utxos)
            .into_iter()
            .filter(|owned| {
                let mature = !owned.entry.is_coinbase
                    || owned
                        .entry
                        .block_height
                        .checked_add(params.coinbase_maturity)
                        .is_some_and(|height| spend_height >= height);
                let authorized = match owned.classical_public_key_hash {
                    Some(expected) => hybrid_key_available(classical_keys, &expected),
                    None => true,
                };
                mature && authorized
            })
            .collect()
    }

    pub fn confirmed_balance(&self, utxos: &UtxoSet) -> Result<Amount, WalletError> {
        self.owned_utxos(utxos)
            .iter()
            .try_fold(Amount::ZERO, |sum, utxo| {
                sum.checked_add(utxo.entry.output.value)
                    .ok_or(WalletError::AmountOverflow)
            })
    }

    /// Builds and signs a PQ-only spend (no classical keys available).
    ///
    /// Equivalent to [`Self::create_transaction_with_classical_keys`] with an
    /// empty classical-key set: hybrid-owned outputs are never selected because
    /// their mandatory classical half cannot be produced.
    pub fn create_transaction(
        &self,
        destination: &PqAddress,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
    ) -> Result<CreatedTransaction, WalletError> {
        self.create_transaction_with_classical_keys(
            destination,
            amount,
            requested_fee,
            utxos,
            spend_height,
            params,
            &[],
        )
    }

    /// Builds and signs a PQ transaction that may consume PQ-only **and**
    /// hybrid-owned inputs.
    ///
    /// Hybrid inputs are selected only when `classical_keys` contains the
    /// secp256k1 key committed by the output; the produced witness is the
    /// mandatory ECDSA AND ML-DSA-65 pair (never either half alone). PQ-only
    /// inputs need no classical key. The fully signed transaction is revalidated
    /// through the production UTXO engine before it is returned, so an
    /// unsatisfied hybrid condition can never escape as a "signed" payment.
    #[allow(clippy::too_many_arguments)]
    pub fn create_transaction_with_classical_keys(
        &self,
        destination: &PqAddress,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
        classical_keys: &[KeyPair],
    ) -> Result<CreatedTransaction, WalletError> {
        if destination.network_prefix() != params.address_prefix {
            return Err(WalletError::WrongNetworkAddress);
        }
        self.create_transaction_for_condition(
            &destination.condition(),
            amount,
            requested_fee,
            utxos,
            spend_height,
            params,
            classical_keys,
            crate::group::AuthorizationPreference::Automatic,
        )
    }

    /// Constructs a payment to a native hybrid receiver; spending that output
    /// requires both keys. Change uses this wallet's PQ-only primary address.
    #[allow(clippy::too_many_arguments)]
    pub fn create_hybrid_transaction_with_classical_keys(
        &self,
        destination: &crate::HybridAddress,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
        classical_keys: &[KeyPair],
    ) -> Result<CreatedTransaction, WalletError> {
        if destination.network_prefix() != params.address_prefix {
            return Err(WalletError::WrongNetworkAddress);
        }
        self.create_transaction_for_condition(
            &destination.condition(),
            amount,
            requested_fee,
            utxos,
            spend_height,
            params,
            classical_keys,
            crate::group::AuthorizationPreference::Automatic,
        )
    }

    /// Existing custody can pay every activated receiver without migrating keys.
    #[allow(clippy::too_many_arguments)]
    pub fn create_suite_transaction_with_classical_keys(
        &self,
        destination: &crate::post_quantum::SuiteAddress,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
        classical_keys: &[KeyPair],
    ) -> Result<CreatedTransaction, WalletError> {
        self.create_suite_transaction_with_preference(
            destination, amount, requested_fee, utxos, spend_height, params, classical_keys,
            crate::group::AuthorizationPreference::Automatic,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_suite_transaction_with_preference(
        &self,
        destination: &crate::post_quantum::SuiteAddress,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
        classical_keys: &[KeyPair],
        preference: crate::group::AuthorizationPreference,
    ) -> Result<CreatedTransaction, WalletError> {
        if destination.network_prefix != params.address_prefix {
            return Err(WalletError::WrongNetworkAddress);
        }
        self.create_transaction_for_condition(
            &destination.condition,
            amount,
            requested_fee,
            utxos,
            spend_height,
            params,
            classical_keys,
            preference,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_transaction_for_condition(
        &self,
        destination: &PqOutputCondition,
        amount: Amount,
        requested_fee: Amount,
        utxos: &UtxoSet,
        spend_height: u64,
        params: &NetworkParams,
        classical_keys: &[KeyPair],
        preference: crate::group::AuthorizationPreference,
    ) -> Result<CreatedTransaction, WalletError> {
        if !params.post_quantum_active_at(spend_height) {
            return Err(WalletError::PostQuantumNotActive);
        }
        if amount == Amount::ZERO {
            return Err(WalletError::ZeroPayment);
        }
        let required = amount
            .checked_add(requested_fee)
            .ok_or(WalletError::AmountOverflow)?;
        let mut candidates = self.spendable_pq_utxos(utxos, spend_height, params, classical_keys);
        candidates.sort_by(|left, right| {
            left.entry
                .block_height
                .cmp(&right.entry.block_height)
                .then_with(|| left.outpoint.cmp(&right.outpoint))
        });
        let mut selected = Vec::new();
        let mut selected_total = Amount::ZERO;
        for candidate in candidates {
            selected_total = selected_total
                .checked_add(candidate.entry.output.value)
                .ok_or(WalletError::AmountOverflow)?;
            selected.push(candidate);
            if selected_total >= required {
                break;
            }
        }
        if selected_total < required {
            return Err(WalletError::InsufficientFunds {
                available: selected_total,
                required,
            });
        }
        let mut outputs = vec![TxOutput {
            value: amount,
            recipient: destination.recipient(),
        }];
        let change = selected_total
            .checked_sub(required)
            .ok_or(WalletError::AmountUnderflow)?;
        let actual_fee = if change >= DEVNET_DUST_LIMIT {
            let key = self.keys.first().ok_or(WalletError::NoKeys)?;
            outputs.push(TxOutput {
                value: change,
                recipient: key.address.condition().recipient(),
            });
            requested_fee
        } else {
            requested_fee
                .checked_add(change)
                .ok_or(WalletError::AmountOverflow)?
        };
        let previous_outputs: Vec<TxOutput> = selected
            .iter()
            .map(|utxo| utxo.entry.output.clone())
            .collect();
        let mut transaction = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: selected
                .iter()
                .map(|utxo| TxInput {
                    previous_output: Some(utxo.outpoint.clone()),
                    unlocking_data: Vec::new(),
                    sequence: u32::MAX,
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        self.sign_transaction_for_height(
            &mut transaction, &previous_outputs, classical_keys, spend_height, params, preference,
        )?;
        let verified_fee = utxos
            .transaction_fee(&transaction, spend_height, params)
            .map_err(WalletError::ConsensusRejected)?;
        if verified_fee != actual_fee {
            return Err(WalletError::FeeMismatch);
        }
        Ok(CreatedTransaction {
            transaction,
            fee: actual_fee,
        })
    }

    /// An offline signer: it needs only the transaction, its explicitly
    /// supplied previous outputs, and immutable network parameters.
    pub fn sign_transaction(
        &self,
        transaction: &mut Transaction,
        previous_outputs: &[TxOutput],
        params: &NetworkParams,
    ) -> Result<(), WalletError> {
        self.sign_transaction_with_classical_keys(transaction, previous_outputs, &[], params)
    }

    /// Offline-signs PQ-only or hybrid inputs from explicit prior outputs.
    ///
    /// Hybrid ownership is an AND condition. The caller must therefore supply
    /// the matching classical key alongside this wallet's matching ML-DSA
    /// key. The supplied transaction is changed only after every input has
    /// been authorized, so a missing key or malformed input cannot leave a
    /// partially signed artifact behind.
    pub fn sign_transaction_with_classical_keys(
        &self,
        transaction: &mut Transaction,
        previous_outputs: &[TxOutput],
        classical_keys: &[KeyPair],
        params: &NetworkParams,
    ) -> Result<(), WalletError> {
        if self.address_prefix != params.address_prefix
            || self.network_id != params.network_id
            || self.network_magic != params.magic
        {
            return Err(WalletError::WrongNetworkAddress);
        }
        if transaction.inputs.len() != previous_outputs.len() {
            return Err(WalletError::PreviousOutputCountMismatch);
        }
        let mut witnesses = Vec::with_capacity(previous_outputs.len());
        let mut digests = transaction.signing_digests(previous_outputs, params.magic);
        for (input_index, previous) in previous_outputs.iter().enumerate() {
            let digest = digests
                .digest(input_index)
                .map_err(|_| WalletError::InvalidSigningPreimage)?;
            witnesses.push(self.sign_input(
                &previous.recipient,
                classical_keys,
                params,
                input_index,
                digest,
            )?);
        }
        for (input, witness) in transaction.inputs.iter_mut().zip(witnesses) {
            input.unlocking_data = witness;
        }
        Ok(())
    }

    /// Select GROUP only when the inputs all commit to a single exact key tuple.
    pub fn sign_transaction_for_height(
        &self,
        transaction: &mut Transaction,
        previous_outputs: &[TxOutput],
        classical_keys: &[KeyPair],
        height: u64,
        params: &NetworkParams,
        preference: crate::group::AuthorizationPreference,
    ) -> Result<(), WalletError> {
        if preference == crate::group::AuthorizationPreference::Automatic
            && params.group_active_at(height)
            && previous_outputs.len() > 1
            && previous_outputs.iter().all(|output| output.recipient == previous_outputs[0].recipient)
        {
            if self.address_prefix != params.address_prefix
                || self.network_id != params.network_id
                || self.network_magic != params.magic
            {
                return Err(WalletError::WrongNetworkAddress);
            }
            if transaction.inputs.len() != previous_outputs.len() {
                return Err(WalletError::PreviousOutputCountMismatch);
            }
            let (key, classical) = self.payment_key(&previous_outputs[0].recipient, classical_keys)?;
            let authority = match classical {
                Some(ec) => crate::group::SigningKeys::EcdsaAndMlDsa65(ec, key),
                None => crate::group::SigningKeys::MlDsa65(key),
            };
            let previous: Vec<_> = previous_outputs.iter().collect();
            let keys = vec![authority; previous.len()];
            crate::group::sign(transaction, &previous, &keys, height, params)
                .map_err(|error| match error {
                    crate::group::Error::Native(reason) => WalletError::ConsensusRejected(reason),
                    _ => WalletError::InvalidSigningPreimage,
                })?;
            Ok(())
        } else {
            self.sign_transaction_with_classical_keys(transaction, previous_outputs, classical_keys, params)
        }
    }

    fn payment_key<'a>(
        &'a self,
        recipient: &[u8],
        classical_keys: &'a [KeyPair],
    ) -> Result<(&'a PqKeyPair, Option<&'a KeyPair>), WalletError> {
        let condition =
            PqOutputCondition::decode(recipient).map_err(|_| WalletError::ForeignUtxo)?;
        let (algorithm, commitment, classical_key) = match condition {
            PqOutputCondition::MlDsaAndSlh { .. } => return Err(WalletError::ForeignUtxo),
            PqOutputCondition::PqOnly {
                algorithm,
                public_key_commitment,
            } => (algorithm, public_key_commitment, None),
            PqOutputCondition::Hybrid {
                algorithm,
                public_key_commitment,
                classical_public_key_hash,
            } => {
                let classical_key = classical_keys
                    .iter()
                    .find(|key| {
                        PublicKeyHash::from_compressed_public_key(&key.public_key_bytes())
                            .as_bytes()
                            == &classical_public_key_hash
                    })
                    .ok_or(WalletError::HybridSigningUnsupported)?;
                (algorithm, public_key_commitment, Some(classical_key))
            }
        };
        let key = self
            .keys
            .iter()
            .find(|key| key.address.public_key_commitment() == commitment)
            .ok_or(WalletError::ForeignUtxo)?;
        if algorithm != key.address.algorithm() {
            return Err(WalletError::ForeignUtxo);
        }
        Ok((&key.key_pair, classical_key))
    }

    pub(crate) fn sign_input(
        &self,
        recipient: &[u8],
        classical_keys: &[KeyPair],
        params: &NetworkParams,
        input_index: usize,
        digest: Hash256,
    ) -> Result<Vec<u8>, WalletError> {
        let (key, classical_key) = self.payment_key(recipient, classical_keys)?;
        let algorithm = key.algorithm();
        let witness = match classical_key {
            Some(classical_key) => HybridUnlockingData {
                algorithm,
                classical_signature: classical_key.sign_digest(digest)?,
                classical_public_key: classical_key.public_key_bytes(),
                pq_public_key: key.public_key_bytes(),
                pq_signature: key.sign_transaction_digest(
                    params.magic,
                    input_index,
                    digest,
                )?,
            }
            .encode(),
            None => PqUnlockingData {
                algorithm,
                public_key: key.public_key_bytes(),
                signature: key.sign_transaction_digest(
                    params.magic,
                    input_index,
                    digest,
                )?,
            }
            .encode(),
        };
        Ok(witness)
    }

    #[cfg(feature = "multiplex")]
    pub(crate) fn can_sign_condition(
        &self,
        condition: &PqOutputCondition,
        classical_keys: &[KeyPair],
    ) -> bool {
        self.owns_condition(condition)
            && match condition {
                PqOutputCondition::Hybrid {
                    classical_public_key_hash,
                    ..
                } => hybrid_key_available(classical_keys, classical_public_key_hash),
                _ => true,
            }
    }

    pub(crate) fn matches_params(&self, params: &NetworkParams) -> bool {
        self.address_prefix == params.address_prefix
            && self.network_id == params.network_id
            && self.network_magic == params.magic
    }
}

fn sum_wallet_values(utxos: &[OwnedUtxo]) -> Option<Amount> {
    utxos.iter().try_fold(Amount::ZERO, |total, utxo| {
        total.checked_add(utxo.entry.output.value)
    })
}

/// Whether `classical_keys` contains the secp256k1 key whose HASH160 is
/// `expected`; only then can a hybrid output's classical half be signed.
fn hybrid_key_available(classical_keys: &[KeyPair], expected: &[u8; 20]) -> bool {
    classical_keys.iter().any(|key| {
        PublicKeyHash::from_compressed_public_key(&key.public_key_bytes()).as_bytes() == expected
    })
}

fn protected_holdings<'a>(
    classical: &Wallet,
    pq_wallets: impl Iterator<Item = &'a PqWallet>,
    utxos: &UtxoSet,
) -> (Option<Amount>, Option<Amount>) {
    let wallets: Vec<&PqWallet> = pq_wallets.collect();
    let mut pq_only = Some(Amount::ZERO);
    let mut hybrid = Some(Amount::ZERO);
    for (_, entry) in utxos.iter() {
        let Ok(condition) = PqOutputCondition::decode(&entry.output.recipient) else {
            continue;
        };
        if !wallets
            .iter()
            .any(|wallet| wallet.owns_condition(&condition))
        {
            continue;
        }
        match condition {
            PqOutputCondition::MlDsaAndSlh { .. } => {}
            PqOutputCondition::PqOnly { .. } => {
                pq_only = pq_only.and_then(|total| total.checked_add(entry.output.value));
            }
            PqOutputCondition::Hybrid {
                classical_public_key_hash,
                ..
            } if classical.owns(PublicKeyHash::from_bytes(classical_public_key_hash)) => {
                hybrid = hybrid.and_then(|total| total.checked_add(entry.output.value));
            }
            PqOutputCondition::Hybrid { .. } => {}
        }
    }
    (pq_only, hybrid)
}

impl PqWallet {
    /// Returns whether this custody wallet holds the ML-DSA key commitment
    /// required by a decoded PQ-only or hybrid ownership condition.
    pub fn owns_condition(&self, condition: &PqOutputCondition) -> bool {
        let (algorithm, commitment) = match condition {
            PqOutputCondition::MlDsaAndSlh { .. } => return false,
            PqOutputCondition::PqOnly {
                algorithm,
                public_key_commitment,
            }
            | PqOutputCondition::Hybrid {
                algorithm,
                public_key_commitment,
                ..
            } => (*algorithm, *public_key_commitment),
        };
        self.keys.iter().any(|key| {
            key.address.algorithm() == algorithm
                && key.address.public_key_commitment() == commitment
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn incomplete_preflight(
    blockers: Vec<MigrationPreflightStatus>,
    candidate_height: u64,
    recipient_value: Amount,
    required_value: Amount,
    classical_confirmed_value: Amount,
    classical_spendable_value: Amount,
    classical_immature_value: Amount,
    destination_is_owner_controlled: bool,
) -> MigrationPreflight {
    MigrationPreflight {
        status: blockers
            .first()
            .copied()
            .unwrap_or(MigrationPreflightStatus::InvalidConfiguration),
        blockers,
        candidate_height,
        candidate_height_valid: false,
        activation_boundary_risk_height: None,
        selected_inputs: Vec::new(),
        classical_confirmed_value,
        classical_spendable_value,
        classical_immature_value,
        pq_only_protected_value: Amount::ZERO,
        hybrid_protected_value: Amount::ZERO,
        required_value,
        selected_value: Amount::ZERO,
        recipient_value,
        change_value: None,
        actual_fee: None,
        destination_is_owner_controlled,
        change_destination_is_owner_controlled: false,
        pq_backup_recovery_verified: false,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WalletError {
    Crypto(CryptoError),
    PostQuantum(PqError),
    Address(crate::AddressError),
    NoKeys,
    WrongNetworkAddress,
    ZeroPayment,
    AmountOverflow,
    AmountUnderflow,
    InsufficientFunds { available: Amount, required: Amount },
    ForeignUtxo,
    PreviousOutputCountMismatch,
    InvalidSigningPreimage,
    ConsensusRejected(TransactionError),
    FeeMismatch,
    MigrationExecutionBlocked(MigrationPreflightStatus),
    PostQuantumNotActive,
    ClassicalSpendingRestricted,
    PqChangeDestinationRequired,
    HybridSigningUnsupported,
    InvalidBackup,
    BackupCrypto,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(error) => write!(f, "wallet cryptography failed: {error}"),
            Self::PostQuantum(error) => {
                write!(f, "wallet post-quantum cryptography failed: {error}")
            }
            Self::Address(error) => write!(f, "wallet address failed: {error}"),
            Self::NoKeys => f.write_str("wallet contains no keys"),
            Self::WrongNetworkAddress => f.write_str("destination belongs to another network"),
            Self::ZeroPayment => f.write_str("wallet will not create a zero-value payment"),
            Self::AmountOverflow => f.write_str("wallet amount overflow"),
            Self::AmountUnderflow => f.write_str("wallet amount underflow"),
            Self::InsufficientFunds {
                available,
                required,
            } => {
                write!(
                    f,
                    "insufficient funds: {available} available, {required} required"
                )
            }
            Self::ForeignUtxo => f.write_str("wallet cannot sign a foreign UTXO"),
            Self::PreviousOutputCountMismatch => {
                f.write_str("previous outputs do not match transaction inputs")
            }
            Self::InvalidSigningPreimage => f.write_str("could not construct signing preimage"),
            Self::ConsensusRejected(error) => {
                write!(f, "wallet transaction failed consensus validation: {error}")
            }
            Self::FeeMismatch => f.write_str("constructed transaction fee is inconsistent"),
            Self::MigrationExecutionBlocked(status) => {
                write!(f, "migration execution blocked by fresh preflight: {status}")
            }
            Self::PostQuantumNotActive => {
                f.write_str("post-quantum ownership is not active at this height")
            }
            Self::ClassicalSpendingRestricted => f.write_str(
                "historical classical UTXOs require PQ ownership before mandatory spending activates",
            ),
            Self::PqChangeDestinationRequired => f.write_str(
                "State-C partial migration requires a sender-controlled PQ change wallet",
            ),
            Self::HybridSigningUnsupported => {
                f.write_str("this wallet does not hold both keys required for a hybrid output")
            }
            Self::InvalidBackup => {
                f.write_str("invalid, corrupt, wrong-network, or wrong-passphrase PQ wallet backup")
            }
            Self::BackupCrypto => f.write_str("PQ wallet backup cryptography failed"),
        }
    }
}

impl std::error::Error for WalletError {}

fn pq_backup_key(
    passphrase: &str,
    salt: &[u8; PQ_BACKUP_SALT_LEN],
    profile: &PqBackupKdfProfile,
) -> Result<Zeroizing<[u8; PQ_BACKUP_KEY_LEN]>, WalletError> {
    let params = ArgonParams::new(
        profile.m_cost_kib,
        profile.t_cost,
        profile.p_cost,
        Some(PQ_BACKUP_KEY_LEN),
    )
    .map_err(|_| WalletError::BackupCrypto)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; PQ_BACKUP_KEY_LEN]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|_| WalletError::BackupCrypto)?;
    Ok(key)
}

impl From<CryptoError> for WalletError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<PqError> for WalletError {
    fn from(error: PqError) -> Self {
        Self::PostQuantum(error)
    }
}

impl From<crate::AddressError> for WalletError {
    fn from(error: crate::AddressError) -> Self {
        Self::Address(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Blockchain;

    fn pq_params() -> NetworkParams {
        NetworkParams::post_quantum_devnet()
    }

    fn v3_profile_index(params: &NetworkParams) -> usize {
        PQ_BACKUP_MAGIC_V3.len() + 2 + params.network_id.len() + params.magic.len()
    }

    #[test]
    fn v3_backup_is_written_by_default_and_restores_identical_keys() {
        let params = pq_params();
        let wallet = PqWallet::create(&params).unwrap();
        let encoded = wallet
            .export_encrypted_backup(&params, "v3 passphrase")
            .unwrap();
        assert_eq!(&encoded[..8], PQ_BACKUP_MAGIC_V3);
        assert_eq!(
            PqWallet::backup_format_version(&encoded),
            Some(PQ_BACKUP_FORMAT_VERSION_V3)
        );
        // The envelope carries only a fixed profile index, never raw params.
        let profile_index = v3_profile_index(&params);
        let profile_version = encoded[profile_index];
        assert_eq!(profile_version, PQ_BACKUP_CURRENT_KDF_PROFILE_VERSION);
        let profile = pq_backup_kdf_profile(profile_version).unwrap();
        assert_eq!(profile.m_cost_kib, 65_536);
        assert_eq!(profile.t_cost, 4);
        assert_eq!(profile.p_cost, 1);
        assert!(profile.m_cost_kib <= PQ_BACKUP_MAX_KDF_M_COST_KIB);

        let restored =
            PqWallet::restore_encrypted_backup(&params, "v3 passphrase", &encoded).unwrap();
        assert_eq!(
            restored.primary_address().unwrap().condition(),
            wallet.primary_address().unwrap().condition()
        );
        assert!(restored.backup_recovery_verified());
        assert_eq!(restored.keys.len(), wallet.keys.len());
        // Key equivalence: the same ML-DSA-65 secret key bytes come back.
        for (restored_key, original_key) in restored.keys.iter().zip(&wallet.keys) {
            assert_eq!(
                restored_key.key_pair.secret_key_bytes().as_ref(),
                original_key.key_pair.secret_key_bytes().as_ref()
            );
        }
    }

    #[test]
    fn legacy_v1_and_v2_envelopes_remain_restorable() {
        let params = pq_params();
        let wallet = PqWallet::create(&params).unwrap();
        for format_version in [PQ_BACKUP_FORMAT_VERSION_V1, PQ_BACKUP_FORMAT_VERSION_V2] {
            let encoded = wallet
                .export_encrypted_backup_for_test(&params, "legacy passphrase", format_version)
                .unwrap();
            assert_eq!(
                PqWallet::backup_format_version(&encoded),
                Some(format_version)
            );
            let restored =
                PqWallet::restore_encrypted_backup(&params, "legacy passphrase", &encoded).unwrap();
            assert_eq!(
                restored.primary_address().unwrap().condition(),
                wallet.primary_address().unwrap().condition()
            );
            // Wrong passphrase fails closed for both legacy layouts.
            assert!(
                PqWallet::restore_encrypted_backup(&params, "wrong", &encoded).is_err(),
                "legacy v{format_version} must require the passphrase"
            );
        }
    }

    #[test]
    fn v3_backup_rejects_unknown_profiles_downgrades_and_truncation() {
        let params = pq_params();
        let wallet = PqWallet::create(&params).unwrap();
        let encoded = wallet
            .export_encrypted_backup(&params, "profile passphrase")
            .unwrap();
        let profile_index = v3_profile_index(&params);

        // Unknown profile index: rejected before any Argon2 allocation.
        let mut unknown = encoded.clone();
        unknown[profile_index] = 0xAA;
        assert!(matches!(
            PqWallet::restore_encrypted_backup(&params, "profile passphrase", &unknown),
            Err(WalletError::InvalidBackup)
        ));

        // Switching to a valid-but-different table row changes the AAD, so the
        // payload no longer authenticates and cannot be silently downgraded.
        let mut downgraded = encoded.clone();
        downgraded[profile_index] = 1;
        assert!(
            PqWallet::restore_encrypted_backup(&params, "profile passphrase", &downgraded).is_err()
        );

        // Fixed-envelope truncations and an absent ciphertext body all fail.
        for cut in [0usize, 7, 9, profile_index, encoded.len() - 1] {
            assert!(
                PqWallet::restore_encrypted_backup(&params, "profile passphrase", &encoded[..cut])
                    .is_err(),
                "truncated payload at {cut} must be rejected"
            );
        }

        // A V3 payload made for another network fails even with correct
        // credentials and an otherwise valid envelope.
        let mainnet = NetworkParams::mainnet_candidate();
        assert!(
            PqWallet::restore_encrypted_backup(&mainnet, "profile passphrase", &encoded).is_err()
        );
    }

    #[test]
    fn wrong_passphrase_and_tampered_v3_ciphertext_fail_closed() {
        let params = pq_params();
        let wallet = PqWallet::create(&params).unwrap();
        let encoded = wallet
            .export_encrypted_backup(&params, "tamper passphrase")
            .unwrap();

        assert!(matches!(
            PqWallet::restore_encrypted_backup(&params, "wrong passphrase", &encoded),
            Err(WalletError::InvalidBackup)
        ));

        let mut tampered = encoded.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            PqWallet::restore_encrypted_backup(&params, "tamper passphrase", &tampered).is_err()
        );

        // The salt is inside the authenticated prefix: flipping it must fail.
        let salt_start = v3_profile_index(&params) + 1;
        let mut salt_flipped = encoded;
        salt_flipped[salt_start] ^= 0x01;
        assert!(
            PqWallet::restore_encrypted_backup(&params, "tamper passphrase", &salt_flipped)
                .is_err()
        );
    }

    /// Builds a synthetic PQ-DEVNET chain whose height-1 coinbase pays a hybrid
    /// (ECDSA AND ML-DSA-65) condition controlled by `pq_wallet` and
    /// `classical`, plus one extra block so the reward matures at spend height 3.
    fn hybrid_funded_chain(
        params: &NetworkParams,
        pq_wallet: &PqWallet,
        classical: &Wallet,
    ) -> Blockchain {
        let classical_hash = *PublicKeyHash::from_compressed_public_key(
            &classical.keys[0].key_pair.public_key_bytes(),
        )
        .as_bytes();
        let recipient = PqOutputCondition::Hybrid {
            algorithm: crate::PqAlgorithm::MlDsa65,
            public_key_commitment: pq_wallet.keys[0].key_pair.public_key_commitment(),
            classical_public_key_hash: classical_hash,
        }
        .recipient();
        let mut chain = Blockchain::new(params.clone());
        let mut funding = chain
            .prepare_mining_block_for_recipient(recipient, Vec::new())
            .expect("hybrid funding template");
        funding.mine().expect("mine hybrid funding block");
        chain
            .add_block(funding)
            .expect("accept hybrid funding block");
        chain.mine_next_block().expect("mature hybrid funding");
        chain
    }

    #[test]
    fn hybrid_outputs_are_owned_only_with_the_committed_classical_key() {
        let params = pq_params();
        let pq_wallet = PqWallet::create(&params).unwrap();
        let classical = Wallet::create(&params).unwrap();
        let mut chain = hybrid_funded_chain(&params, &pq_wallet, &classical);
        let spend_height = chain.height() + 1;
        assert_eq!(spend_height, 3);
        assert!(params.post_quantum_active_at(spend_height));

        // Classification: one hybrid output, PQ-only balance stays zero.
        let owned = pq_wallet.owned_pq_utxos(chain.utxos());
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].ownership, PqOwnershipKind::Hybrid);
        assert!(owned[0].requires_classical_key());
        let (pq_only, hybrid) = pq_wallet.owned_values(chain.utxos()).unwrap();
        assert_eq!(pq_only, Amount::ZERO);
        assert!(hybrid > Amount::ZERO);
        // The legacy PQ-only custody view intentionally excludes hybrid.
        assert!(pq_wallet.owned_utxos(chain.utxos()).is_empty());

        let destination = pq_wallet.primary_address().unwrap().clone();
        let amount = Amount::from_base_units(1_000);
        let fee = Amount::from_base_units(1_000);

        // No classical key available: no hybrid input may be selected.
        let no_key = pq_wallet.create_transaction(
            &destination,
            amount,
            fee,
            chain.utxos(),
            spend_height,
            &params,
        );
        assert!(matches!(
            no_key,
            Err(WalletError::InsufficientFunds { available, .. }) if available == Amount::ZERO
        ));

        // A different classical key does not satisfy the committed HASH160.
        let foreign = Wallet::create(&params).unwrap();
        let wrong_key = pq_wallet.create_transaction_with_classical_keys(
            &destination,
            amount,
            fee,
            chain.utxos(),
            spend_height,
            &params,
            &foreign.classical_key_pairs(),
        );
        assert!(matches!(
            wrong_key,
            Err(WalletError::InsufficientFunds { available, .. }) if available == Amount::ZERO
        ));

        // Matching classical key: the true AND witness is constructed and the
        // production UTXO engine accepts it.
        chain
            .mine_next_block()
            .expect("advance chain before spending");
        let spend_height = chain.height() + 1;
        let created = pq_wallet
            .create_transaction_with_classical_keys(
                &destination,
                amount,
                fee,
                chain.utxos(),
                spend_height,
                &params,
                &classical.classical_key_pairs(),
            )
            .expect("hybrid spend");
        assert_eq!(created.transaction.inputs.len(), 1);
        let witness =
            HybridUnlockingData::decode(&created.transaction.inputs[0].unlocking_data).unwrap();
        assert_eq!(
            witness.pq_public_key,
            pq_wallet.keys[0].key_pair.public_key_bytes()
        );
        assert_eq!(
            witness.classical_public_key,
            classical.keys[0].key_pair.public_key_bytes()
        );
        let mut validation_state = chain.utxos().clone();
        assert_eq!(
            validation_state
                .apply_transaction(&created.transaction, spend_height, &params)
                .expect("consensus accepts the hybrid AND witness"),
            fee
        );
    }
}
