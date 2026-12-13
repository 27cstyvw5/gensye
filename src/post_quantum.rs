//! FIPS 204 post-quantum ownership primitives and versioned native receiver
//! addresses. Contextual network activation remains consensus controlled.

use core::fmt;

use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer, Verifier},
};
use fips205::{
    slh_dsa_sha2_128s,
    traits::{SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier},
};
use sha2::{Digest as Sha2Digest, Sha256};
use zeroize::Zeroizing;

use crate::Hash256;

/// Test-only count of actual provider verification attempts. Keeping this
/// separate from the classical counter lets adversarial regressions prove that
/// cheap malformed-input and budget rejection paths never reach FIPS-204.
#[cfg(test)]
static PQ_SIGNATURE_VERIFICATIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
pub(crate) fn pq_signature_verifications() -> u64 {
    PQ_SIGNATURE_VERIFICATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn reset_pq_signature_verifications() {
    PQ_SIGNATURE_VERIFICATIONS.store(0, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn ml_public_imports() -> u64 {
    prepared_ml::IMPORTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// First and only algorithm accepted by the Phase 14 experimental rules.
/// Values are consensus identifiers, not provider implementation versions.
pub const ML_DSA_65_ALGORITHM_ID: u8 = 1;
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_PRIVATE_KEY_LENGTH: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIGNATURE_LENGTH: usize = ml_dsa_65::SIG_LEN;
pub const SLH_DSA_SHA2_128S_ALGORITHM_ID: u8 = 2;
pub const SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH: usize = slh_dsa_sha2_128s::PK_LEN;
pub const SLH_DSA_SHA2_128S_PRIVATE_KEY_LENGTH: usize = slh_dsa_sha2_128s::SK_LEN;
pub const SLH_DSA_SHA2_128S_SIGNATURE_LENGTH: usize = slh_dsa_sha2_128s::SIG_LEN;
pub const PQ_PUBLIC_KEY_COMMITMENT_LENGTH: usize = 32;

/// A recipient beginning with this byte is a Phase 14 ownership condition.
/// Legacy recipients remain exactly 20 bytes and never use this prefix.
pub const PQ_RECIPIENT_TAG: u8 = 0x51;
pub const PQ_RECIPIENT_VERSION: u8 = 1;
pub const PQ_ONLY_RECIPIENT_LENGTH: usize = 2 + 1 + 1 + PQ_PUBLIC_KEY_COMMITMENT_LENGTH;
pub const PQ_HYBRID_RECIPIENT_LENGTH: usize = PQ_ONLY_RECIPIENT_LENGTH + 20;
pub const PQ_UNLOCKING_DATA_VERSION: u8 = 2;
pub const HYBRID_UNLOCKING_DATA_VERSION: u8 = 3;
/// Version of the canonical authorization-suite catalog committed by the PQ
/// DEVNET consensus profile. This is independent of each suite's version.
pub const AUTHORIZATION_SUITE_PROFILE_VERSION: u8 = 1;
pub const AUTHORIZATION_COMPONENT_ECDSA: u8 = 1 << 0;
pub const AUTHORIZATION_COMPONENT_ML_DSA_65: u8 = 1 << 1;
pub const AUTHORIZATION_COMPONENT_SLH_DSA_SHA2_128S: u8 = 1 << 2;
pub const PQ_UNLOCKING_DATA_LENGTH: usize =
    2 + ML_DSA_65_PUBLIC_KEY_LENGTH + ML_DSA_65_SIGNATURE_LENGTH;
pub const HYBRID_UNLOCKING_DATA_LENGTH: usize =
    2 + 64 + 33 + ML_DSA_65_PUBLIC_KEY_LENGTH + ML_DSA_65_SIGNATURE_LENGTH;

const PQ_ONLY_KIND: u8 = 1;
const PQ_HYBRID_KIND: u8 = 2;
const PQ_ADDRESS_TAG: u8 = 0x71;
const PQ_ADDRESS_LENGTH: usize = 1 + 1 + 1 + PQ_PUBLIC_KEY_COMMITMENT_LENGTH + 4;
// ceil(log_58(256^39)): a fixed 39-byte address can never require more than
// 54 Base58 characters. Reject before invoking the allocating decoder.
const PQ_ADDRESS_MAX_ENCODED_LENGTH: usize = 54;
pub(crate) const PQ_SIGNATURE_CONTEXT: &[u8] = b"GENSYE-PQ-TX-V1";
const PQ_KEY_COMMITMENT_DOMAIN: &[u8] = b"GENSYE-PQ-KEY-COMMITMENT-V1";
pub(crate) const PQ_SIGNING_MESSAGE_DOMAIN: &[u8] = b"GENSYE-PQ-SIGNING-MESSAGE-V1";

/// A stable algorithm name, intentionally decoupled from the Rust provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PqAlgorithm {
    MlDsa65,
    SlhDsaSha2_128s,
}

impl PqAlgorithm {
    pub const fn identifier(self) -> u8 {
        match self {
            Self::MlDsa65 => ML_DSA_65_ALGORITHM_ID,
            Self::SlhDsaSha2_128s => SLH_DSA_SHA2_128S_ALGORITHM_ID,
        }
    }

    pub fn from_identifier(identifier: u8) -> Result<Self, PqError> {
        match identifier {
            ML_DSA_65_ALGORITHM_ID => Ok(Self::MlDsa65),
            SLH_DSA_SHA2_128S_ALGORITHM_ID => Ok(Self::SlhDsaSha2_128s),
            _ => Err(PqError::UnknownAlgorithm(identifier)),
        }
    }
}

/// An ML-DSA-65 private key. It is zeroized by the provider on drop and is
/// never formatted or exposed by normal APIs.
#[derive(Clone)]
pub struct PqKeyPair {
    signing_key: ml_dsa_65::PrivateKey,
    public_key: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH],
}

impl PqKeyPair {
    pub(crate) fn sign_group_digest(
        &self,
        digest: Hash256,
    ) -> Result<[u8; ML_DSA_65_SIGNATURE_LENGTH], PqError> {
        let message = group_provider_message(self.algorithm(), digest);
        self.signing_key
            .try_sign(&message, GROUP_SIGNATURE_CONTEXT)
            .map_err(|_| PqError::SigningFailed)
    }

    pub fn generate() -> Result<Self, PqError> {
        let (public_key, signing_key) = ml_dsa_65::try_keygen().map_err(|_| PqError::Entropy)?;
        Ok(Self {
            signing_key,
            public_key: public_key.into_bytes(),
        })
    }

    /// Imports an encrypted-wallet payload after fixed-length and provider
    /// validation. This is deliberately not a textual key-import interface.
    pub fn from_secret_bytes(bytes: [u8; ML_DSA_65_PRIVATE_KEY_LENGTH]) -> Result<Self, PqError> {
        let signing_key =
            ml_dsa_65::PrivateKey::try_from_bytes(bytes).map_err(|_| PqError::InvalidPrivateKey)?;
        let public_key = signing_key.get_public_key().into_bytes();
        Ok(Self {
            signing_key,
            public_key,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LENGTH] {
        self.public_key
    }

    pub const fn algorithm(&self) -> PqAlgorithm {
        PqAlgorithm::MlDsa65
    }

    /// Returns a zeroizing serialization solely for encrypted wallet backup.
    /// This is crate-private so no ordinary address or transaction API can
    /// accidentally expose a secret key.
    pub(crate) fn secret_key_bytes(&self) -> Zeroizing<[u8; ML_DSA_65_PRIVATE_KEY_LENGTH]> {
        Zeroizing::new(self.signing_key.clone().into_bytes())
    }

    pub fn public_key_commitment(&self) -> [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH] {
        public_key_commitment(PqAlgorithm::MlDsa65, &self.public_key)
    }

    pub fn sign_transaction_digest(
        &self,
        network_magic: [u8; 4],
        input_index: usize,
        digest: Hash256,
    ) -> Result<[u8; ML_DSA_65_SIGNATURE_LENGTH], PqError> {
        let message =
            pq_signing_message_for_algorithm(self.algorithm(), network_magic, input_index, digest)?;
        self.signing_key
            .try_sign(&message, PQ_SIGNATURE_CONTEXT)
            .map_err(|_| PqError::SigningFailed)
    }
}

/// An SLH-DSA-SHA2-128s private key. It is zeroized by the provider on drop and
/// is never formatted or exposed by normal APIs.
#[derive(Clone)]
pub struct SlhKeyPair {
    signing_key: slh_dsa_sha2_128s::PrivateKey,
    public_key: [u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH],
}

impl SlhKeyPair {
    pub(crate) fn sign_group_digest(
        &self,
        digest: Hash256,
    ) -> Result<[u8; SLH_DSA_SHA2_128S_SIGNATURE_LENGTH], PqError> {
        let message = group_provider_message(self.algorithm(), digest);
        self.signing_key
            .try_sign(&message, GROUP_SIGNATURE_CONTEXT, true)
            .map_err(|_| PqError::SigningFailed)
    }

    pub fn generate() -> Result<Self, PqError> {
        let (public_key, signing_key) =
            slh_dsa_sha2_128s::try_keygen().map_err(|_| PqError::Entropy)?;
        Ok(Self {
            signing_key,
            public_key: public_key.into_bytes(),
        })
    }

    /// Imports an encrypted-wallet payload after fixed-length and provider
    /// validation. This is deliberately not a textual key-import interface.
    pub fn from_secret_bytes(
        bytes: [u8; SLH_DSA_SHA2_128S_PRIVATE_KEY_LENGTH],
    ) -> Result<Self, PqError> {
        let signing_key = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(bytes)
            .map_err(|_| PqError::InvalidPrivateKey)?;
        let public_key = signing_key.get_public_key().into_bytes();
        Ok(Self {
            signing_key,
            public_key,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH] {
        self.public_key
    }

    pub const fn algorithm(&self) -> PqAlgorithm {
        PqAlgorithm::SlhDsaSha2_128s
    }

    /// Returns a zeroizing serialization solely for encrypted wallet backup.
    /// This is crate-private so no ordinary address or transaction API can
    /// accidentally expose a secret key.
    pub(crate) fn secret_key_bytes(&self) -> Zeroizing<[u8; SLH_DSA_SHA2_128S_PRIVATE_KEY_LENGTH]> {
        Zeroizing::new(self.signing_key.clone().into_bytes())
    }

    pub fn public_key_commitment(&self) -> [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH] {
        public_key_commitment(PqAlgorithm::SlhDsaSha2_128s, &self.public_key)
    }

    pub fn sign_transaction_digest(
        &self,
        network_magic: [u8; 4],
        input_index: usize,
        digest: Hash256,
    ) -> Result<[u8; SLH_DSA_SHA2_128S_SIGNATURE_LENGTH], PqError> {
        let message =
            pq_signing_message_for_algorithm(self.algorithm(), network_magic, input_index, digest)?;
        self.signing_key
            .try_sign(&message, PQ_SIGNATURE_CONTEXT, true)
            .map_err(|_| PqError::SigningFailed)
    }
}

/// Hashes a FIPS-204 public key with an algorithm-specific, Gensye-specific
/// domain. A commitment cannot be reused as a legacy HASH160 recipient.
pub fn public_key_commitment(
    algorithm: PqAlgorithm,
    public_key: &[u8],
) -> [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH] {
    let mut hasher = Sha256::new();
    hasher.update(PQ_KEY_COMMITMENT_DOMAIN);
    hasher.update([algorithm.identifier()]);
    hasher.update(public_key);
    hasher.finalize().into()
}

/// Verifies ML-DSA-65 data after exact length, algorithm, key-encoding and
/// signature-context checks. No malformed input reaches provider internals.
pub fn verify_transaction_signature(
    algorithm: PqAlgorithm,
    public_key_bytes: &[u8],
    signature_bytes: &[u8],
    network_magic: [u8; 4],
    input_index: usize,
    digest: Hash256,
) -> Result<(), PqError> {
    verify_transaction_signature_with_import(
        algorithm,
        public_key_bytes,
        signature_bytes,
        network_magic,
        input_index,
        digest,
        None,
    )
}

mod prepared_ml;
use prepared_ml::PreparedMlKeys;

pub(crate) fn verify_transaction_signature_preparing_ml_keys(
    algorithm: PqAlgorithm,
    public_key_bytes: &[u8],
    signature_bytes: &[u8],
    network_magic: [u8; 4],
    input_index: usize,
    digest: Hash256,
) -> Result<(), PqError> {
    static KEYS: PreparedMlKeys = PreparedMlKeys::new();
    verify_transaction_signature_with_import(
        algorithm,
        public_key_bytes,
        signature_bytes,
        network_magic,
        input_index,
        digest,
        Some(&KEYS),
    )
}

fn verify_transaction_signature_with_import(
    algorithm: PqAlgorithm,
    public_key_bytes: &[u8],
    signature_bytes: &[u8],
    network_magic: [u8; 4],
    input_index: usize,
    digest: Hash256,
    prepared: Option<&PreparedMlKeys>,
) -> Result<(), PqError> {
    let message = pq_signing_message_for_algorithm(algorithm, network_magic, input_index, digest)?;
    #[cfg(test)]
    PQ_SIGNATURE_VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    verify_provider_message(
        algorithm, public_key_bytes, signature_bytes, &message, PQ_SIGNATURE_CONTEXT, prepared,
    )
}

const GROUP_SIGNATURE_CONTEXT: &[u8] = b"GENSYE-NATIVE-GROUP-V1";

fn group_provider_message(algorithm: PqAlgorithm, digest: Hash256) -> [u8; 33] {
    let mut message = [0; 33];
    message[0] = algorithm.identifier();
    message[1..].copy_from_slice(digest.as_bytes());
    message
}

pub(crate) fn verify_group_signature(
    algorithm: PqAlgorithm,
    public_key_bytes: &[u8],
    signature_bytes: &[u8],
    digest: Hash256,
) -> Result<(), PqError> {
    verify_provider_message(
        algorithm,
        public_key_bytes,
        signature_bytes,
        &group_provider_message(algorithm, digest),
        GROUP_SIGNATURE_CONTEXT,
        None,
    )
}

fn verify_provider_message(
    algorithm: PqAlgorithm,
    public_key_bytes: &[u8],
    signature_bytes: &[u8],
    message: &[u8],
    context: &[u8],
    prepared: Option<&PreparedMlKeys>,
) -> Result<(), PqError> {
    match algorithm {
        PqAlgorithm::MlDsa65 => {
            let public_key: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH] = public_key_bytes
                .try_into()
                .map_err(|_| PqError::InvalidPublicKeyLength(public_key_bytes.len()))?;
            let signature: [u8; ML_DSA_65_SIGNATURE_LENGTH] = signature_bytes
                .try_into()
                .map_err(|_| PqError::InvalidSignatureLength(signature_bytes.len()))?;
            let verified = if let Some(keys) = prepared {
                keys.verify(public_key, message, &signature)?
            } else {
                prepared_ml::import(public_key)?.verify(message, &signature, context)
            };
            verified.then_some(()).ok_or(PqError::VerificationFailed)
        }
        PqAlgorithm::SlhDsaSha2_128s => {
            let public_key: [u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH] = public_key_bytes
                .try_into()
                .map_err(|_| PqError::InvalidPublicKeyLength(public_key_bytes.len()))?;
            let signature: [u8; SLH_DSA_SHA2_128S_SIGNATURE_LENGTH] = signature_bytes
                .try_into()
                .map_err(|_| PqError::InvalidSignatureLength(signature_bytes.len()))?;
            let verifying_key = slh_dsa_sha2_128s::PublicKey::try_from_bytes(public_key)
                .map_err(|_| PqError::InvalidPublicKey)?;
            verifying_key
                .verify(message, &signature, context)
                .then_some(())
                .ok_or(PqError::VerificationFailed)
        }
    }
}

/// Forms the signed message independently of transaction encoding.  The
/// transaction digest already commits to every input's referenced output and
/// every output; this adds a distinct authorization-algorithm and network
/// domain so it cannot be substituted for ECDSA or another network's proof.
pub fn pq_signing_message(
    network_magic: [u8; 4],
    input_index: usize,
    digest: Hash256,
) -> Result<Vec<u8>, PqError> {
    pq_signing_message_for_algorithm(PqAlgorithm::MlDsa65, network_magic, input_index, digest)
}

fn pq_signing_message_for_algorithm(
    algorithm: PqAlgorithm,
    network_magic: [u8; 4],
    input_index: usize,
    digest: Hash256,
) -> Result<Vec<u8>, PqError> {
    let input_index = u32::try_from(input_index).map_err(|_| PqError::InputIndexOutOfRange)?;
    let mut message = Vec::with_capacity(
        PQ_SIGNING_MESSAGE_DOMAIN.len() + 4 + 1 + core::mem::size_of::<u32>() + 32,
    );
    message.extend_from_slice(PQ_SIGNING_MESSAGE_DOMAIN);
    message.extend_from_slice(&network_magic);
    message.push(algorithm.identifier());
    message.extend_from_slice(&input_index.to_le_bytes());
    message.extend_from_slice(digest.as_bytes());
    Ok(message)
}

/// A post-quantum UTXO condition. Hybrid carries the legacy HASH160
/// commitment as an additional mandatory condition; it is never an OR.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PqOutputCondition {
    MlDsaAndSlh {
        ml_commitment: [u8; 32],
        slh_commitment: [u8; 32],
    },
    PqOnly {
        algorithm: PqAlgorithm,
        public_key_commitment: [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH],
    },
    Hybrid {
        algorithm: PqAlgorithm,
        public_key_commitment: [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH],
        classical_public_key_hash: [u8; 20],
    },
}

/// A deterministic classification of the actual consensus ownership
/// commitment, rather than a nominal display address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputOwnership {
    Classical,
    PqOnly,
    Hybrid,
}

/// One explicitly supported authorization suite. Suite identifiers are
/// consensus-profile identifiers; they do not replace the ownership kind,
/// algorithm and witness-version bytes already present in transaction data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationSuite {
    pub name: &'static str,
    pub identifier: u8,
    pub version: u8,
    pub ownership: OutputOwnership,
    pub required_components: u8,
    pub pq_algorithm: Option<PqAlgorithm>,
    pub verification_cost: u8,
}

pub const CLASSICAL_ECDSA_SUITE: AuthorizationSuite = AuthorizationSuite {
    name: "classical-ecdsa",
    identifier: 1,
    version: 1,
    ownership: OutputOwnership::Classical,
    required_components: AUTHORIZATION_COMPONENT_ECDSA,
    pq_algorithm: None,
    verification_cost: 1,
};

pub const ML_DSA_65_SUITE: AuthorizationSuite = AuthorizationSuite {
    name: "mldsa65",
    identifier: 2,
    version: 1,
    ownership: OutputOwnership::PqOnly,
    required_components: AUTHORIZATION_COMPONENT_ML_DSA_65,
    pq_algorithm: Some(PqAlgorithm::MlDsa65),
    verification_cost: 1,
};

pub const ECDSA_AND_ML_DSA_65_SUITE: AuthorizationSuite = AuthorizationSuite {
    name: "ecdsa-and-mldsa65",
    identifier: 3,
    version: 1,
    ownership: OutputOwnership::Hybrid,
    required_components: AUTHORIZATION_COMPONENT_ECDSA | AUTHORIZATION_COMPONENT_ML_DSA_65,
    pq_algorithm: Some(PqAlgorithm::MlDsa65),
    verification_cost: 2,
};

pub const SLH_DSA_SHA2_128S_SUITE: AuthorizationSuite = AuthorizationSuite {
    name: "slh-dsa-sha2-128s",
    identifier: 4,
    version: 1,
    ownership: OutputOwnership::PqOnly,
    required_components: AUTHORIZATION_COMPONENT_SLH_DSA_SHA2_128S,
    pq_algorithm: Some(PqAlgorithm::SlhDsaSha2_128s),
    verification_cost: 8,
};

pub const ECDSA_AND_SLH_DSA_SUITE: AuthorizationSuite = AuthorizationSuite {
    name: "ecdsa-and-slh-dsa-sha2-128s",
    identifier: 5,
    version: 1,
    ownership: OutputOwnership::Hybrid,
    required_components: AUTHORIZATION_COMPONENT_ECDSA | AUTHORIZATION_COMPONENT_SLH_DSA_SHA2_128S,
    pq_algorithm: Some(PqAlgorithm::SlhDsaSha2_128s),
    verification_cost: 9,
};

pub const ML_DSA_AND_SLH_DSA_SUITE: AuthorizationSuite = AuthorizationSuite {
    name: "mldsa65-and-slh-dsa-sha2-128s",
    identifier: 6,
    version: 1,
    ownership: OutputOwnership::Hybrid,
    required_components: AUTHORIZATION_COMPONENT_ML_DSA_65
        | AUTHORIZATION_COMPONENT_SLH_DSA_SHA2_128S,
    pq_algorithm: Some(PqAlgorithm::SlhDsaSha2_128s),
    verification_cost: 9,
};

/// Closed, ordered catalog for the current experimental consensus profile.
/// Adding an algorithm requires a new entry, new transaction semantics and an
/// explicitly activated profile revision; decoding an unknown identifier still
/// fails before provider dispatch.
pub const SUPPORTED_AUTHORIZATION_SUITES_V1: [AuthorizationSuite; 6] = [
    CLASSICAL_ECDSA_SUITE,
    ML_DSA_65_SUITE,
    ECDSA_AND_ML_DSA_65_SUITE,
    SLH_DSA_SHA2_128S_SUITE,
    ECDSA_AND_SLH_DSA_SUITE,
    ML_DSA_AND_SLH_DSA_SUITE,
];

/// Stable operator-facing names for the consensus-committed catalog. This is
/// diagnostic output only; the identifiers above remain the authority.
pub fn authorization_suite_profile_description() -> String {
    SUPPORTED_AUTHORIZATION_SUITES_V1
        .iter()
        .map(|suite| format!("{}-v{}", suite.name, suite.version))
        .collect::<Vec<_>>()
        .join(",")
}

/// The exact witness carried by a PQ-only input. Its fixed size is an
/// intentional resource bound: variable or trailing data is never accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqUnlockingData {
    pub algorithm: PqAlgorithm,
    pub public_key: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH],
    pub signature: [u8; ML_DSA_65_SIGNATURE_LENGTH],
}

impl PqUnlockingData {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PQ_UNLOCKING_DATA_LENGTH);
        bytes.extend_from_slice(&[PQ_UNLOCKING_DATA_VERSION, self.algorithm.identifier()]);
        bytes.extend_from_slice(&self.public_key);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() != PQ_UNLOCKING_DATA_LENGTH
            || bytes.first() != Some(&PQ_UNLOCKING_DATA_VERSION)
            || bytes.get(1) != Some(&ML_DSA_65_ALGORITHM_ID)
        {
            return Err(PqError::InvalidUnlockingData);
        }
        Ok(Self {
            algorithm: PqAlgorithm::from_identifier(bytes[1])?,
            public_key: bytes[2..2 + ML_DSA_65_PUBLIC_KEY_LENGTH]
                .try_into()
                .expect("exact witness length was checked"),
            signature: bytes[2 + ML_DSA_65_PUBLIC_KEY_LENGTH..]
                .try_into()
                .expect("exact witness length was checked"),
        })
    }
}

/// A hybrid witness with explicit AND semantics. The classical part is never
/// used by itself; callers must also verify the contained PQ proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridUnlockingData {
    pub algorithm: PqAlgorithm,
    pub classical_signature: [u8; 64],
    pub classical_public_key: [u8; 33],
    pub pq_public_key: [u8; ML_DSA_65_PUBLIC_KEY_LENGTH],
    pub pq_signature: [u8; ML_DSA_65_SIGNATURE_LENGTH],
}

impl HybridUnlockingData {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HYBRID_UNLOCKING_DATA_LENGTH);
        bytes.extend_from_slice(&[HYBRID_UNLOCKING_DATA_VERSION, self.algorithm.identifier()]);
        bytes.extend_from_slice(&self.classical_signature);
        bytes.extend_from_slice(&self.classical_public_key);
        bytes.extend_from_slice(&self.pq_public_key);
        bytes.extend_from_slice(&self.pq_signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() != HYBRID_UNLOCKING_DATA_LENGTH
            || bytes.first() != Some(&HYBRID_UNLOCKING_DATA_VERSION)
            || bytes.get(1) != Some(&ML_DSA_65_ALGORITHM_ID)
        {
            return Err(PqError::InvalidUnlockingData);
        }
        let mut cursor = 2;
        let classical_signature = bytes[cursor..cursor + 64]
            .try_into()
            .expect("exact witness length was checked");
        cursor += 64;
        let classical_public_key = bytes[cursor..cursor + 33]
            .try_into()
            .expect("exact witness length was checked");
        cursor += 33;
        let pq_public_key = bytes[cursor..cursor + ML_DSA_65_PUBLIC_KEY_LENGTH]
            .try_into()
            .expect("exact witness length was checked");
        cursor += ML_DSA_65_PUBLIC_KEY_LENGTH;
        let pq_signature = bytes[cursor..]
            .try_into()
            .expect("exact witness length was checked");
        Ok(Self {
            algorithm: PqAlgorithm::from_identifier(bytes[1])?,
            classical_signature,
            classical_public_key,
            pq_public_key,
            pq_signature,
        })
    }
}

pub const SLH_UNLOCKING_DATA_VERSION: u8 = 4;
pub const SLH_HYBRID_UNLOCKING_DATA_VERSION: u8 = 5;
pub const SLH_UNLOCKING_DATA_LENGTH: usize =
    2 + SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH + SLH_DSA_SHA2_128S_SIGNATURE_LENGTH;
pub const SLH_HYBRID_UNLOCKING_DATA_LENGTH: usize =
    2 + 64 + 33 + SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH + SLH_DSA_SHA2_128S_SIGNATURE_LENGTH;

/// The exact witness carried by an SLH-DSA-only input. Its fixed size is an
/// intentional resource bound: variable or trailing data is never accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlhUnlockingData {
    pub algorithm: PqAlgorithm,
    pub public_key: [u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH],
    pub signature: [u8; SLH_DSA_SHA2_128S_SIGNATURE_LENGTH],
}

impl SlhUnlockingData {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SLH_UNLOCKING_DATA_LENGTH);
        bytes.extend_from_slice(&[SLH_UNLOCKING_DATA_VERSION, self.algorithm.identifier()]);
        bytes.extend_from_slice(&self.public_key);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() != SLH_UNLOCKING_DATA_LENGTH
            || bytes.first() != Some(&SLH_UNLOCKING_DATA_VERSION)
            || bytes.get(1) != Some(&SLH_DSA_SHA2_128S_ALGORITHM_ID)
        {
            return Err(PqError::InvalidUnlockingData);
        }
        Ok(Self {
            algorithm: PqAlgorithm::from_identifier(bytes[1])?,
            public_key: bytes[2..2 + SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH]
                .try_into()
                .expect("exact witness length was checked"),
            signature: bytes[2 + SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH..]
                .try_into()
                .expect("exact witness length was checked"),
        })
    }
}

/// A hybrid witness with explicit AND semantics for classical ECDSA plus
/// SLH-DSA. The classical part is never used by itself; callers must also
/// verify the contained SLH-DSA proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlhHybridUnlockingData {
    pub algorithm: PqAlgorithm,
    pub classical_signature: [u8; 64],
    pub classical_public_key: [u8; 33],
    pub pq_public_key: [u8; SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH],
    pub pq_signature: [u8; SLH_DSA_SHA2_128S_SIGNATURE_LENGTH],
}

impl SlhHybridUnlockingData {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SLH_HYBRID_UNLOCKING_DATA_LENGTH);
        bytes.extend_from_slice(&[
            SLH_HYBRID_UNLOCKING_DATA_VERSION,
            self.algorithm.identifier(),
        ]);
        bytes.extend_from_slice(&self.classical_signature);
        bytes.extend_from_slice(&self.classical_public_key);
        bytes.extend_from_slice(&self.pq_public_key);
        bytes.extend_from_slice(&self.pq_signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() != SLH_HYBRID_UNLOCKING_DATA_LENGTH
            || bytes.first() != Some(&SLH_HYBRID_UNLOCKING_DATA_VERSION)
            || bytes.get(1) != Some(&SLH_DSA_SHA2_128S_ALGORITHM_ID)
        {
            return Err(PqError::InvalidUnlockingData);
        }
        let mut cursor = 2;
        let classical_signature = bytes[cursor..cursor + 64]
            .try_into()
            .expect("exact witness length was checked");
        cursor += 64;
        let classical_public_key = bytes[cursor..cursor + 33]
            .try_into()
            .expect("exact witness length was checked");
        cursor += 33;
        let pq_public_key = bytes[cursor..cursor + SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH]
            .try_into()
            .expect("exact witness length was checked");
        cursor += SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH;
        let pq_signature = bytes[cursor..]
            .try_into()
            .expect("exact witness length was checked");
        Ok(Self {
            algorithm: PqAlgorithm::from_identifier(bytes[1])?,
            classical_signature,
            classical_public_key,
            pq_public_key,
            pq_signature,
        })
    }
}

impl PqOutputCondition {
    pub const fn authorization_suite(&self) -> AuthorizationSuite {
        match self {
            Self::MlDsaAndSlh { .. } => ML_DSA_AND_SLH_DSA_SUITE,
            Self::PqOnly {
                algorithm: PqAlgorithm::MlDsa65,
                ..
            } => ML_DSA_65_SUITE,
            Self::PqOnly {
                algorithm: PqAlgorithm::SlhDsaSha2_128s,
                ..
            } => SLH_DSA_SHA2_128S_SUITE,
            Self::Hybrid {
                algorithm: PqAlgorithm::MlDsa65,
                ..
            } => ECDSA_AND_ML_DSA_65_SUITE,
            Self::Hybrid {
                algorithm: PqAlgorithm::SlhDsaSha2_128s,
                ..
            } => ECDSA_AND_SLH_DSA_SUITE,
        }
    }

    /// Exact authorization-verification units required to spend this output.
    ///
    /// This is a consensus accounting value, not an estimate of elapsed time:
    /// a PQ-only condition performs one ML-DSA verification and a hybrid
    /// condition performs its mandatory ECDSA *and* ML-DSA verifications.
    /// Legacy-only inputs remain subject to their existing byte and input
    /// limits; this unit is deliberately scoped to the new PQ conditions.
    pub const fn verification_cost(&self) -> usize {
        self.authorization_suite().verification_cost as usize
    }

    pub fn pq_only(key_pair: &PqKeyPair) -> Self {
        Self::PqOnly {
            algorithm: PqAlgorithm::MlDsa65,
            public_key_commitment: key_pair.public_key_commitment(),
        }
    }

    pub fn slh_only(key_pair: &SlhKeyPair) -> Self {
        Self::PqOnly {
            algorithm: PqAlgorithm::SlhDsaSha2_128s,
            public_key_commitment: key_pair.public_key_commitment(),
        }
    }

    pub fn slh_hybrid(key_pair: &SlhKeyPair, classical_public_key_hash: [u8; 20]) -> Self {
        Self::Hybrid {
            algorithm: PqAlgorithm::SlhDsaSha2_128s,
            public_key_commitment: key_pair.public_key_commitment(),
            classical_public_key_hash,
        }
    }

    pub fn recipient(&self) -> Vec<u8> {
        if let Self::MlDsaAndSlh {
            ml_commitment,
            slh_commitment,
        } = self
        {
            let mut bytes = vec![
                PQ_RECIPIENT_TAG,
                PQ_RECIPIENT_VERSION,
                3,
                SLH_DSA_SHA2_128S_ALGORITHM_ID,
            ];
            bytes.extend_from_slice(ml_commitment);
            bytes.extend_from_slice(slh_commitment);
            return bytes;
        }
        let (kind, algorithm, commitment, classical) = match self {
            Self::MlDsaAndSlh { .. } => unreachable!("handled above"),
            Self::PqOnly {
                algorithm,
                public_key_commitment,
            } => (PQ_ONLY_KIND, *algorithm, public_key_commitment, None),
            Self::Hybrid {
                algorithm,
                public_key_commitment,
                classical_public_key_hash,
            } => (
                PQ_HYBRID_KIND,
                *algorithm,
                public_key_commitment,
                Some(classical_public_key_hash),
            ),
        };
        let mut bytes = Vec::with_capacity(if classical.is_some() {
            PQ_HYBRID_RECIPIENT_LENGTH
        } else {
            PQ_ONLY_RECIPIENT_LENGTH
        });
        bytes.extend_from_slice(&[
            PQ_RECIPIENT_TAG,
            PQ_RECIPIENT_VERSION,
            kind,
            algorithm.identifier(),
        ]);
        bytes.extend_from_slice(commitment);
        if let Some(classical) = classical {
            bytes.extend_from_slice(classical);
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() < 3 || bytes[0] != PQ_RECIPIENT_TAG || bytes[1] != PQ_RECIPIENT_VERSION {
            return Err(PqError::InvalidOwnershipCondition);
        }
        let kind = bytes[2];
        if kind == 3 {
            if bytes.len() != 68 || bytes[3] != SLH_DSA_SHA2_128S_ALGORITHM_ID {
                return Err(PqError::InvalidOwnershipCondition);
            }
            return Ok(Self::MlDsaAndSlh {
                ml_commitment: bytes[4..36].try_into().expect("length"),
                slh_commitment: bytes[36..68].try_into().expect("length"),
            });
        }
        let expected_length = match kind {
            PQ_ONLY_KIND => PQ_ONLY_RECIPIENT_LENGTH,
            PQ_HYBRID_KIND => PQ_HYBRID_RECIPIENT_LENGTH,
            _ => return Err(PqError::UnknownOwnershipKind(kind)),
        };
        if bytes.len() != expected_length {
            return Err(PqError::InvalidOwnershipCondition);
        }
        let algorithm = PqAlgorithm::from_identifier(bytes[3])?;
        let commitment = bytes[4..4 + PQ_PUBLIC_KEY_COMMITMENT_LENGTH]
            .try_into()
            .expect("exact recipient length was checked");
        match kind {
            PQ_ONLY_KIND => Ok(Self::PqOnly {
                algorithm,
                public_key_commitment: commitment,
            }),
            PQ_HYBRID_KIND => Ok(Self::Hybrid {
                algorithm,
                public_key_commitment: commitment,
                classical_public_key_hash: bytes[4 + PQ_PUBLIC_KEY_COMMITMENT_LENGTH..]
                    .try_into()
                    .expect("exact hybrid recipient length was checked"),
            }),
            _ => unreachable!("kind was validated above"),
        }
    }
}

/// Rejects malformed or unknown PQ-tagged recipients instead of falling back
/// to a classical classification.
pub fn classify_output_ownership(recipient: &[u8]) -> Result<OutputOwnership, PqError> {
    if recipient.len() == 20 {
        return Ok(OutputOwnership::Classical);
    }
    match PqOutputCondition::decode(recipient)? {
        PqOutputCondition::PqOnly { .. } => Ok(OutputOwnership::PqOnly),
        PqOutputCondition::Hybrid { .. } | PqOutputCondition::MlDsaAndSlh { .. } => {
            Ok(OutputOwnership::Hybrid)
        }
    }
}

/// Appends the versioned authorization-suite catalog using only fixed-width
/// fields. The order is the protocol order represented by
/// `SUPPORTED_AUTHORIZATION_SUITES_V1`.
pub(crate) fn encode_authorization_suite_catalog_v1(
    output: &mut Vec<u8>,
    suites: &[AuthorizationSuite],
) {
    output.push(AUTHORIZATION_SUITE_PROFILE_VERSION);
    output.push(u8::try_from(suites.len()).expect("supported authorization-suite count fits u8"));
    for suite in suites {
        output.push(suite.identifier);
        output.push(suite.version);
        output.push(match suite.ownership {
            OutputOwnership::Classical => 1,
            OutputOwnership::PqOnly => 2,
            OutputOwnership::Hybrid => 3,
        });
        output.push(suite.required_components);
        match suite.pq_algorithm {
            Some(algorithm) => {
                output.push(1);
                output.push(algorithm.identifier());
            }
            None => output.push(0),
        }
        output.push(suite.verification_cost);
    }
}

/// Suite-generic receiver with explicit network prefix and canonical condition.
/// Historical native address encodings remain supported separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuiteAddress {
    pub network_prefix: u8,
    pub condition: PqOutputCondition,
}
impl SuiteAddress {
    pub fn encode(&self) -> String {
        let mut bytes = vec![self.network_prefix, 0x75];
        bytes.extend_from_slice(&self.condition.recipient());
        bytes.extend_from_slice(&crate::hash::double_sha256(&bytes).as_bytes()[..4]);
        bs58::encode(bytes).into_string()
    }
    pub fn decode(text: &str, network_prefix: u8) -> Result<Self, PqError> {
        if text.len() > 110 {
            return Err(PqError::InvalidAddress);
        }
        let bytes = bs58::decode(text)
            .into_vec()
            .map_err(|_| PqError::InvalidAddress)?;
        if bytes.len() < 10 || bytes[0] != network_prefix || bytes[1] != 0x75 {
            return Err(PqError::InvalidAddress);
        }
        let end = bytes.len() - 4;
        if bytes[end..] != crate::hash::double_sha256(&bytes[..end]).as_bytes()[..4] {
            return Err(PqError::InvalidAddress);
        }
        let condition = PqOutputCondition::decode(&bytes[2..end])?;
        Ok(Self {
            network_prefix,
            condition,
        })
    }
}

pub const MIXED_UNLOCKING_DATA_VERSION: u8 = 6;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MixedUnlockingData {
    pub ml: PqUnlockingData,
    pub slh: SlhUnlockingData,
}
impl MixedUnlockingData {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![MIXED_UNLOCKING_DATA_VERSION];
        bytes.extend_from_slice(&self.ml.encode());
        bytes.extend_from_slice(&self.slh.encode());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, PqError> {
        if bytes.len() != 1 + PQ_UNLOCKING_DATA_LENGTH + SLH_UNLOCKING_DATA_LENGTH
            || bytes[0] != MIXED_UNLOCKING_DATA_VERSION
        {
            return Err(PqError::InvalidUnlockingData);
        }
        let ml = PqUnlockingData::decode(&bytes[1..1 + PQ_UNLOCKING_DATA_LENGTH])?;
        let slh = SlhUnlockingData::decode(&bytes[1 + PQ_UNLOCKING_DATA_LENGTH..])?;
        if ml.algorithm != PqAlgorithm::MlDsa65 || slh.algorithm != PqAlgorithm::SlhDsaSha2_128s {
            return Err(PqError::InvalidUnlockingData);
        }
        Ok(Self { ml, slh })
    }
}

/// A post-quantum receiver address. It encodes the destination's network
/// prefix, algorithm and public-key commitment with an independent checksum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqAddress {
    network_prefix: u8,
    algorithm: PqAlgorithm,
    public_key_commitment: [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH],
}

impl PqAddress {
    pub fn from_key_pair(network_prefix: u8, key_pair: &PqKeyPair) -> Self {
        Self {
            network_prefix,
            algorithm: PqAlgorithm::MlDsa65,
            public_key_commitment: key_pair.public_key_commitment(),
        }
    }

    pub const fn network_prefix(&self) -> u8 {
        self.network_prefix
    }

    pub const fn algorithm(&self) -> PqAlgorithm {
        self.algorithm
    }

    pub const fn public_key_commitment(&self) -> [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH] {
        self.public_key_commitment
    }

    pub fn condition(&self) -> PqOutputCondition {
        PqOutputCondition::PqOnly {
            algorithm: self.algorithm,
            public_key_commitment: self.public_key_commitment,
        }
    }

    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(PQ_ADDRESS_LENGTH);
        bytes.extend_from_slice(&[
            self.network_prefix,
            PQ_ADDRESS_TAG,
            self.algorithm.identifier(),
        ]);
        bytes.extend_from_slice(&self.public_key_commitment);
        let checksum = crate::hash::double_sha256(&bytes);
        bytes.extend_from_slice(&checksum.as_bytes()[..4]);
        bs58::encode(bytes).into_string()
    }

    pub fn decode(encoded: &str, expected_network_prefix: u8) -> Result<Self, PqError> {
        if encoded.len() > PQ_ADDRESS_MAX_ENCODED_LENGTH {
            return Err(PqError::InvalidAddress);
        }
        let bytes = bs58::decode(encoded)
            .into_vec()
            .map_err(|_| PqError::InvalidAddress)?;
        if bytes.len() != PQ_ADDRESS_LENGTH
            || bytes[0] != expected_network_prefix
            || bytes[1] != PQ_ADDRESS_TAG
            || bytes[2] != ML_DSA_65_ALGORITHM_ID
        {
            return Err(PqError::InvalidAddress);
        }
        let checksum = crate::hash::double_sha256(&bytes[..PQ_ADDRESS_LENGTH - 4]);
        if bytes[PQ_ADDRESS_LENGTH - 4..] != checksum.as_bytes()[..4] {
            return Err(PqError::InvalidAddress);
        }
        Ok(Self {
            network_prefix: bytes[0],
            algorithm: PqAlgorithm::from_identifier(bytes[2])?,
            public_key_commitment: bytes[3..3 + PQ_PUBLIC_KEY_COMMITMENT_LENGTH]
                .try_into()
                .expect("exact address length was checked"),
        })
    }
}

impl fmt::Display for PqAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

/// Native address for mandatory ECDSA AND ML-DSA-65 ownership. The distinct
/// address tag prevents a hybrid commitment being interpreted as PQ-only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridAddress {
    network_prefix: u8,
    algorithm: PqAlgorithm,
    public_key_commitment: [u8; 32],
    classical_public_key_hash: [u8; 20],
}

impl HybridAddress {
    pub const fn new(
        network_prefix: u8,
        algorithm: PqAlgorithm,
        public_key_commitment: [u8; 32],
        classical_public_key_hash: [u8; 20],
    ) -> Self {
        Self {
            network_prefix,
            algorithm,
            public_key_commitment,
            classical_public_key_hash,
        }
    }
    pub const fn network_prefix(&self) -> u8 {
        self.network_prefix
    }
    pub fn condition(&self) -> PqOutputCondition {
        PqOutputCondition::Hybrid {
            algorithm: self.algorithm,
            public_key_commitment: self.public_key_commitment,
            classical_public_key_hash: self.classical_public_key_hash,
        }
    }
    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(59);
        bytes.extend_from_slice(&[self.network_prefix, 0x72, self.algorithm.identifier()]);
        bytes.extend_from_slice(&self.public_key_commitment);
        bytes.extend_from_slice(&self.classical_public_key_hash);
        let checksum = crate::hash::double_sha256(&bytes);
        bytes.extend_from_slice(&checksum.as_bytes()[..4]);
        bs58::encode(bytes).into_string()
    }
    pub fn decode(encoded: &str, expected_network_prefix: u8) -> Result<Self, PqError> {
        // Bound allocation before Base58 decoding (59 bytes need <= 81 chars).
        if encoded.len() > 81 {
            return Err(PqError::InvalidAddress);
        }
        let bytes = bs58::decode(encoded)
            .into_vec()
            .map_err(|_| PqError::InvalidAddress)?;
        if bytes.len() != 59
            || bytes[0] != expected_network_prefix
            || bytes[1] != 0x72
            || bytes[2] != ML_DSA_65_ALGORITHM_ID
        {
            return Err(PqError::InvalidAddress);
        }
        let checksum = crate::hash::double_sha256(&bytes[..55]);
        if bytes[55..] != checksum.as_bytes()[..4] {
            return Err(PqError::InvalidAddress);
        }
        Ok(Self::new(
            bytes[0],
            PqAlgorithm::from_identifier(bytes[2])?,
            bytes[3..35].try_into().expect("checked address length"),
            bytes[35..55].try_into().expect("checked address length"),
        ))
    }
}
impl fmt::Display for HybridAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

/// An SLH-DSA-only receiver address. It encodes the destination's network
/// prefix, algorithm and public-key commitment with an independent checksum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlhAddress {
    network_prefix: u8,
    algorithm: PqAlgorithm,
    public_key_commitment: [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH],
}

impl SlhAddress {
    pub fn from_key_pair(network_prefix: u8, key_pair: &SlhKeyPair) -> Self {
        Self {
            network_prefix,
            algorithm: PqAlgorithm::SlhDsaSha2_128s,
            public_key_commitment: key_pair.public_key_commitment(),
        }
    }

    pub const fn network_prefix(&self) -> u8 {
        self.network_prefix
    }

    pub const fn algorithm(&self) -> PqAlgorithm {
        self.algorithm
    }

    pub const fn public_key_commitment(&self) -> [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH] {
        self.public_key_commitment
    }

    pub fn condition(&self) -> PqOutputCondition {
        PqOutputCondition::PqOnly {
            algorithm: self.algorithm,
            public_key_commitment: self.public_key_commitment,
        }
    }

    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(39);
        bytes.extend_from_slice(&[self.network_prefix, 0x73, self.algorithm.identifier()]);
        bytes.extend_from_slice(&self.public_key_commitment);
        let checksum = crate::hash::double_sha256(&bytes);
        bytes.extend_from_slice(&checksum.as_bytes()[..4]);
        bs58::encode(bytes).into_string()
    }

    pub fn decode(encoded: &str, expected_network_prefix: u8) -> Result<Self, PqError> {
        if encoded.len() > PQ_ADDRESS_MAX_ENCODED_LENGTH {
            return Err(PqError::InvalidAddress);
        }
        let bytes = bs58::decode(encoded)
            .into_vec()
            .map_err(|_| PqError::InvalidAddress)?;
        if bytes.len() != 39
            || bytes[0] != expected_network_prefix
            || bytes[1] != 0x73
            || bytes[2] != SLH_DSA_SHA2_128S_ALGORITHM_ID
        {
            return Err(PqError::InvalidAddress);
        }
        let checksum = crate::hash::double_sha256(&bytes[..35]);
        if bytes[35..] != checksum.as_bytes()[..4] {
            return Err(PqError::InvalidAddress);
        }
        Ok(Self {
            network_prefix: bytes[0],
            algorithm: PqAlgorithm::from_identifier(bytes[2])?,
            public_key_commitment: bytes[3..35].try_into().expect("checked address length"),
        })
    }
}

impl fmt::Display for SlhAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

/// Native address for mandatory ECDSA AND SLH-DSA-SHA2-128s ownership. The
/// distinct address tag prevents a hybrid commitment being interpreted as
/// SLH-DSA-only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlhHybridAddress {
    network_prefix: u8,
    algorithm: PqAlgorithm,
    public_key_commitment: [u8; 32],
    classical_public_key_hash: [u8; 20],
}

impl SlhHybridAddress {
    pub const fn new(
        network_prefix: u8,
        algorithm: PqAlgorithm,
        public_key_commitment: [u8; 32],
        classical_public_key_hash: [u8; 20],
    ) -> Self {
        Self {
            network_prefix,
            algorithm,
            public_key_commitment,
            classical_public_key_hash,
        }
    }
    pub const fn network_prefix(&self) -> u8 {
        self.network_prefix
    }
    pub fn condition(&self) -> PqOutputCondition {
        PqOutputCondition::Hybrid {
            algorithm: self.algorithm,
            public_key_commitment: self.public_key_commitment,
            classical_public_key_hash: self.classical_public_key_hash,
        }
    }
    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(59);
        bytes.extend_from_slice(&[self.network_prefix, 0x74, self.algorithm.identifier()]);
        bytes.extend_from_slice(&self.public_key_commitment);
        bytes.extend_from_slice(&self.classical_public_key_hash);
        let checksum = crate::hash::double_sha256(&bytes);
        bytes.extend_from_slice(&checksum.as_bytes()[..4]);
        bs58::encode(bytes).into_string()
    }
    pub fn decode(encoded: &str, expected_network_prefix: u8) -> Result<Self, PqError> {
        if encoded.len() > 81 {
            return Err(PqError::InvalidAddress);
        }
        let bytes = bs58::decode(encoded)
            .into_vec()
            .map_err(|_| PqError::InvalidAddress)?;
        if bytes.len() != 59
            || bytes[0] != expected_network_prefix
            || bytes[1] != 0x74
            || bytes[2] != SLH_DSA_SHA2_128S_ALGORITHM_ID
        {
            return Err(PqError::InvalidAddress);
        }
        let checksum = crate::hash::double_sha256(&bytes[..55]);
        if bytes[55..] != checksum.as_bytes()[..4] {
            return Err(PqError::InvalidAddress);
        }
        Ok(Self::new(
            bytes[0],
            PqAlgorithm::from_identifier(bytes[2])?,
            bytes[3..35].try_into().expect("checked address length"),
            bytes[35..55].try_into().expect("checked address length"),
        ))
    }
}
impl fmt::Display for SlhHybridAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PqError {
    Entropy,
    InvalidPrivateKey,
    InvalidPublicKey,
    InvalidPublicKeyLength(usize),
    InvalidSignatureLength(usize),
    SigningFailed,
    VerificationFailed,
    UnknownAlgorithm(u8),
    UnsupportedAlgorithm,
    InputIndexOutOfRange,
    InvalidOwnershipCondition,
    UnknownOwnershipKind(u8),
    InvalidUnlockingData,
    InvalidAddress,
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy => f.write_str("post-quantum operating-system randomness failed"),
            Self::InvalidPrivateKey => f.write_str("malformed ML-DSA-65 private key"),
            Self::InvalidPublicKey => f.write_str("malformed ML-DSA-65 public key"),
            Self::InvalidPublicKeyLength(length) => {
                write!(f, "invalid ML-DSA-65 public-key length {length}")
            }
            Self::InvalidSignatureLength(length) => {
                write!(f, "invalid ML-DSA-65 signature length {length}")
            }
            Self::SigningFailed => f.write_str("ML-DSA-65 signing failed"),
            Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
            Self::UnknownAlgorithm(identifier) => {
                write!(f, "unknown post-quantum algorithm {identifier}")
            }
            Self::UnsupportedAlgorithm => f.write_str("unsupported post-quantum algorithm"),
            Self::InputIndexOutOfRange => f.write_str("post-quantum input index is out of range"),
            Self::InvalidOwnershipCondition => {
                f.write_str("malformed post-quantum ownership condition")
            }
            Self::UnknownOwnershipKind(kind) => {
                write!(f, "unknown post-quantum ownership kind {kind}")
            }
            Self::InvalidUnlockingData => f.write_str("malformed post-quantum unlocking data"),
            Self::InvalidAddress => f.write_str("malformed post-quantum address"),
        }
    }
}

impl std::error::Error for PqError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Hash256;

    #[test]
    fn authorization_suite_catalog_is_explicit_versioned_and_deterministic() {
        assert_eq!(AUTHORIZATION_SUITE_PROFILE_VERSION, 1);
        assert_eq!(SUPPORTED_AUTHORIZATION_SUITES_V1.len(), 6);
        assert_eq!(
            authorization_suite_profile_description(),
            "classical-ecdsa-v1,mldsa65-v1,ecdsa-and-mldsa65-v1,\
             slh-dsa-sha2-128s-v1,ecdsa-and-slh-dsa-sha2-128s-v1,\
             mldsa65-and-slh-dsa-sha2-128s-v1"
        );

        let mut encoded = Vec::new();
        encode_authorization_suite_catalog_v1(&mut encoded, &SUPPORTED_AUTHORIZATION_SUITES_V1);
        assert_eq!(
            encoded,
            vec![
                1,
                6, // catalog version and suite count
                // classical ECDSA
                1,
                1,
                1,
                1,
                0,
                1,
                // ML-DSA-65
                2,
                1,
                2,
                2, // ML-DSA component bit
                1, // PQ algorithm present
                ML_DSA_65_ALGORITHM_ID,
                1,
                // ECDSA AND ML-DSA-65
                3,
                1,
                3,
                3, // ECDSA and ML-DSA component bits
                1,
                ML_DSA_65_ALGORITHM_ID,
                2,
                // SLH-DSA-SHA2-128s
                4,
                1,
                2,
                4, // SLH-DSA component bit
                1,
                SLH_DSA_SHA2_128S_ALGORITHM_ID,
                8,
                // ECDSA AND SLH-DSA
                5,
                1,
                3,
                5, // ECDSA and SLH-DSA component bits
                1,
                SLH_DSA_SHA2_128S_ALGORITHM_ID,
                9,
                // ML-DSA-65 AND SLH-DSA
                6,
                1,
                3,
                6, // ML-DSA and SLH-DSA component bits
                1,
                SLH_DSA_SHA2_128S_ALGORITHM_ID,
                9,
            ]
        );

        let identifiers = SUPPORTED_AUTHORIZATION_SUITES_V1
            .iter()
            .map(|suite| suite.identifier)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(identifiers.len(), SUPPORTED_AUTHORIZATION_SUITES_V1.len());
        assert_eq!(
            CLASSICAL_ECDSA_SUITE.required_components,
            AUTHORIZATION_COMPONENT_ECDSA
        );
        assert_eq!(
            ML_DSA_65_SUITE.required_components,
            AUTHORIZATION_COMPONENT_ML_DSA_65
        );
        assert_eq!(
            ECDSA_AND_ML_DSA_65_SUITE.required_components,
            AUTHORIZATION_COMPONENT_ECDSA | AUTHORIZATION_COMPONENT_ML_DSA_65
        );

        let key_pair = PqKeyPair::generate().unwrap();
        assert_eq!(
            PqOutputCondition::pq_only(&key_pair).authorization_suite(),
            ML_DSA_65_SUITE
        );
        assert_eq!(
            PqOutputCondition::Hybrid {
                algorithm: PqAlgorithm::MlDsa65,
                public_key_commitment: key_pair.public_key_commitment(),
                classical_public_key_hash: [7; 20],
            }
            .authorization_suite(),
            ECDSA_AND_ML_DSA_65_SUITE
        );
    }

    #[test]
    fn ml_dsa_65_round_trip_rejects_tampering_and_cross_network_replay() {
        let key_pair = PqKeyPair::generate().unwrap();
        let digest = Hash256::from_bytes([7; 32]);
        let signature = key_pair
            .sign_transaction_digest([1, 2, 3, 4], 2, digest)
            .unwrap();
        verify_transaction_signature(
            PqAlgorithm::MlDsa65,
            &key_pair.public_key_bytes(),
            &signature,
            [1, 2, 3, 4],
            2,
            digest,
        )
        .unwrap();
        assert!(
            verify_transaction_signature(
                PqAlgorithm::MlDsa65,
                &key_pair.public_key_bytes(),
                &signature,
                [1, 2, 3, 5],
                2,
                digest,
            )
            .is_err()
        );
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert!(
            verify_transaction_signature(
                PqAlgorithm::MlDsa65,
                &key_pair.public_key_bytes(),
                &tampered,
                [1, 2, 3, 4],
                2,
                digest,
            )
            .is_err()
        );
    }

    #[test]
    fn ownership_and_addresses_are_strict_and_algorithm_bound() {
        let key_pair = PqKeyPair::generate().unwrap();
        let condition = PqOutputCondition::pq_only(&key_pair);
        assert_eq!(
            PqOutputCondition::decode(&condition.recipient()).unwrap(),
            condition
        );
        let mut unknown = condition.recipient();
        unknown[3] = 99;
        assert!(matches!(
            PqOutputCondition::decode(&unknown),
            Err(PqError::UnknownAlgorithm(99))
        ));
        let address = PqAddress::from_key_pair(0x6f, &key_pair);
        assert_eq!(PqAddress::decode(&address.encode(), 0x6f).unwrap(), address);
        assert!(address.encode().len() <= PQ_ADDRESS_MAX_ENCODED_LENGTH);
        assert!(PqAddress::decode(&address.encode(), 0x26).is_err());
        assert!(matches!(
            PqAddress::decode(&"1".repeat(PQ_ADDRESS_MAX_ENCODED_LENGTH + 1), 0x6f),
            Err(PqError::InvalidAddress)
        ));
    }

    #[test]
    fn provider_fixed_input_vector_is_stable() {
        use fips204::traits::KeyGen;

        // Fixed seed/signing randomness give a source-matched regression
        // vector. The provider also executes NIST ACVP vectors in its suite.
        let (public_key, signing_key) = ml_dsa_65::KG::keygen_from_seed(&[0x42; 32]);
        let signature = signing_key
            .try_sign_with_seed(&[0x24; 32], b"GENSYE-FIPS204-MLDSA65-KAT", b"")
            .unwrap();
        assert!(public_key.verify(b"GENSYE-FIPS204-MLDSA65-KAT", &signature, b""));
        let public_key_bytes = public_key.into_bytes();
        let public_hash = Sha256::digest(public_key_bytes);
        let signature_hash = Sha256::digest(signature);
        assert_eq!(
            public_hash.as_slice(),
            &[
                0x2f, 0x40, 0x04, 0x8b, 0x72, 0x02, 0xcf, 0x1d, 0x33, 0xe0, 0xaf, 0x88, 0xf0, 0x69,
                0x5e, 0x07, 0x6d, 0x00, 0xfe, 0xa5, 0xbe, 0x3d, 0x20, 0x1d, 0x66, 0x70, 0x21, 0xaf,
                0xe0, 0x9c, 0x23, 0xc1,
            ]
        );
        assert_eq!(
            signature_hash.as_slice(),
            &[
                0x04, 0x3a, 0x2b, 0xf2, 0xe3, 0x9c, 0xc5, 0xb0, 0x85, 0x73, 0xac, 0x77, 0xe8, 0x9c,
                0xe7, 0xf7, 0xd9, 0xd2, 0xaf, 0x57, 0x09, 0xce, 0xd0, 0x89, 0x76, 0xb7, 0x69, 0x7e,
                0x78, 0xf3, 0x34, 0x0b,
            ]
        );
        assert_eq!(public_key_bytes.len(), ML_DSA_65_PUBLIC_KEY_LENGTH);
        assert_eq!(signature.len(), ML_DSA_65_SIGNATURE_LENGTH);
    }

    #[test]
    fn slh_dsa_algorithm_identifier_is_stable() {
        assert_eq!(
            PqAlgorithm::SlhDsaSha2_128s.identifier(),
            SLH_DSA_SHA2_128S_ALGORITHM_ID
        );
        assert_eq!(
            PqAlgorithm::from_identifier(SLH_DSA_SHA2_128S_ALGORITHM_ID).unwrap(),
            PqAlgorithm::SlhDsaSha2_128s
        );
        assert!(PqAlgorithm::from_identifier(0x7f).is_err());
    }

    #[test]
    fn slh_dsa_sha2_128s_round_trip_rejects_tampering_and_cross_network_replay() {
        let key_pair = SlhKeyPair::generate().unwrap();
        let digest = Hash256::from_bytes([7; 32]);
        let signature = key_pair
            .sign_transaction_digest([1, 2, 3, 4], 2, digest)
            .unwrap();
        assert_eq!(signature.len(), SLH_DSA_SHA2_128S_SIGNATURE_LENGTH);
        assert_eq!(
            key_pair.public_key_bytes().len(),
            SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH
        );
        verify_transaction_signature(
            PqAlgorithm::SlhDsaSha2_128s,
            &key_pair.public_key_bytes(),
            &signature,
            [1, 2, 3, 4],
            2,
            digest,
        )
        .unwrap();
        assert!(
            verify_transaction_signature(
                PqAlgorithm::SlhDsaSha2_128s,
                &key_pair.public_key_bytes(),
                &signature,
                [1, 2, 3, 5],
                2,
                digest,
            )
            .is_err()
        );
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert!(
            verify_transaction_signature(
                PqAlgorithm::SlhDsaSha2_128s,
                &key_pair.public_key_bytes(),
                &tampered,
                [1, 2, 3, 4],
                2,
                digest,
            )
            .is_err()
        );
    }

    #[test]
    fn slh_dsa_unlocking_data_encode_decode_is_strict() {
        let key_pair = SlhKeyPair::generate().unwrap();
        let signature = key_pair
            .sign_transaction_digest([1, 2, 3, 4], 0, Hash256::from_bytes([9; 32]))
            .unwrap();
        let unlocking = SlhUnlockingData {
            algorithm: PqAlgorithm::SlhDsaSha2_128s,
            public_key: key_pair.public_key_bytes(),
            signature,
        };
        let encoded = unlocking.encode();
        assert_eq!(encoded.len(), SLH_UNLOCKING_DATA_LENGTH);
        assert_eq!(SlhUnlockingData::decode(&encoded).unwrap(), unlocking);
        let mut bad_version = encoded.clone();
        bad_version[0] ^= 1;
        assert!(SlhUnlockingData::decode(&bad_version).is_err());
        assert!(SlhUnlockingData::decode(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn slh_address_and_hybrid_address_are_strict_and_algorithm_bound() {
        let key_pair = SlhKeyPair::generate().unwrap();
        let address = SlhAddress::from_key_pair(0x6f, &key_pair);
        assert_eq!(
            SlhAddress::decode(&address.encode(), 0x6f).unwrap(),
            address
        );
        assert!(SlhAddress::decode(&address.encode(), 0x26).is_err());
        assert_eq!(address.condition(), PqOutputCondition::slh_only(&key_pair));
        assert!(address.encode().len() <= PQ_ADDRESS_MAX_ENCODED_LENGTH);

        let commitment = key_pair.public_key_commitment();
        let hybrid =
            SlhHybridAddress::new(0x6f, PqAlgorithm::SlhDsaSha2_128s, commitment, [7u8; 20]);
        assert_eq!(
            SlhHybridAddress::decode(&hybrid.encode(), 0x6f).unwrap(),
            hybrid
        );
        assert!(SlhHybridAddress::decode(&hybrid.encode(), 0x26).is_err());
        assert_eq!(
            hybrid.condition(),
            PqOutputCondition::slh_hybrid(&key_pair, [7u8; 20])
        );
    }

    #[test]
    fn slh_dsa_authorization_suite_cost_and_catalog() {
        let identifiers: Vec<u8> = SUPPORTED_AUTHORIZATION_SUITES_V1
            .iter()
            .map(|suite| suite.identifier)
            .collect();
        assert_eq!(identifiers, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(SLH_DSA_SHA2_128S_SUITE.verification_cost, 8);
        assert_eq!(ECDSA_AND_SLH_DSA_SUITE.verification_cost, 9);
        assert_eq!(ML_DSA_AND_SLH_DSA_SUITE.verification_cost, 9);
        let key_pair = SlhKeyPair::generate().unwrap();
        assert_eq!(
            PqOutputCondition::slh_only(&key_pair).authorization_suite(),
            SLH_DSA_SHA2_128S_SUITE
        );
        assert_eq!(
            PqOutputCondition::slh_hybrid(&key_pair, [7u8; 20]).authorization_suite(),
            ECDSA_AND_SLH_DSA_SUITE
        );
    }
}

/// Decode every supported receiver without a classical fallback for malformed PQ data.
pub fn decode_receiver(text: &str, prefix: u8) -> Result<PqOutputCondition, PqError> {
    if let Ok(a) = SuiteAddress::decode(text, prefix) {
        return Ok(a.condition);
    }
    if let Ok(a) = PqAddress::decode(text, prefix) {
        return Ok(a.condition());
    }
    if let Ok(a) = HybridAddress::decode(text, prefix) {
        return Ok(a.condition());
    }
    if let Ok(a) = SlhAddress::decode(text, prefix) {
        return Ok(a.condition());
    }
    SlhHybridAddress::decode(text, prefix).map(|a| a.condition())
}
