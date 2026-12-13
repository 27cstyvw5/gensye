//! Non-wallet networking identity and purpose-bound discovery signatures.
//!
//! Networking identities are strictly separated from monetary ownership keys,
//! wallet keys, transport tunnel keys, and release-signing keys. A valid
//! signature proves key control over a discovery record, never operator honesty,
//! operator uniqueness, or consensus authority.

use core::fmt;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

use fips204::{
    ml_dsa_65,
    traits::{SerDes as MlSerDes, Signer as MlSigner, Verifier as MlVerifier},
};
use k256::ecdsa::{
    Signature as SecpSignature, SigningKey as SecpSigningKey, VerifyingKey as SecpVerifyingKey,
    signature::{Signer as SecpSigner, Verifier as SecpVerifier},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Hash256, hash::double_sha256, platform_fs::{create_new_private, replace_file}};

pub const NETWORK_IDENTITY_FILE: &str = "network_identity.dat";
const IDENTITY_FILE_MAGIC: &[u8; 8] = b"GNETID01";
const MAX_IDENTITY_FILE_BYTES: usize = 8192;
const DISCOVERY_ID_DOMAIN: &[u8] = b"GENSYE-ATLAS-DHT-NODE-ID-V1\0";
const DISCOVERY_SIGN_DOMAIN: &[u8] = b"GENSYE-ATLAS-DISCOVERY-RECORD-V1\0";
const DISCOVERY_MLDSA_CONTEXT: &[u8] = b"GENSYE-ATLAS-DISCOVERY-V1";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum IdentityAlgorithm {
    Secp256k1 = 1,
    MlDsa65 = 2,
}

impl IdentityAlgorithm {
    pub fn from_id(id: u8) -> Result<Self, IdentityError> {
        match id {
            1 => Ok(Self::Secp256k1),
            2 => Ok(Self::MlDsa65),
            _ => Err(IdentityError::UnsupportedAlgorithm(id)),
        }
    }

    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::Secp256k1 => 33,
            Self::MlDsa65 => ml_dsa_65::PK_LEN,
        }
    }

    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::Secp256k1 => 64,
            Self::MlDsa65 => ml_dsa_65::SIG_LEN,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secp256k1 => "secp256k1",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DhtId(pub [u8; 32]);

impl DhtId {
    pub const ZERO: Self = Self([0_u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn xor_distance(&self, other: &Self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for i in 0..32 {
            out[i] = self.0[i] ^ other.0[i];
        }
        out
    }

    /// Returns the 0..255 bucket index (number of leading identical bits), or
    /// `None` when the two identifiers are equal.
    pub fn bucket_index(&self, other: &Self) -> Option<usize> {
        let dist = self.xor_distance(other);
        let mut leading_zeros = 0_usize;
        for byte in dist {
            if byte == 0 {
                leading_zeros += 8;
            } else {
                leading_zeros += byte.leading_zeros() as usize;
                return Some(leading_zeros);
            }
        }
        None
    }

    pub fn to_hex(&self) -> String {
        crate::rpc::hex_encode(&self.0)
    }

    pub fn from_hex(text: &str) -> Result<Self, IdentityError> {
        let bytes = crate::rpc::hex_decode(text).map_err(|_| IdentityError::MalformedEncoding)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdentityError::MalformedEncoding)?;
        Ok(Self(array))
    }
}

impl fmt::Debug for DhtId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DhtId({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for DhtId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NetworkPublicKey {
    pub algorithm: IdentityAlgorithm,
    pub bytes: Vec<u8>,
}

impl NetworkPublicKey {
    pub fn from_bytes(algorithm: IdentityAlgorithm, bytes: Vec<u8>) -> Result<Self, IdentityError> {
        if bytes.len() != algorithm.public_key_bytes() {
            return Err(IdentityError::InvalidPublicKey);
        }
        match algorithm {
            IdentityAlgorithm::Secp256k1 => {
                SecpVerifyingKey::from_sec1_bytes(&bytes)
                    .map_err(|_| IdentityError::InvalidPublicKey)?;
            }
            IdentityAlgorithm::MlDsa65 => {
                let array: [u8; ml_dsa_65::PK_LEN] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::InvalidPublicKey)?;
                ml_dsa_65::PublicKey::try_from_bytes(array)
                    .map_err(|_| IdentityError::InvalidPublicKey)?;
            }
        }
        Ok(Self { algorithm, bytes })
    }

    pub fn dht_id(
        &self,
        network_id: &str,
        genesis_hash: &Hash256,
        pq_profile: Option<&Hash256>,
    ) -> DhtId {
        let mut hasher = Sha256::new();
        hasher.update(DISCOVERY_ID_DOMAIN);
        hasher.update(&(network_id.len() as u32).to_le_bytes());
        hasher.update(network_id.as_bytes());
        hasher.update(genesis_hash.as_bytes());
        match pq_profile {
            Some(profile) => {
                hasher.push_byte_compat(1);
                hasher.update(profile.as_bytes());
            }
            None => hasher.push_byte_compat(0),
        }
        hasher.push_byte_compat(self.algorithm as u8);
        hasher.update(&(self.bytes.len() as u32).to_le_bytes());
        hasher.update(&self.bytes);
        DhtId(hasher.finalize().into())
    }

    pub fn fingerprint(&self) -> Hash256 {
        double_sha256(&self.bytes)
    }

    pub fn verify_discovery_payload(
        &self,
        network_id: &str,
        genesis_hash: &Hash256,
        pq_profile: Option<&Hash256>,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), IdentityError> {
        if signature.len() != self.algorithm.signature_bytes() {
            return Err(IdentityError::InvalidSignature);
        }
        let bound = bind_discovery_payload(network_id, genesis_hash, pq_profile, payload);
        match self.algorithm {
            IdentityAlgorithm::Secp256k1 => {
                let key = SecpVerifyingKey::from_sec1_bytes(&self.bytes)
                    .map_err(|_| IdentityError::InvalidPublicKey)?;
                let sig = SecpSignature::from_slice(signature)
                    .map_err(|_| IdentityError::InvalidSignature)?;
                if sig.normalize_s() != sig {
                    return Err(IdentityError::InvalidSignature);
                }
                key.verify(&bound, &sig)
                    .map_err(|_| IdentityError::VerificationFailed)
            }
            IdentityAlgorithm::MlDsa65 => {
                let pk_bytes: [u8; ml_dsa_65::PK_LEN] = self
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::InvalidPublicKey)?;
                let key = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
                    .map_err(|_| IdentityError::InvalidPublicKey)?;
                let sig_bytes: [u8; ml_dsa_65::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| IdentityError::InvalidSignature)?;
                if key.verify(&bound, &sig_bytes, DISCOVERY_MLDSA_CONTEXT) {
                    Ok(())
                } else {
                    Err(IdentityError::VerificationFailed)
                }
            }
        }
    }
}

trait ShaExt {
    fn push_byte_compat(&mut self, byte: u8);
}

impl ShaExt for Sha256 {
    fn push_byte_compat(&mut self, byte: u8) {
        self.update([byte]);
    }
}

/// Separate non-wallet networking identity keypair.
pub struct NetworkIdentityKey {
    secret: IdentitySecret,
    sequence: u64,
}

enum IdentitySecret {
    Secp256k1(SecpSigningKey),
    MlDsa65(ml_dsa_65::PrivateKey),
}

impl NetworkIdentityKey {
    pub fn generate(algorithm: IdentityAlgorithm) -> Result<Self, IdentityError> {
        Self::generate_with_sequence(algorithm, 1)
    }

    fn generate_with_sequence(
        algorithm: IdentityAlgorithm,
        sequence: u64,
    ) -> Result<Self, IdentityError> {
        let secret = match algorithm {
            IdentityAlgorithm::Secp256k1 => {
                let mut raw = Zeroizing::new([0_u8; 32]);
                loop {
                    getrandom::fill(raw.as_mut()).map_err(|_| IdentityError::EntropyFailed)?;
                    if let Ok(key) = SecpSigningKey::from_slice(raw.as_slice()) {
                        break IdentitySecret::Secp256k1(key);
                    }
                }
            }
            IdentityAlgorithm::MlDsa65 => {
                let (_, sk) = ml_dsa_65::try_keygen().map_err(|_| IdentityError::EntropyFailed)?;
                IdentitySecret::MlDsa65(sk)
            }
        };
        Ok(Self { secret, sequence })
    }

    pub fn from_secp256k1_seed(seed: [u8; 32], sequence: u64) -> Result<Self, IdentityError> {
        let key = SecpSigningKey::from_bytes((&seed).into())
            .map_err(|_| IdentityError::MalformedEncoding)?;
        Ok(Self {
            secret: IdentitySecret::Secp256k1(key),
            sequence: sequence.max(1),
        })
    }

    pub fn algorithm(&self) -> IdentityAlgorithm {
        match &self.secret {
            IdentitySecret::Secp256k1(_) => IdentityAlgorithm::Secp256k1,
            IdentitySecret::MlDsa65(_) => IdentityAlgorithm::MlDsa65,
        }
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn bump_sequence(&mut self) -> u64 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }

    pub fn public_key(&self) -> NetworkPublicKey {
        match &self.secret {
            IdentitySecret::Secp256k1(sk) => NetworkPublicKey {
                algorithm: IdentityAlgorithm::Secp256k1,
                bytes: sk.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            },
            IdentitySecret::MlDsa65(sk) => NetworkPublicKey {
                algorithm: IdentityAlgorithm::MlDsa65,
                bytes: sk.get_public_key().into_bytes().to_vec(),
            },
        }
    }

    pub fn dht_id(
        &self,
        network_id: &str,
        genesis_hash: &Hash256,
        pq_profile: Option<&Hash256>,
    ) -> DhtId {
        self.public_key()
            .dht_id(network_id, genesis_hash, pq_profile)
    }

    pub fn sign_discovery_payload(
        &self,
        network_id: &str,
        genesis_hash: &Hash256,
        pq_profile: Option<&Hash256>,
        payload: &[u8],
    ) -> Result<Vec<u8>, IdentityError> {
        let bound = bind_discovery_payload(network_id, genesis_hash, pq_profile, payload);
        match &self.secret {
            IdentitySecret::Secp256k1(sk) => {
                let sig: SecpSignature = sk.sign(&bound);
                let normalized = sig.normalize_s();
                Ok(normalized.to_bytes().to_vec())
            }
            IdentitySecret::MlDsa65(sk) => sk
                .try_sign(&bound, DISCOVERY_MLDSA_CONTEXT)
                .map(|sig| sig.to_vec())
                .map_err(|_| IdentityError::SigningFailed),
        }
    }

    pub fn load_or_create(
        path: &Path,
        default_algorithm: IdentityAlgorithm,
    ) -> Result<Self, IdentityError> {
        if path.exists() {
            Self::load(path)
        } else {
            let key = Self::generate(default_algorithm)?;
            key.save_new(path)?;
            Ok(key)
        }
    }

    pub fn rotate(&mut self, path: Option<&Path>) -> Result<(), IdentityError> {
        let next_seq = self.sequence.saturating_add(1);
        let replacement = Self::generate_with_sequence(self.algorithm(), next_seq)?;
        if let Some(path) = path {
            replacement.save_atomic(path)?;
        }
        *self = replacement;
        Ok(())
    }

    pub fn encode_envelope(&self) -> Zeroizing<Vec<u8>> {
        let mut body = Zeroizing::new(Vec::new());
        body.extend_from_slice(IDENTITY_FILE_MAGIC);
        body.push(self.algorithm() as u8);
        body.extend_from_slice(&self.sequence.to_le_bytes());
        match &self.secret {
            IdentitySecret::Secp256k1(sk) => {
                let raw = Zeroizing::new(sk.to_bytes());
                body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
                body.extend_from_slice(&raw);
            }
            IdentitySecret::MlDsa65(sk) => {
                let raw = Zeroizing::new(sk.clone().into_bytes());
                body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
                body.extend_from_slice(raw.as_slice());
            }
        }
        let checksum = double_sha256(&body);
        body.extend_from_slice(checksum.as_bytes());
        body
    }

    pub fn decode_envelope(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() < 8 + 1 + 8 + 4 + 32 || bytes.len() > MAX_IDENTITY_FILE_BYTES {
            return Err(IdentityError::MalformedEncoding);
        }
        if &bytes[..8] != IDENTITY_FILE_MAGIC {
            return Err(IdentityError::MalformedEncoding);
        }
        let payload_end = bytes.len() - 32;
        let checksum = double_sha256(&bytes[..payload_end]);
        if checksum.as_bytes() != &bytes[payload_end..] {
            return Err(IdentityError::ChecksumMismatch);
        }
        let algorithm = IdentityAlgorithm::from_id(bytes[8])?;
        let sequence = u64::from_le_bytes(
            bytes[9..17]
                .try_into()
                .map_err(|_| IdentityError::MalformedEncoding)?,
        );
        if sequence == 0 {
            return Err(IdentityError::MalformedEncoding);
        }
        let key_len = u32::from_le_bytes(
            bytes[17..21]
                .try_into()
                .map_err(|_| IdentityError::MalformedEncoding)?,
        ) as usize;
        if 21 + key_len != payload_end {
            return Err(IdentityError::MalformedEncoding);
        }
        let raw = &bytes[21..payload_end];
        let secret = match algorithm {
            IdentityAlgorithm::Secp256k1 => {
                if raw.len() != 32 {
                    return Err(IdentityError::MalformedEncoding);
                }
                let sk = SecpSigningKey::from_slice(raw)
                    .map_err(|_| IdentityError::MalformedEncoding)?;
                IdentitySecret::Secp256k1(sk)
            }
            IdentityAlgorithm::MlDsa65 => {
                let array: [u8; ml_dsa_65::SK_LEN] =
                    raw.try_into().map_err(|_| IdentityError::MalformedEncoding)?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(array)
                    .map_err(|_| IdentityError::MalformedEncoding)?;
                IdentitySecret::MlDsa65(sk)
            }
        };
        Ok(Self { secret, sequence })
    }

    pub fn save_new(&self, path: &Path) -> Result<(), IdentityError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let encoded = self.encode_envelope();
        let mut file = create_new_private(path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), IdentityError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let encoded = self.encode_envelope();
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        if tmp.exists() {
            let _ = fs::remove_file(&tmp);
        }
        {
            let mut file = create_new_private(&tmp)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
        }
        replace_file(&tmp, path)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        let file = fs::File::open(path)?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take((MAX_IDENTITY_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        Self::decode_envelope(&bytes)
    }
}

fn bind_discovery_payload(
    network_id: &str,
    genesis_hash: &Hash256,
    pq_profile: Option<&Hash256>,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DISCOVERY_SIGN_DOMAIN.len() + 128 + payload.len());
    out.extend_from_slice(DISCOVERY_SIGN_DOMAIN);
    out.extend_from_slice(&(network_id.len() as u32).to_le_bytes());
    out.extend_from_slice(network_id.as_bytes());
    out.extend_from_slice(genesis_hash.as_bytes());
    match pq_profile {
        Some(profile) => {
            out.push(1);
            out.extend_from_slice(profile.as_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Debug)]
pub enum IdentityError {
    Io(std::io::Error),
    UnsupportedAlgorithm(u8),
    InvalidPublicKey,
    InvalidSignature,
    VerificationFailed,
    SigningFailed,
    EntropyFailed,
    MalformedEncoding,
    ChecksumMismatch,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "networking identity I/O error: {e}"),
            Self::UnsupportedAlgorithm(id) => write!(f, "unsupported identity algorithm {id}"),
            Self::InvalidPublicKey => f.write_str("invalid networking public key"),
            Self::InvalidSignature => f.write_str("invalid discovery record signature encoding"),
            Self::VerificationFailed => f.write_str("discovery record signature verification failed"),
            Self::SigningFailed => f.write_str("discovery record signing failed"),
            Self::EntropyFailed => f.write_str("OS entropy failure generating networking identity"),
            Self::MalformedEncoding => f.write_str("malformed networking identity encoding"),
            Self::ChecksumMismatch => f.write_str("networking identity file checksum mismatch"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<std::io::Error> for IdentityError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NetworkParams;

    #[test]
    fn identity_persists_rotates_and_separates_networks() {
        let dir = std::env::temp_dir().join(format!(
            "gensye-atlas-identity-test-{}-{}",
            std::process::id(),
            crate::network::discovery::current_unix_seconds()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(NETWORK_IDENTITY_FILE);
        let mut id = NetworkIdentityKey::load_or_create(&path, IdentityAlgorithm::Secp256k1).unwrap();
        assert_eq!(id.sequence(), 1);
        let reloaded = NetworkIdentityKey::load(&path).unwrap();
        assert_eq!(id.public_key(), reloaded.public_key());

        let mainnet = NetworkParams::mainnet_candidate();
        let devnet = NetworkParams::devnet();
        let m_gen = crate::chain::deterministic_genesis(&mainnet).hash();
        let d_gen = crate::chain::deterministic_genesis(&devnet).hash();
        let m_prof = mainnet.post_quantum_consensus_profile();
        let d_prof = devnet.post_quantum_consensus_profile();

        let id_main = id.dht_id(mainnet.network_id, &m_gen, m_prof.as_ref());
        let id_dev = id.dht_id(devnet.network_id, &d_gen, d_prof.as_ref());
        assert_ne!(id_main, id_dev, "DHT IDs must be strictly network-isolated");

        let payload = b"dht-endpoint-record";
        let sig = id
            .sign_discovery_payload(mainnet.network_id, &m_gen, m_prof.as_ref(), payload)
            .unwrap();
        id.public_key()
            .verify_discovery_payload(mainnet.network_id, &m_gen, m_prof.as_ref(), payload, &sig)
            .unwrap();
        assert!(
            id.public_key()
                .verify_discovery_payload(devnet.network_id, &d_gen, d_prof.as_ref(), payload, &sig)
                .is_err(),
            "signature must fail under wrong network namespace"
        );

        let before = id.public_key();
        id.rotate(Some(&path)).unwrap();
        assert_eq!(id.sequence(), 2);
        assert_ne!(id.public_key(), before);
        assert_eq!(NetworkIdentityKey::load(&path).unwrap().sequence(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ml_dsa_network_identity_also_signs_and_verifies() {
        let id = NetworkIdentityKey::generate(IdentityAlgorithm::MlDsa65).unwrap();
        let mainnet = NetworkParams::mainnet_candidate();
        let genesis = crate::chain::deterministic_genesis(&mainnet).hash();
        let prof = mainnet.post_quantum_consensus_profile();
        let sig = id
            .sign_discovery_payload(mainnet.network_id, &genesis, prof.as_ref(), b"record")
            .unwrap();
        id.public_key()
            .verify_discovery_payload(mainnet.network_id, &genesis, prof.as_ref(), b"record", &sig)
            .unwrap();
        assert!(
            id.public_key()
                .verify_discovery_payload(mainnet.network_id, &genesis, prof.as_ref(), b"tamper", &sig)
                .is_err()
        );
    }
}
