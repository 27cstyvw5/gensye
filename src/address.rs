use core::fmt;

use crate::crypto::{PublicKey, compressed_public_key_bytes};
use ripemd::{Digest as RipemdDigest, Ripemd160};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::hash::double_sha256;

pub const PUBLIC_KEY_HASH_LENGTH: usize = 20;
const ADDRESS_PAYLOAD_LENGTH: usize = 1 + PUBLIC_KEY_HASH_LENGTH;
const ADDRESS_CHECKSUM_LENGTH: usize = 4;
const ADDRESS_DECODED_LENGTH: usize = ADDRESS_PAYLOAD_LENGTH + ADDRESS_CHECKSUM_LENGTH;

/// A HASH160 commitment to a compressed secp256k1 public key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PublicKeyHash([u8; PUBLIC_KEY_HASH_LENGTH]);

impl PublicKeyHash {
    pub const fn from_bytes(bytes: [u8; PUBLIC_KEY_HASH_LENGTH]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_HASH_LENGTH] {
        &self.0
    }

    pub fn from_public_key(public_key: &PublicKey) -> Self {
        Self::from_compressed_public_key(&compressed_public_key_bytes(public_key))
    }

    pub fn from_compressed_public_key(public_key: &[u8; 33]) -> Self {
        let sha256 = <Sha256 as Sha2Digest>::digest(public_key);
        Self(<Ripemd160 as RipemdDigest>::digest(sha256).into())
    }

    pub fn from_recipient_bytes(bytes: &[u8]) -> Result<Self, AddressError> {
        let hash: [u8; PUBLIC_KEY_HASH_LENGTH] = bytes
            .try_into()
            .map_err(|_| AddressError::InvalidPublicKeyHashLength(bytes.len()))?;
        Ok(Self(hash))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Address {
    version: u8,
    public_key_hash: PublicKeyHash,
}

impl Address {
    pub const fn new(version: u8, public_key_hash: PublicKeyHash) -> Self {
        Self {
            version,
            public_key_hash,
        }
    }

    pub fn from_public_key(version: u8, public_key: &PublicKey) -> Self {
        Self::new(version, PublicKeyHash::from_public_key(public_key))
    }

    pub const fn version(&self) -> u8 {
        self.version
    }

    pub const fn public_key_hash(&self) -> PublicKeyHash {
        self.public_key_hash
    }

    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(ADDRESS_DECODED_LENGTH);
        bytes.push(self.version);
        bytes.extend_from_slice(self.public_key_hash.as_bytes());
        let checksum = double_sha256(&bytes);
        bytes.extend_from_slice(&checksum.as_bytes()[..ADDRESS_CHECKSUM_LENGTH]);
        bs58::encode(bytes).into_string()
    }

    pub fn decode(encoded: &str, expected_version: u8) -> Result<Self, AddressError> {
        let bytes = bs58::decode(encoded)
            .into_vec()
            .map_err(|_| AddressError::InvalidBase58)?;
        if bytes.len() != ADDRESS_DECODED_LENGTH {
            return Err(AddressError::InvalidLength(bytes.len()));
        }
        let payload = &bytes[..ADDRESS_PAYLOAD_LENGTH];
        let actual_checksum = &bytes[ADDRESS_PAYLOAD_LENGTH..];
        let expected_checksum = double_sha256(payload);
        if actual_checksum != &expected_checksum.as_bytes()[..ADDRESS_CHECKSUM_LENGTH] {
            return Err(AddressError::InvalidChecksum);
        }
        if payload[0] != expected_version {
            return Err(AddressError::WrongNetwork {
                expected: expected_version,
                actual: payload[0],
            });
        }
        let hash = payload[1..]
            .try_into()
            .expect("address payload hash has fixed length");
        Ok(Self::new(payload[0], PublicKeyHash::from_bytes(hash)))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AddressError {
    InvalidBase58,
    InvalidLength(usize),
    InvalidChecksum,
    WrongNetwork { expected: u8, actual: u8 },
    InvalidPublicKeyHashLength(usize),
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBase58 => f.write_str("address contains invalid Base58 data"),
            Self::InvalidLength(length) => write!(f, "address decodes to invalid length {length}"),
            Self::InvalidChecksum => f.write_str("address checksum is invalid"),
            Self::WrongNetwork { expected, actual } => write!(
                f,
                "address network prefix {actual:#04x} does not match {expected:#04x}"
            ),
            Self::InvalidPublicKeyHashLength(length) => {
                write!(f, "public-key hash has invalid length {length}")
            }
        }
    }
}

impl std::error::Error for AddressError {}
