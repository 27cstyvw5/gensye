use core::fmt;

use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use zeroize::Zeroizing;

use crate::Hash256;

pub const COMPRESSED_PUBLIC_KEY_LENGTH: usize = 33;
pub const COMPACT_SIGNATURE_LENGTH: usize = 64;
pub type PublicKey = VerifyingKey;

/// A DEVNET key pair. Secret key bytes are intentionally never exposed by
/// formatting or normal CLI output.
#[derive(Clone)]
pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        loop {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            getrandom::fill(bytes.as_mut())
                .map_err(|error| CryptoError::Entropy(error.to_string()))?;
            if let Ok(signing_key) = SigningKey::from_slice(bytes.as_ref()) {
                return Ok(Self { signing_key });
            }
        }
    }

    /// Constructs a key from test or externally managed key material.
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let bytes = Zeroizing::new(bytes);
        SigningKey::from_slice(bytes.as_ref())
            .map(|signing_key| Self { signing_key })
            .map_err(|_| CryptoError::InvalidSecretKey)
    }

    pub(crate) fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes().into())
    }

    pub fn public_key(&self) -> PublicKey {
        *self.signing_key.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; COMPRESSED_PUBLIC_KEY_LENGTH] {
        compressed_public_key_bytes(&self.public_key())
    }

    pub fn sign_digest(
        &self,
        digest: Hash256,
    ) -> Result<[u8; COMPACT_SIGNATURE_LENGTH], CryptoError> {
        let signature: Signature = self
            .signing_key
            .sign_prehash(digest.as_bytes())
            .map_err(|_| CryptoError::SigningFailed)?;
        let signature = signature.normalize_s();
        Ok(signature.to_bytes().into())
    }
}

pub fn compressed_public_key_bytes(public_key: &PublicKey) -> [u8; COMPRESSED_PUBLIC_KEY_LENGTH] {
    public_key
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed secp256k1 public key has fixed length")
}

/// Test-only count of signature verification attempts. It lets the checkpoint
/// qualification harness prove directly that a checkpoint-backed restart skips
/// historical transaction signature checks instead of inferring it from time.
#[cfg(test)]
pub(crate) static SIGNATURE_VERIFICATIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

// A task-local observer lets an async test measure only its own verification
// path without mutating or serializing the process-global diagnostic count.
#[cfg(test)]
tokio::task_local! {
    static SIGNATURE_VERIFICATION_OBSERVER: std::sync::Arc<std::sync::atomic::AtomicU64>;
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct SignatureVerificationObservation {
    count: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(test)]
impl SignatureVerificationObservation {
    pub(crate) fn new() -> Self {
        Self {
            count: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub(crate) fn count(&self) -> u64 {
        self.count.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) async fn scope<F>(&self, future: F) -> F::Output
    where
        F: core::future::Future,
    {
        SIGNATURE_VERIFICATION_OBSERVER
            .scope(self.count.clone(), future)
            .await
    }
}

#[cfg(test)]
pub(crate) fn signature_verifications() -> u64 {
    SIGNATURE_VERIFICATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn reset_signature_verifications() {
    SIGNATURE_VERIFICATIONS.store(0, std::sync::atomic::Ordering::Relaxed);
}

pub fn verify_signature(
    public_key_bytes: &[u8],
    signature_bytes: &[u8],
    digest: Hash256,
) -> Result<(), CryptoError> {
    #[cfg(test)]
    {
        if SIGNATURE_VERIFICATION_OBSERVER
            .try_with(|count| count.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
            .is_err()
        {
            SIGNATURE_VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let public_key =
        PublicKey::from_sec1_bytes(public_key_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    if compressed_public_key_bytes(&public_key).as_slice() != public_key_bytes {
        return Err(CryptoError::UncompressedPublicKey);
    }
    let signature = Signature::from_slice(signature_bytes)
        .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
    if signature.normalize_s() != signature {
        return Err(CryptoError::HighSSignature);
    }
    public_key
        .verify_prehash(digest.as_bytes(), &signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CryptoError {
    Entropy(String),
    InvalidSecretKey,
    InvalidPublicKey,
    UncompressedPublicKey,
    SigningFailed,
    InvalidSignatureEncoding,
    HighSSignature,
    VerificationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy(error) => write!(f, "operating-system randomness failed: {error}"),
            Self::InvalidSecretKey => f.write_str("invalid secp256k1 private key"),
            Self::InvalidPublicKey => f.write_str("malformed secp256k1 public key"),
            Self::UncompressedPublicKey => f.write_str("public key is not compressed"),
            Self::SigningFailed => f.write_str("ECDSA signing failed"),
            Self::InvalidSignatureEncoding => f.write_str("malformed compact ECDSA signature"),
            Self::HighSSignature => f.write_str("high-S ECDSA signature rejected"),
            Self::VerificationFailed => f.write_str("ECDSA signature verification failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, NetworkParams};

    #[test]
    fn zero_private_key_is_rejected() {
        assert!(matches!(
            KeyPair::from_secret_bytes([0_u8; 32]),
            Err(CryptoError::InvalidSecretKey)
        ));
    }

    #[test]
    fn public_key_and_address_derivation_are_deterministic() {
        let mut scalar_one = [0_u8; 32];
        scalar_one[31] = 1;
        let key = KeyPair::from_secret_bytes(scalar_one).unwrap();
        let public_key = key.public_key_bytes();
        let first =
            Address::from_public_key(NetworkParams::devnet().address_prefix, &key.public_key());
        let second =
            Address::from_public_key(NetworkParams::devnet().address_prefix, &key.public_key());

        assert_eq!(
            hex_bytes(&public_key),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(first, second);
    }

    fn hex_bytes(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 15) as usize] as char);
        }
        out
    }
}
