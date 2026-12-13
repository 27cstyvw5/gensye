//! Non-consensus cryptographic agility and separately encrypted AEGIS keys.
//!
//! These IDs belong to the AEGIS file protocol. They do not extend the JANUS
//! transaction decoder or activate any new on-chain ownership condition.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use fips204::{
    ml_dsa_65,
    traits::{SerDes as MlSerDes, Signer as MlSigner, Verifier as MlVerifier},
};
use fips205::{
    slh_dsa_sha2_128s,
    traits::{SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier},
};
use sha2::{Digest, Sha256};
use std::{
    fmt, fs,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_KEY_FILE_BYTES: usize = 8192;
const KEY_MAGIC: &[u8; 8] = b"GAEGKEY1";
const PUBLIC_MAGIC: &[u8; 8] = b"GAEGPUB1";
const SIGNATURE_MAGIC: &[u8; 8] = b"GAEGSIG1";
const KEY_HEADER: usize = 8 + 2 + 16 + 24;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum SignatureSuite {
    MlDsa65 = 0x1001,
    SlhDsaSha2_128s = 0x1002,
}

impl SignatureSuite {
    pub fn from_id(id: u16) -> Result<Self, AegisCryptoError> {
        match id {
            0x1001 => Ok(Self::MlDsa65),
            0x1002 => Ok(Self::SlhDsaSha2_128s),
            _ => Err(err("unknown AEGIS suite")),
        }
    }
    pub fn parse(name: &str) -> Result<Self, AegisCryptoError> {
        match name {
            "ml-dsa-65" => Ok(Self::MlDsa65),
            "slh-dsa-sha2-128s" => Ok(Self::SlhDsaSha2_128s),
            _ => Err(err("unknown AEGIS suite")),
        }
    }
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::MlDsa65 => ml_dsa_65::PK_LEN,
            Self::SlhDsaSha2_128s => slh_dsa_sha2_128s::PK_LEN,
        }
    }
    pub const fn secret_key_bytes(self) -> usize {
        match self {
            Self::MlDsa65 => ml_dsa_65::SK_LEN,
            Self::SlhDsaSha2_128s => slh_dsa_sha2_128s::SK_LEN,
        }
    }
    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::MlDsa65 => ml_dsa_65::SIG_LEN,
            Self::SlhDsaSha2_128s => slh_dsa_sha2_128s::SIG_LEN,
        }
    }
    /// Deterministic software admission units, deliberately NOT consensus gas.
    /// SLH is charged separately; no claim that these units equate CPU latency.
    pub const fn verification_units(self) -> u64 {
        match self {
            Self::MlDsa65 => 1,
            Self::SlhDsaSha2_128s => 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SigningPurpose {
    Release = 1,
    OfflineAuthorization = 2,
}
impl SigningPurpose {
    fn from_id(id: u8) -> Result<Self, AegisCryptoError> {
        match id {
            1 => Ok(Self::Release),
            2 => Ok(Self::OfflineAuthorization),
            _ => Err(err("unknown signing purpose")),
        }
    }
    fn context(self) -> &'static [u8] {
        match self {
            Self::Release => b"GENSYE-AEGIS-RELEASE-V1",
            Self::OfflineAuthorization => b"GENSYE-AEGIS-OFFLINE-V1",
        }
    }
}

#[derive(Debug)]
pub struct AegisCryptoError(pub String);
impl fmt::Display for AegisCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for AegisCryptoError {}
impl From<std::io::Error> for AegisCryptoError {
    fn from(value: std::io::Error) -> Self {
        Self(value.to_string())
    }
}
fn err(message: &str) -> AegisCryptoError {
    AegisCryptoError(message.into())
}

/// No Debug/Clone/secret export. Provider private-key types zeroize on drop.
pub struct AegisSigningKey {
    inner: Key,
}
enum Key {
    Ml(ml_dsa_65::PrivateKey),
    Slh(slh_dsa_sha2_128s::PrivateKey),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AegisPublicKey {
    pub suite: SignatureSuite,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AegisSignature {
    pub suite: SignatureSuite,
    pub purpose: SigningPurpose,
    pub key_id: [u8; 32],
    bytes: Vec<u8>,
}

impl AegisSigningKey {
    pub(crate) fn from_ml_provider(key: ml_dsa_65::PrivateKey) -> Self { Self { inner: Key::Ml(key) } }
    pub(crate) fn into_ml_provider(self) -> Result<ml_dsa_65::PrivateKey, AegisCryptoError> {
        match self.inner { Key::Ml(key) => Ok(key), _ => Err(err("transport key requires ML-DSA-65")) }
    }

    pub fn generate(suite: SignatureSuite) -> Result<Self, AegisCryptoError> {
        let inner = match suite {
            SignatureSuite::MlDsa65 => Key::Ml(
                ml_dsa_65::try_keygen()
                    .map_err(|_| err("OS entropy failure"))?
                    .1,
            ),
            SignatureSuite::SlhDsaSha2_128s => Key::Slh(
                slh_dsa_sha2_128s::try_keygen()
                    .map_err(|_| err("OS entropy failure"))?
                    .1,
            ),
        };
        Ok(Self { inner })
    }
    pub fn public_key(&self) -> AegisPublicKey {
        match &self.inner {
            Key::Ml(key) => AegisPublicKey {
                suite: SignatureSuite::MlDsa65,
                bytes: key.get_public_key().into_bytes().to_vec(),
            },
            Key::Slh(key) => AegisPublicKey {
                suite: SignatureSuite::SlhDsaSha2_128s,
                bytes: key.get_public_key().into_bytes().to_vec(),
            },
        }
    }
    pub fn sign(
        &self,
        purpose: SigningPurpose,
        message: &[u8],
    ) -> Result<AegisSignature, AegisCryptoError> {
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(err("message exceeds AEGIS bound"));
        }
        let public = self.public_key();
        let bound = bound_message(public.suite, purpose, message);
        let bytes = match &self.inner {
            Key::Ml(key) => key
                .try_sign(&bound, purpose.context())
                .map_err(|_| err("ML-DSA signing failed"))?
                .to_vec(),
            Key::Slh(key) => key
                .try_sign(&bound, purpose.context(), true)
                .map_err(|_| err("SLH-DSA signing failed"))?
                .to_vec(),
        };
        Ok(AegisSignature {
            suite: public.suite,
            purpose,
            key_id: public.key_id(),
            bytes,
        })
    }
    /// Self-contained encrypted backup. Fixed Argon2id profile prevents attacker
    /// selected KDF resource amplification. Header is authenticated as AEAD AAD.
    pub fn encrypt(&self, password: &[u8]) -> Result<Vec<u8>, AegisCryptoError> {
        if password.len() < 12 {
            return Err(err("use a passphrase of at least 12 bytes"));
        }
        let public = self.public_key();
        let mut salt = [0; 16];
        let mut nonce = [0; 24];
        getrandom::fill(&mut salt).map_err(|_| err("OS entropy failure"))?;
        getrandom::fill(&mut nonce).map_err(|_| err("OS entropy failure"))?;
        let mut header = KEY_MAGIC.to_vec();
        header.extend_from_slice(&(public.suite as u16).to_be_bytes());
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce);
        let secret = match &self.inner {
            Key::Ml(key) => {
                let raw = Zeroizing::new(key.clone().into_bytes());
                Zeroizing::new(raw.as_slice().to_vec())
            }
            Key::Slh(key) => {
                let raw = Zeroizing::new(key.clone().into_bytes());
                Zeroizing::new(raw.as_slice().to_vec())
            }
        };
        let derived = derive(password, &salt)?;
        let ciphertext = XChaCha20Poly1305::new_from_slice(derived.as_ref())
            .map_err(|_| err("AEAD key error"))?
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &secret,
                    aad: &header,
                },
            )
            .map_err(|_| err("AEAD encryption failed"))?;
        header.extend_from_slice(&ciphertext);
        Ok(header)
    }
    pub fn decrypt(bytes: &[u8], password: &[u8]) -> Result<Self, AegisCryptoError> {
        if bytes.len() < KEY_HEADER + 16
            || bytes.len() > MAX_KEY_FILE_BYTES
            || &bytes[..8] != KEY_MAGIC
        {
            return Err(err("invalid encrypted AEGIS key file"));
        }
        let suite = SignatureSuite::from_id(u16::from_be_bytes([bytes[8], bytes[9]]))?;
        if bytes.len() != KEY_HEADER + suite.secret_key_bytes() + 16 {
            return Err(err("invalid encrypted key length"));
        }
        let derived = derive(password, &bytes[10..26])?;
        let plaintext = Zeroizing::new(
            XChaCha20Poly1305::new_from_slice(derived.as_ref())
                .map_err(|_| err("AEAD key error"))?
                .decrypt(
                    XNonce::from_slice(&bytes[26..50]),
                    Payload {
                        msg: &bytes[KEY_HEADER..],
                        aad: &bytes[..KEY_HEADER],
                    },
                )
                .map_err(|_| err("wrong password or damaged encrypted key"))?,
        );
        let inner = match suite {
            SignatureSuite::MlDsa65 => {
                let mut raw = Zeroizing::new([0; ml_dsa_65::SK_LEN]);
                raw.copy_from_slice(&plaintext);
                Key::Ml(
                    ml_dsa_65::PrivateKey::try_from_bytes(*raw)
                        .map_err(|_| err("invalid ML-DSA private key"))?,
                )
            }
            SignatureSuite::SlhDsaSha2_128s => {
                let mut raw = Zeroizing::new([0; slh_dsa_sha2_128s::SK_LEN]);
                raw.copy_from_slice(&plaintext);
                Key::Slh(
                    slh_dsa_sha2_128s::PrivateKey::try_from_bytes(*raw)
                        .map_err(|_| err("invalid SLH private key"))?,
                )
            }
        };
        Ok(Self { inner })
    }
    pub fn save_new(&self, path: &Path, password: &[u8]) -> Result<(), AegisCryptoError> {
        write_new_private(path, &self.encrypt(password)?)
    }
    pub fn load(path: &Path, password: &[u8]) -> Result<Self, AegisCryptoError> {
        Self::decrypt(&read_bounded(path, MAX_KEY_FILE_BYTES)?, password)
    }
}

fn derive(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, AegisCryptoError> {
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| err("invalid KDF profile"))?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| err("KDF failed"))?;
    Ok(key)
}

fn bound_message(suite: SignatureSuite, purpose: SigningPurpose, message: &[u8]) -> Vec<u8> {
    let mut bytes = b"GENSYE-AEGIS-SIGNED-MESSAGE-V1".to_vec();
    bytes.extend_from_slice(&(suite as u16).to_be_bytes());
    bytes.push(purpose as u8);
    bytes.extend_from_slice(&(message.len() as u64).to_be_bytes());
    bytes.extend_from_slice(message);
    bytes
}

impl AegisPublicKey {
    pub fn from_raw(suite: SignatureSuite, bytes: &[u8]) -> Result<Self, AegisCryptoError> {
        if bytes.len() != suite.public_key_bytes() {
            return Err(err("wrong public key length"));
        }
        match suite {
            SignatureSuite::MlDsa65 => {
                ml_dsa_65::PublicKey::try_from_bytes(
                    bytes.try_into().map_err(|_| err("public key length"))?,
                )
                .map_err(|_| err("malformed ML-DSA key"))?;
            }
            SignatureSuite::SlhDsaSha2_128s => {
                slh_dsa_sha2_128s::PublicKey::try_from_bytes(
                    bytes.try_into().map_err(|_| err("public key length"))?,
                )
                .map_err(|_| err("malformed SLH key"))?;
            }
        }
        Ok(Self {
            suite,
            bytes: bytes.to_vec(),
        })
    }
    pub fn raw_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn key_id(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"GENSYE-AEGIS-KEY-ID-V1");
        hash.update((self.suite as u16).to_be_bytes());
        hash.update(&self.bytes);
        hash.finalize().into()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = PUBLIC_MAGIC.to_vec();
        out.extend_from_slice(&(self.suite as u16).to_be_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, AegisCryptoError> {
        if bytes.len() < 10 || bytes.len() > 4096 || &bytes[..8] != PUBLIC_MAGIC {
            return Err(err("invalid public-key envelope"));
        }
        Self::from_raw(
            SignatureSuite::from_id(u16::from_be_bytes([bytes[8], bytes[9]]))?,
            &bytes[10..],
        )
    }
    pub fn verify(
        &self,
        purpose: SigningPurpose,
        message: &[u8],
        signature: &AegisSignature,
    ) -> Result<(), AegisCryptoError> {
        if message.len() > MAX_MESSAGE_BYTES
            || signature.suite != self.suite
            || signature.purpose != purpose
            || signature.key_id != self.key_id()
            || signature.bytes.len() != self.suite.signature_bytes()
        {
            return Err(err("signature purpose/suite/key/length mismatch"));
        }
        let bound = bound_message(self.suite, purpose, message);
        let valid = match self.suite {
            SignatureSuite::MlDsa65 => ml_dsa_65::PublicKey::try_from_bytes(
                self.bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| err("key length"))?,
            )
            .map_err(|_| err("invalid key"))?
            .verify(
                &bound,
                signature
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| err("signature length"))?,
                purpose.context(),
            ),
            SignatureSuite::SlhDsaSha2_128s => slh_dsa_sha2_128s::PublicKey::try_from_bytes(
                self.bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| err("key length"))?,
            )
            .map_err(|_| err("invalid key"))?
            .verify(
                &bound,
                signature
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| err("signature length"))?,
                purpose.context(),
            ),
        };
        if valid {
            Ok(())
        } else {
            Err(err("signature verification failed"))
        }
    }
}

impl AegisSignature {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = SIGNATURE_MAGIC.to_vec();
        out.extend_from_slice(&(self.suite as u16).to_be_bytes());
        out.push(self.purpose as u8);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.bytes);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, AegisCryptoError> {
        if bytes.len() < 43 || bytes.len() > 16384 || &bytes[..8] != SIGNATURE_MAGIC {
            return Err(err("invalid signature envelope"));
        }
        let suite = SignatureSuite::from_id(u16::from_be_bytes([bytes[8], bytes[9]]))?;
        if bytes.len() != 43 + suite.signature_bytes() {
            return Err(err("noncanonical signature length"));
        }
        Ok(Self {
            suite,
            purpose: SigningPurpose::from_id(bytes[10])?,
            key_id: bytes[11..43].try_into().map_err(|_| err("key id length"))?,
            bytes: bytes[43..].to_vec(),
        })
    }
}

pub fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>, AegisCryptoError> {
    let mut file = fs::File::open(path)?;
    if file.metadata()?.len() > maximum as u64 {
        return Err(err("file exceeds size bound"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(err("file exceeds size bound"));
    }
    Ok(bytes)
}

pub fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), AegisCryptoError> {
    let mut file = crate::platform_fs::create_new_private(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
