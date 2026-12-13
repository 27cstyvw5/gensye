//! Optional custody for the complete, closed authorization-suite catalogue.
//! Existing wallet files and backups retain their original formats.
use crate::group::{self, AuthorizationPreference, SigningKeys};
use crate::post_quantum::*;
use crate::{
    Amount, Hash256, KeyPair, NetworkParams, Payment, PqKeyPair, PublicKeyHash, SlhKeyPair,
};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAGIC: &[u8; 8] = b"GSWSU001";
pub const MAX_BACKUP_BYTES: usize = 8192;

pub struct SuiteWallet {
    network: String,
    magic: [u8; 4],
    prefix: u8,
    suite: u8,
    ml: Option<PqKeyPair>,
    slh: Option<SlhKeyPair>,
    classical: Option<KeyPair>,
}
impl SuiteWallet {
    pub fn generate(suite: &str, params: &NetworkParams) -> Result<Self> {
        let id = SUPPORTED_AUTHORIZATION_SUITES_V1
            .iter()
            .find(|s| s.name == suite)
            .filter(|s| s.identifier != 1)
            .ok_or("unsupported ownership suite")?
            .identifier;
        Ok(Self {
            network: params.network_id.into(),
            magic: params.magic,
            prefix: params.address_prefix,
            suite: id,
            ml: if matches!(id, 2 | 3 | 6) {
                Some(PqKeyPair::generate()?)
            } else {
                None
            },
            slh: if matches!(id, 4 | 5 | 6) {
                Some(SlhKeyPair::generate()?)
            } else {
                None
            },
            classical: if matches!(id, 3 | 5) {
                Some(KeyPair::generate()?)
            } else {
                None
            },
        })
    }
    pub fn condition(&self) -> PqOutputCondition {
        match self.suite {
            2 => PqOutputCondition::pq_only(self.ml.as_ref().expect("ML key")),
            3 => PqOutputCondition::Hybrid {
                algorithm: PqAlgorithm::MlDsa65,
                public_key_commitment: self.ml.as_ref().expect("ML key").public_key_commitment(),
                classical_public_key_hash: *PublicKeyHash::from_compressed_public_key(
                    &self
                        .classical
                        .as_ref()
                        .expect("ECDSA key")
                        .public_key_bytes(),
                )
                .as_bytes(),
            },
            4 => PqOutputCondition::slh_only(self.slh.as_ref().expect("SLH key")),
            5 => PqOutputCondition::slh_hybrid(
                self.slh.as_ref().expect("SLH key"),
                *PublicKeyHash::from_compressed_public_key(
                    &self
                        .classical
                        .as_ref()
                        .expect("ECDSA key")
                        .public_key_bytes(),
                )
                .as_bytes(),
            ),
            6 => PqOutputCondition::MlDsaAndSlh {
                ml_commitment: self.ml.as_ref().expect("ML key").public_key_commitment(),
                slh_commitment: self.slh.as_ref().expect("SLH key").public_key_commitment(),
            },
            _ => unreachable!("closed suite"),
        }
    }
    pub fn address(&self) -> SuiteAddress {
        SuiteAddress {
            network_prefix: self.prefix,
            condition: self.condition(),
        }
    }
    pub fn sign_payment(
        &self,
        payment: &mut Payment,
        destination: &SuiteAddress,
        amount: Amount,
        max_fee: Amount,
        params: &NetworkParams,
    ) -> Result<Amount> {
        self.sign_payment_with_preference(
            payment, destination, amount, max_fee, params, AuthorizationPreference::Automatic,
        )
    }

    pub fn sign_payment_with_preference(
        &self,
        payment: &mut Payment,
        destination: &SuiteAddress,
        amount: Amount,
        max_fee: Amount,
        params: &NetworkParams,
        preference: AuthorizationPreference,
    ) -> Result<Amount> {
        let fee = payment.validate(params)?;
        if !self.matches_params(params)
            || destination.network_prefix != params.address_prefix
            || payment.transaction.outputs[0].recipient != destination.condition.recipient()
            || payment.transaction.outputs[0].value != amount
            || fee > max_fee
            || payment
                .transaction
                .inputs
                .iter()
                .any(|i| !i.unlocking_data.is_empty())
            || payment
                .references
                .iter()
                .any(|e| e.output.recipient != self.condition().recipient())
        {
            return Err(
                "payment does not match approved network, recipient, amount, fee or ownership"
                    .into(),
            );
        }
        let previous: Vec<_> = payment.references.iter().map(|e| &e.output).collect();
        let mut candidate = payment.clone();
        if preference == AuthorizationPreference::Automatic
            && params.group_active_at(payment.spend_height)
            && previous.len() > 1
        {
            // One exact owner is checked above. Every suite saves one whole
            // key/signature bundle per additional input, which exceeds the
            // descriptor bytes and per-input surcharge.
            let keys = vec![self.group_signing_keys(); previous.len()];
            group::sign(&mut candidate.transaction, &previous, &keys, payment.spend_height, params)?;
        } else {
            payment.validate_ordinary(params)?;
            let mut digests = payment.transaction.signing_digests(&previous, params.magic);
            for i in 0..candidate.transaction.inputs.len() {
                let digest = digests.digest(i)?;
                candidate.transaction.inputs[i].unlocking_data =
                    self.sign_input(params.magic, i, digest)?;
            }
        }
        candidate.verify_signed(params)?;
        payment.transaction = candidate.transaction;
        Ok(fee)
    }
    fn group_signing_keys(&self) -> SigningKeys<'_> {
        match (self.suite, &self.classical, &self.ml, &self.slh) {
            (2, None, Some(ml), None) => SigningKeys::MlDsa65(ml),
            (3, Some(ec), Some(ml), None) => SigningKeys::EcdsaAndMlDsa65(ec, ml),
            (4, None, None, Some(slh)) => SigningKeys::SlhDsa(slh),
            (5, Some(ec), None, Some(slh)) => SigningKeys::EcdsaAndSlhDsa(ec, slh),
            (6, None, Some(ml), Some(slh)) => SigningKeys::MlDsaAndSlhDsa(ml, slh),
            _ => unreachable!("closed suite"),
        }
    }

    pub(crate) fn matches_params(&self, params: &NetworkParams) -> bool {
        self.network == params.network_id
            && self.magic == params.magic
            && self.prefix == params.address_prefix
    }

    pub(crate) fn sign_input(&self, magic: [u8; 4], i: usize, digest: Hash256) -> Result<Vec<u8>> {
        let ml = self
            .ml
            .as_ref()
            .map(|key| -> Result<_> {
                Ok(PqUnlockingData {
                    algorithm: PqAlgorithm::MlDsa65,
                    public_key: key.public_key_bytes(),
                    signature: key.sign_transaction_digest(magic, i, digest)?,
                })
            })
            .transpose()?;
        let slh = self
            .slh
            .as_ref()
            .map(|key| -> Result<_> {
                Ok(SlhUnlockingData {
                    algorithm: PqAlgorithm::SlhDsaSha2_128s,
                    public_key: key.public_key_bytes(),
                    signature: key.sign_transaction_digest(magic, i, digest)?,
                })
            })
            .transpose()?;
        Ok(match self.suite {
            2 => ml.expect("ML").encode(),
            3 => {
                let key = self.classical.as_ref().expect("ECDSA");
                let ml = ml.expect("ML");
                HybridUnlockingData {
                    algorithm: ml.algorithm,
                    classical_public_key: key.public_key_bytes(),
                    classical_signature: key.sign_digest(digest)?,
                    pq_public_key: ml.public_key,
                    pq_signature: ml.signature,
                }
                .encode()
            }
            4 => slh.expect("SLH").encode(),
            5 => {
                let key = self.classical.as_ref().expect("ECDSA");
                let slh = slh.expect("SLH");
                SlhHybridUnlockingData {
                    algorithm: slh.algorithm,
                    classical_public_key: key.public_key_bytes(),
                    classical_signature: key.sign_digest(digest)?,
                    pq_public_key: slh.public_key,
                    pq_signature: slh.signature,
                }
                .encode()
            }
            6 => MixedUnlockingData {
                ml: ml.expect("ML"),
                slh: slh.expect("SLH"),
            }
            .encode(),
            _ => unreachable!("closed suite"),
        })
    }

    pub fn encrypt(&self, password: &[u8]) -> Result<Vec<u8>> {
        if password.len() < 12 {
            return Err("use a passphrase of at least 12 bytes".into());
        }
        let network_len = u16::try_from(self.network.len()).map_err(|_| "wallet network length")?;
        let key_bytes = usize::from(self.ml.is_some()) * ML_DSA_65_PRIVATE_KEY_LENGTH
            + usize::from(self.slh.is_some()) * SLH_DSA_SHA2_128S_PRIVATE_KEY_LENGTH
            + usize::from(self.classical.is_some()) * 32;
        // Avoid reallocating the plaintext buffer once private keys enter it.
        let mut secret = Zeroizing::new(Vec::with_capacity(8 + usize::from(network_len) + key_bytes));
        secret.extend_from_slice(&network_len.to_be_bytes());
        secret.extend_from_slice(self.network.as_bytes());
        secret.extend_from_slice(&self.magic);
        secret.extend_from_slice(&[self.prefix, self.suite]);
        if let Some(key) = &self.ml {
            secret.extend_from_slice(key.secret_key_bytes().as_slice());
        }
        if let Some(key) = &self.slh {
            secret.extend_from_slice(key.secret_key_bytes().as_slice());
        }
        if let Some(key) = &self.classical {
            secret.extend_from_slice(key.secret_bytes().as_slice());
        }
        let mut salt = [0; 16];
        let mut nonce = [0; 24];
        getrandom::fill(&mut salt)?;
        getrandom::fill(&mut nonce)?;
        let mut header = MAGIC.to_vec();
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce);
        let key = derive(password, &salt)?;
        #[allow(deprecated)]
        let encrypted = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| "AEAD key")?
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &secret,
                    aad: &header,
                },
            )
            .map_err(|_| "wallet encryption failed")?;
        header.extend_from_slice(&encrypted);
        Ok(header)
    }
    pub fn decrypt(bytes: &[u8], password: &[u8], params: &NetworkParams) -> Result<Self> {
        if bytes.len() < 64 || bytes.len() > MAX_BACKUP_BYTES || &bytes[..8] != MAGIC {
            return Err("invalid suite wallet envelope".into());
        }
        let key = derive(password, &bytes[8..24])?;
        #[allow(deprecated)]
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new_from_slice(key.as_ref())
                .map_err(|_| "AEAD key")?
                .decrypt(
                    XNonce::from_slice(&bytes[24..48]),
                    Payload {
                        msg: &bytes[48..],
                        aad: &bytes[..48],
                    },
                )
                .map_err(|_| "wrong password or damaged wallet")?,
        );
        let mut at = 0;
        fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8]> {
            let end = at.checked_add(n).ok_or("wallet length overflow")?;
            let part = bytes.get(*at..end).ok_or("truncated wallet")?;
            *at = end;
            Ok(part)
        }
        let n = u16::from_be_bytes(take(&plain, &mut at, 2)?.try_into()?) as usize;
        if take(&plain, &mut at, n)? != params.network_id.as_bytes()
            || take(&plain, &mut at, 4)? != params.magic
        {
            return Err("wrong wallet network".into());
        }
        let prefix = take(&plain, &mut at, 1)?[0];
        let suite = take(&plain, &mut at, 1)?[0];
        if prefix != params.address_prefix || !(2..=6).contains(&suite) {
            return Err("invalid wallet suite or network".into());
        }
        let ml = if matches!(suite, 2 | 3 | 6) {
            Some(PqKeyPair::from_secret_bytes(
                take(&plain, &mut at, ML_DSA_65_PRIVATE_KEY_LENGTH)?.try_into()?,
            )?)
        } else {
            None
        };
        let slh = if matches!(suite, 4 | 5 | 6) {
            Some(SlhKeyPair::from_secret_bytes(
                take(&plain, &mut at, SLH_DSA_SHA2_128S_PRIVATE_KEY_LENGTH)?.try_into()?,
            )?)
        } else {
            None
        };
        let classical = if matches!(suite, 3 | 5) {
            Some(KeyPair::from_secret_bytes(
                take(&plain, &mut at, 32)?.try_into()?,
            )?)
        } else {
            None
        };
        if at != plain.len() {
            return Err("noncanonical wallet payload".into());
        }
        Ok(Self {
            network: params.network_id.into(),
            magic: params.magic,
            prefix,
            suite,
            ml,
            slh,
            classical,
        })
    }
}
fn derive(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65536, 4, 1, Some(32)).map_err(|_| "KDF parameters")?,
    )
    .hash_password_into(password, salt, &mut *key)
    .map_err(|_| "KDF failure")?;
    Ok(key)
}
