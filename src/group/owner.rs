use crate::{
    Hash256, KeyPair, PqAlgorithm, PqKeyPair, PublicKeyHash, SlhKeyPair,
    crypto::{COMPACT_SIGNATURE_LENGTH, COMPRESSED_PUBLIC_KEY_LENGTH},
    post_quantum::{
        AuthorizationSuite, ML_DSA_65_PUBLIC_KEY_LENGTH, ML_DSA_65_SIGNATURE_LENGTH,
        PQ_PUBLIC_KEY_COMMITMENT_LENGTH, PqOutputCondition, SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH,
        SLH_DSA_SHA2_128S_SIGNATURE_LENGTH, SUPPORTED_AUTHORIZATION_SUITES_V1,
        public_key_commitment, verify_group_signature,
    },
    verify_signature,
};

use super::{Error, Result};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Suite {
    MlDsa65 = 2,
    EcdsaAndMlDsa65 = 3,
    SlhDsa = 4,
    EcdsaAndSlhDsa = 5,
    MlDsaAndSlhDsa = 6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Component {
    Ecdsa,
    MlDsa65,
    SlhDsa,
}

impl Component {
    pub const fn key_bytes(self) -> usize {
        match self {
            Self::Ecdsa => COMPRESSED_PUBLIC_KEY_LENGTH,
            Self::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LENGTH,
            Self::SlhDsa => SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH,
        }
    }

    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::Ecdsa => COMPACT_SIGNATURE_LENGTH,
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_LENGTH,
            Self::SlhDsa => SLH_DSA_SHA2_128S_SIGNATURE_LENGTH,
        }
    }
}

impl Suite {
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            2 => Ok(Self::MlDsa65),
            3 => Ok(Self::EcdsaAndMlDsa65),
            4 => Ok(Self::SlhDsa),
            5 => Ok(Self::EcdsaAndSlhDsa),
            6 => Ok(Self::MlDsaAndSlhDsa),
            _ => Err(Error::UnsupportedSuite(id)),
        }
    }

    pub const fn native(self) -> AuthorizationSuite {
        SUPPORTED_AUTHORIZATION_SUITES_V1[self as usize - 1]
    }

    pub const fn components(self) -> &'static [Component] {
        use Component::*;
        match self {
            Self::MlDsa65 => &[MlDsa65],
            Self::EcdsaAndMlDsa65 => &[Ecdsa, MlDsa65],
            Self::SlhDsa => &[SlhDsa],
            Self::EcdsaAndSlhDsa => &[Ecdsa, SlhDsa],
            Self::MlDsaAndSlhDsa => &[MlDsa65, SlhDsa],
        }
    }

    pub fn key_bytes(self) -> usize {
        self.components()
            .iter()
            .map(|component| component.key_bytes())
            .sum()
    }

    pub fn signature_bytes(self) -> usize {
        self.components()
            .iter()
            .map(|component| component.signature_bytes())
            .sum()
    }
}

/// Exact full constituent keys in suite order. A candidate key is checked by
/// native commitment derivation and by provider import during verification.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PublicKeys {
    suite: Suite,
    bytes: Vec<u8>,
}

impl PublicKeys {
    pub fn from_bytes(suite: Suite, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != suite.key_bytes() {
            return Err(Error::Malformed);
        }
        let mut owned = super::reserve(bytes.len())?;
        owned.extend_from_slice(bytes);
        Ok(Self {
            suite,
            bytes: owned,
        })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn ownership_condition(&self) -> PqOutputCondition {
        let ml = PqAlgorithm::MlDsa65;
        let slh = PqAlgorithm::SlhDsaSha2_128s;
        let commitment = |algorithm, bytes| -> [u8; PQ_PUBLIC_KEY_COMMITMENT_LENGTH] {
            public_key_commitment(algorithm, bytes)
        };
        let single = |algorithm| PqOutputCondition::PqOnly {
            algorithm,
            public_key_commitment: commitment(algorithm, &self.bytes),
        };
        match self.suite {
            Suite::MlDsa65 => single(ml),
            Suite::SlhDsa => single(slh),
            Suite::EcdsaAndMlDsa65 | Suite::EcdsaAndSlhDsa => {
                let algorithm = self.suite.native().pq_algorithm.expect("PQ hybrid suite");
                let (classical, pq) = self
                    .bytes
                    .split_first_chunk::<COMPRESSED_PUBLIC_KEY_LENGTH>()
                    .expect("suite key width checked");
                PqOutputCondition::Hybrid {
                    algorithm,
                    public_key_commitment: commitment(algorithm, pq),
                    classical_public_key_hash: *PublicKeyHash::from_compressed_public_key(
                        classical,
                    )
                    .as_bytes(),
                }
            }
            Suite::MlDsaAndSlhDsa => {
                let (ml_key, slh_key) = self.bytes.split_at(ML_DSA_65_PUBLIC_KEY_LENGTH);
                PqOutputCondition::MlDsaAndSlh {
                    ml_commitment: commitment(ml, ml_key),
                    slh_commitment: commitment(slh, slh_key),
                }
            }
        }
    }

    pub(crate) fn verify(
        &self,
        mut signatures: &[u8],
        digest: Hash256,
        group: usize,
    ) -> Result<()> {
        if signatures.len() != self.suite.signature_bytes() {
            return Err(Error::Malformed);
        }
        let mut keys = self.bytes.as_slice();
        for &component in self.suite.components() {
            let (key, remaining_keys) = keys.split_at(component.key_bytes());
            let (signature, remaining_signatures) =
                signatures.split_at(component.signature_bytes());
            let valid = match component {
                Component::Ecdsa => verify_signature(key, signature, digest).is_ok(),
                Component::MlDsa65 => {
                    verify_group_signature(PqAlgorithm::MlDsa65, key, signature, digest).is_ok()
                }
                Component::SlhDsa => {
                    verify_group_signature(PqAlgorithm::SlhDsaSha2_128s, key, signature, digest)
                        .is_ok()
                }
            };
            if !valid {
                return Err(Error::InvalidSignature { group, component });
            }
            keys = remaining_keys;
            signatures = remaining_signatures;
        }
        Ok(())
    }
}

/// The caller supplies explicit authority for every constituent of a group.
#[derive(Clone, Copy)]
pub enum SigningKeys<'a> {
    MlDsa65(&'a PqKeyPair),
    EcdsaAndMlDsa65(&'a KeyPair, &'a PqKeyPair),
    SlhDsa(&'a SlhKeyPair),
    EcdsaAndSlhDsa(&'a KeyPair, &'a SlhKeyPair),
    MlDsaAndSlhDsa(&'a PqKeyPair, &'a SlhKeyPair),
}

impl SigningKeys<'_> {
    pub fn public_keys(&self) -> Result<PublicKeys> {
        let mut bytes = super::reserve(self.suite().key_bytes())?;
        match self {
            Self::MlDsa65(ml) => bytes.extend_from_slice(&ml.public_key_bytes()),
            Self::SlhDsa(slh) => bytes.extend_from_slice(&slh.public_key_bytes()),
            Self::EcdsaAndMlDsa65(ecdsa, ml) => {
                bytes.extend_from_slice(&ecdsa.public_key_bytes());
                bytes.extend_from_slice(&ml.public_key_bytes());
            }
            Self::EcdsaAndSlhDsa(ecdsa, slh) => {
                bytes.extend_from_slice(&ecdsa.public_key_bytes());
                bytes.extend_from_slice(&slh.public_key_bytes());
            }
            Self::MlDsaAndSlhDsa(ml, slh) => {
                bytes.extend_from_slice(&ml.public_key_bytes());
                bytes.extend_from_slice(&slh.public_key_bytes());
            }
        }
        Ok(PublicKeys {
            suite: self.suite(),
            bytes,
        })
    }

    fn suite(&self) -> Suite {
        match self {
            Self::MlDsa65(_) => Suite::MlDsa65,
            Self::EcdsaAndMlDsa65(_, _) => Suite::EcdsaAndMlDsa65,
            Self::SlhDsa(_) => Suite::SlhDsa,
            Self::EcdsaAndSlhDsa(_, _) => Suite::EcdsaAndSlhDsa,
            Self::MlDsaAndSlhDsa(_, _) => Suite::MlDsaAndSlhDsa,
        }
    }

    pub(super) fn sign(&self, digest: Hash256) -> Result<Vec<u8>> {
        let mut bundle = super::reserve(self.suite().signature_bytes())?;
        let ecdsa = |key: &KeyPair| key.sign_digest(digest).map_err(|_| Error::ProviderSigning);
        let ml = |key: &PqKeyPair| {
            key.sign_group_digest(digest)
                .map_err(|_| Error::ProviderSigning)
        };
        let slh = |key: &SlhKeyPair| {
            key.sign_group_digest(digest)
                .map_err(|_| Error::ProviderSigning)
        };
        match self {
            Self::MlDsa65(key) => bundle.extend_from_slice(&ml(key)?),
            Self::SlhDsa(key) => bundle.extend_from_slice(&slh(key)?),
            Self::EcdsaAndMlDsa65(classical, key) => {
                bundle.extend_from_slice(&ecdsa(classical)?);
                bundle.extend_from_slice(&ml(key)?);
            }
            Self::EcdsaAndSlhDsa(classical, key) => {
                bundle.extend_from_slice(&ecdsa(classical)?);
                bundle.extend_from_slice(&slh(key)?);
            }
            Self::MlDsaAndSlhDsa(first, second) => {
                bundle.extend_from_slice(&ml(first)?);
                bundle.extend_from_slice(&slh(second)?);
            }
        }
        Ok(bundle)
    }
}
