//! FIPS 203 ephemeral transport keys. These are never ownership/signing keys.
//! The KEM alone does not authenticate a peer; use the TLS tunnel for sessions.
use fips203::{
    ml_kem_768 as k768, ml_kem_1024 as k1024,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use zeroize::Zeroizing;

const PREFIX: &[u8; 8] = b"GSKEM001";
pub type KemResult<T> = Result<T, &'static str>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum KemSuite {
    MlKem768 = 0x0201,
    MlKem1024 = 0x0202,
}
impl KemSuite {
    pub fn public_key_bytes(self) -> usize {
        match self {
            Self::MlKem768 => k768::EK_LEN,
            Self::MlKem1024 => k1024::EK_LEN,
        }
    }
    pub fn ciphertext_bytes(self) -> usize {
        match self {
            Self::MlKem768 => k768::CT_LEN,
            Self::MlKem1024 => k1024::CT_LEN,
        }
    }
    pub fn from_id(id: u16) -> KemResult<Self> {
        match id {
            0x0201 => Ok(Self::MlKem768),
            0x0202 => Ok(Self::MlKem1024),
            _ => Err("unknown ML-KEM algorithm"),
        }
    }
}

/// Private provider objects zeroize on drop. Deliberately no Debug, Clone,
/// serialization or disk export: generate a fresh pair for each establishment.
pub struct KemKeyPair(KeyMaterial);
enum KeyMaterial {
    MlKem768(k768::DecapsKey, Vec<u8>),
    MlKem1024(k1024::DecapsKey, Vec<u8>),
}
impl KemKeyPair {
    pub fn generate(suite: KemSuite) -> KemResult<Self> {
        Ok(Self(match suite {
            KemSuite::MlKem768 => {
                let (ek, dk) = k768::KG::try_keygen()?;
                KeyMaterial::MlKem768(dk, ek.into_bytes().to_vec())
            }
            KemSuite::MlKem1024 => {
                let (ek, dk) = k1024::KG::try_keygen()?;
                KeyMaterial::MlKem1024(dk, ek.into_bytes().to_vec())
            }
        }))
    }
    pub fn suite(&self) -> KemSuite {
        match &self.0 {
            KeyMaterial::MlKem768(..) => KemSuite::MlKem768,
            KeyMaterial::MlKem1024(..) => KemSuite::MlKem1024,
        }
    }
    pub fn public_message(&self) -> Vec<u8> {
        let bytes = match &self.0 {
            KeyMaterial::MlKem768(_, b) | KeyMaterial::MlKem1024(_, b) => b,
        };
        encode(self.suite(), 1, bytes)
    }
    /// Full-size corrupt ciphertexts deliberately produce an implicit-rejection
    /// secret per FIPS 203. Authentication/key confirmation belongs to TLS.
    pub fn decapsulate(&self, message: &[u8]) -> KemResult<Zeroizing<[u8; 32]>> {
        let (suite, bytes) = decode(message, 2)?;
        if suite != self.suite() {
            return Err("ML-KEM suite mismatch");
        }
        let secret = match &self.0 {
            KeyMaterial::MlKem768(dk, _) => dk.try_decaps(&k768::CipherText::try_from_bytes(
                bytes.try_into().map_err(|_| "ciphertext length")?,
            )?)?,
            KeyMaterial::MlKem1024(dk, _) => dk.try_decaps(&k1024::CipherText::try_from_bytes(
                bytes.try_into().map_err(|_| "ciphertext length")?,
            )?)?,
        };
        Ok(Zeroizing::new(secret.into_bytes()))
    }
}

pub fn encapsulate(public_message: &[u8]) -> KemResult<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let (suite, bytes) = decode(public_message, 1)?;
    let (secret, ciphertext) = match suite {
        KemSuite::MlKem768 => {
            let key = k768::EncapsKey::try_from_bytes(
                bytes.try_into().map_err(|_| "public key length")?,
            )?;
            let (s, c) = key.try_encaps()?;
            (s, c.into_bytes().to_vec())
        }
        KemSuite::MlKem1024 => {
            let key = k1024::EncapsKey::try_from_bytes(
                bytes.try_into().map_err(|_| "public key length")?,
            )?;
            let (s, c) = key.try_encaps()?;
            (s, c.into_bytes().to_vec())
        }
    };
    Ok((
        encode(suite, 2, &ciphertext),
        Zeroizing::new(secret.into_bytes()),
    ))
}

/// HKDF-SHA256 with length-delimited network/purpose and transcript salt. This
/// helper is for standalone interoperability; TLS uses its standardized hybrid
/// TLS 1.3 key schedule, not this function and not custom record protection.
pub fn derive_context_key(
    secret: &[u8; 32],
    suite: KemSuite,
    network: &[u8],
    purpose: &[u8],
    transcript_hash: &[u8; 32],
) -> KemResult<Zeroizing<[u8; 32]>> {
    if network.is_empty() || network.len() > 256 || purpose.is_empty() || purpose.len() > 256 {
        return Err("invalid ML-KEM context length");
    }
    let mut info = b"gensye/aegis/mlkem/context/v1".to_vec();
    info.extend_from_slice(&(suite as u16).to_be_bytes());
    for field in [network, purpose] {
        info.extend_from_slice(&(field.len() as u16).to_be_bytes());
        info.extend_from_slice(field);
    }
    let mut out = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(transcript_hash), secret)
        .expand(&info, &mut *out)
        .map_err(|_| "HKDF expansion failed")?;
    Ok(out)
}

fn encode(suite: KemSuite, kind: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(&(suite as u16).to_be_bytes());
    out.push(kind);
    out.extend_from_slice(bytes);
    out
}
fn decode(message: &[u8], kind: u8) -> KemResult<(KemSuite, &[u8])> {
    if message.len() < 11 || &message[..8] != PREFIX || message[10] != kind {
        return Err("invalid ML-KEM message version or kind");
    }
    let suite = KemSuite::from_id(u16::from_be_bytes([message[8], message[9]]))?;
    let expected = if kind == 1 {
        suite.public_key_bytes()
    } else {
        suite.ciphertext_bytes()
    };
    if message.len() != 11 + expected {
        return Err("invalid ML-KEM message length");
    }
    Ok((suite, &message[11..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "bounded explicit benchmark; run with --ignored --nocapture"]
    fn kem_operation_measurements() {
        use std::time::Instant;
        for suite in [KemSuite::MlKem768, KemSuite::MlKem1024] {
            let mut gen_ns = 0u128;
            let mut enc_ns = 0u128;
            let mut dec_ns = 0u128;
            for _ in 0..20 {
                let t = Instant::now();
                let pair = KemKeyPair::generate(suite).unwrap();
                gen_ns += t.elapsed().as_nanos();
                let t = Instant::now();
                let (ct, a) = encapsulate(&pair.public_message()).unwrap();
                enc_ns += t.elapsed().as_nanos();
                let t = Instant::now();
                let b = pair.decapsulate(&ct).unwrap();
                dec_ns += t.elapsed().as_nanos();
                assert_eq!(*a, *b);
            }
            println!(
                "suite={suite:?} samples=20 mean_keygen_us={} mean_encaps_us={} mean_decaps_us={} ek_bytes={} ct_bytes={} secret_bytes=32 envelope_bytes=11",
                gen_ns / 20000,
                enc_ns / 20000,
                dec_ns / 20000,
                suite.public_key_bytes(),
                suite.ciphertext_bytes()
            );
        }
    }
    #[test]
    fn nist_acvp_keygen_known_answers() {
        // Full NIST ACVP expected ek/dk, not outputs generated by this test.
        for (suite, fixture) in [
            (
                KemSuite::MlKem768,
                include_str!("../test-vectors/aegis/ml-kem-768-keygen.txt"),
            ),
            (
                KemSuite::MlKem1024,
                include_str!("../test-vectors/aegis/ml-kem-1024-keygen.txt"),
            ),
        ] {
            let f: Vec<_> = fixture
                .lines()
                .map(|s| crate::rpc::hex_decode(s).unwrap())
                .collect();
            let d = f[0].as_slice().try_into().unwrap();
            let z = f[1].as_slice().try_into().unwrap();
            match suite {
                KemSuite::MlKem768 => {
                    let (ek, dk) = k768::KG::keygen_from_seed(d, z);
                    assert_eq!(ek.into_bytes().as_slice(), f[2]);
                    let raw = Zeroizing::new(dk.into_bytes());
                    assert_eq!(raw.as_slice(), f[3]);
                }
                KemSuite::MlKem1024 => {
                    let (ek, dk) = k1024::KG::keygen_from_seed(d, z);
                    assert_eq!(ek.into_bytes().as_slice(), f[2]);
                    let raw = Zeroizing::new(dk.into_bytes());
                    assert_eq!(raw.as_slice(), f[3]);
                }
            }
        }
    }
    #[test]
    fn both_suites_roundtrip_and_context_separation() {
        for suite in [KemSuite::MlKem768, KemSuite::MlKem1024] {
            let pair = KemKeyPair::generate(suite).unwrap();
            let (ct, a) = encapsulate(&pair.public_message()).unwrap();
            let b = pair.decapsulate(&ct).unwrap();
            assert_eq!(*a, *b);
            let x = derive_context_key(&a, suite, b"janus", b"transport", &[0; 32]).unwrap();
            let y = derive_context_key(&b, suite, b"janus", b"transport", &[0; 32]).unwrap();
            assert_eq!(*x, *y);
            assert_ne!(
                *x,
                *derive_context_key(&b, suite, b"other", b"transport", &[0; 32]).unwrap()
            );
            let mut altered = ct.clone();
            altered[30] ^= 1;
            assert_ne!(*a, *pair.decapsulate(&altered).unwrap());
            for n in [0, 1, 10, ct.len() - 1] {
                assert!(pair.decapsulate(&ct[..n]).is_err());
            }
            let mut trailing = ct;
            trailing.push(0);
            assert!(pair.decapsulate(&trailing).is_err());
            let mut bad = pair.public_message();
            bad[11..15].fill(255);
            assert!(encapsulate(&bad).is_err());
        }
    }
    #[test]
    fn malformed_algorithm_kind_and_suite_rejected() {
        let a = KemKeyPair::generate(KemSuite::MlKem768).unwrap();
        let b = KemKeyPair::generate(KemSuite::MlKem1024).unwrap();
        assert!(
            a.decapsulate(&encapsulate(&b.public_message()).unwrap().0)
                .is_err()
        );
        let mut pk = a.public_message();
        pk[8] = 255;
        assert!(encapsulate(&pk).is_err());
        assert!(a.decapsulate(&a.public_message()).is_err());
    }
}
