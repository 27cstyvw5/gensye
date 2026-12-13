use std::sync::{Arc, Mutex};

use super::{ML_DSA_65_SIGNATURE_LENGTH, PQ_SIGNATURE_CONTEXT, PqError};
use fips204::{
    ml_dsa_65::PublicKey,
    traits::{SerDes, Verifier},
};

type KeyBytes = [u8; super::ML_DSA_65_PUBLIC_KEY_LENGTH];
const SLOTS: usize = 8;

// Dedicated to the locked FIPS 204 ML-DSA-65 public import. Only an exact
// byte match can supply a previously imported public object to verify().
pub(super) struct PreparedMlKeys([Mutex<Option<Arc<PreparedKey>>>; SLOTS]);

struct PreparedKey {
    bytes: KeyBytes,
    key: PublicKey,
}

pub(super) fn import(bytes: KeyBytes) -> Result<PublicKey, PqError> {
    #[cfg(test)]
    IMPORTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    PublicKey::try_from_bytes(bytes).map_err(|_| PqError::InvalidPublicKey)
}

impl PreparedMlKeys {
    pub(super) const fn new() -> Self {
        Self([const { Mutex::new(None) }; SLOTS])
    }

    pub(super) fn verify(
        &self,
        bytes: KeyBytes,
        message: &[u8],
        signature: &[u8; ML_DSA_65_SIGNATURE_LENGTH],
    ) -> Result<bool, PqError> {
        let slot = &self.0[usize::from(bytes[0]) % SLOTS];
        let prepared = slot
            .try_lock()
            .ok()
            .and_then(|slot| slot.as_ref().filter(|entry| entry.bytes == bytes).cloned());
        if let Some(entry) = prepared {
            return Ok(entry.key.verify(message, signature, PQ_SIGNATURE_CONTEXT));
        }

        let key = import(bytes)?;
        let valid = key.verify(message, signature, PQ_SIGNATURE_CONTEXT);
        // Never displace an object held by a verifier. This bounds live cache
        // ownership even when many callers concurrently miss and evict.
        if let Ok(mut slot) = slot.try_lock()
            && slot
                .as_ref()
                .is_none_or(|entry| entry.bytes != bytes && Arc::strong_count(entry) == 1)
        {
            *slot = None;
            *slot = Some(Arc::new(PreparedKey { bytes, key }));
        }
        Ok(valid)
    }
}

#[cfg(test)]
pub(super) static IMPORTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
