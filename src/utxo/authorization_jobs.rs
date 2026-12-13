use super::TransactionError;
use crate::{
    Hash256, UnlockingData,
    post_quantum::{
        HybridUnlockingData, PqAlgorithm, PqUnlockingData, SlhHybridUnlockingData,
        SlhUnlockingData, verify_transaction_signature,
        verify_transaction_signature_preparing_ml_keys,
    },
    verify_signature,
};

mod executor;
mod policy;
mod receipts;
mod resources;
mod scheduler;

use policy::Suite;
pub(super) use policy::{Mode as ShadowMode, Plan as ShadowPlan};
#[cfg(test)]
pub(super) use scheduler::shadow_workers;
pub(super) use scheduler::{
    Batch, ShadowFailure, ShadowReservation, config, plan, record_serial, record_shadow,
};

/// Parsed and ownership-bound input data retained between the deterministic
/// preflight pass and the expensive signature-verification pass.  Keeping the
/// passes separate means a malformed later input cannot make a validator spend
/// ML-DSA CPU on an earlier valid-looking PQ input.
pub(super) enum PreparedAuthorization {
    Group { keys: crate::group::PublicKeys, signature: Vec<u8> },
    Legacy(UnlockingData),
    PqOnlyMlDsa {
        unlocking: PqUnlockingData,
    },
    SlhOnly {
        unlocking: SlhUnlockingData,
    },
    HybridMlDsa {
        unlocking: HybridUnlockingData,
    },
    SlhHybrid {
        unlocking: SlhHybridUnlockingData,
    },
    Mixed {
        unlocking: crate::post_quantum::MixedUnlockingData,
    },
}

pub(super) struct PreparedJob {
    pub(super) authorization: PreparedAuthorization,
    pub(super) digest: Hash256,
    pub(super) magic: [u8; 4],
    pub(super) input_index: usize,
    pub(super) transaction_index: usize,
}

pub(super) enum JobSink<'a> {
    Inline,
    #[cfg(feature = "witness")]
    TimedInline(&'a mut std::time::Duration),
    Observed(&'a mut policy::Observations),
    Deferred {
        jobs: Vec<PreparedJob>,
        limit: usize,
    },
}

impl JobSink<'_> {
    pub(super) fn submit(&mut self, job: PreparedJob) -> Result<(), TransactionError> {
        match self {
            Self::Inline => job.verify(None, None),
            #[cfg(feature = "witness")]
            Self::TimedInline(elapsed) => {
                let started = std::time::Instant::now();
                let verdict = job.verify(None, None);
                **elapsed += started.elapsed();
                verdict
            }
            Self::Observed(observations) => {
                let result = job.verify_timed(None);
                if result.verdict.is_ok() {
                    observations.record(result.suite, result.elapsed, result.reused);
                }
                result.verdict
            }
            Self::Deferred { jobs, limit } => {
                assert!(
                    jobs.len() < *limit,
                    "prepared-job count exceeded its preflight bound"
                );
                jobs.push(job);
                Ok(())
            }
        }
    }
}

impl PreparedJob {
    fn verify(
        &self,
        cancelled: Option<&AtomicBool>,
        reused: Option<&mut bool>,
    ) -> Result<(), TransactionError> {
        #[cfg(test)]
        VERIFY_COUNT.with(|count| count.set(count.get() + 1));
        receipts::verify(self, cancelled, reused)
    }

    fn verify_timed(&self, cancelled: Option<&AtomicBool>) -> executor::JobResult {
        let started = std::time::Instant::now();
        let mut reused = false;
        let verdict = self.verify(cancelled, Some(&mut reused));
        executor::JobResult {
            elapsed: started.elapsed(),
            suite: match &self.authorization {
                PreparedAuthorization::Group { keys, .. } => match keys.suite() {
                    crate::group::Suite::MlDsa65 => Suite::Ml,
                    crate::group::Suite::EcdsaAndMlDsa65 => Suite::ClassicalMl,
                    crate::group::Suite::SlhDsa => Suite::Slh,
                    crate::group::Suite::EcdsaAndSlhDsa => Suite::ClassicalSlh,
                    crate::group::Suite::MlDsaAndSlhDsa => Suite::MlSlh,
                },
                PreparedAuthorization::Legacy(_) => Suite::Classical,
                PreparedAuthorization::PqOnlyMlDsa { .. } => Suite::Ml,
                PreparedAuthorization::SlhOnly { .. } => Suite::Slh,
                PreparedAuthorization::HybridMlDsa { .. } => Suite::ClassicalMl,
                PreparedAuthorization::SlhHybrid { .. } => Suite::ClassicalSlh,
                PreparedAuthorization::Mixed { .. } => Suite::MlSlh,
            },
            reused,
            verdict,
        }
    }

    fn verify_native(&self, prepare_ml_keys: bool) -> Result<(), TransactionError> {
        let verify_pq = if prepare_ml_keys {
            verify_transaction_signature_preparing_ml_keys
        } else {
            verify_transaction_signature
        };
        let Self {
            digest,
            magic,
            input_index,
            transaction_index: _,
            authorization: _,
        } = *self;
        match &self.authorization {
            PreparedAuthorization::Group { keys, signature } => {
                keys.verify(signature, digest, input_index)
                    .map_err(|_| TransactionError::InvalidSignature(input_index))?;
            }
            PreparedAuthorization::Mixed { unlocking } => {
                verify_pq(
                    PqAlgorithm::MlDsa65,
                    &unlocking.ml.public_key,
                    &unlocking.ml.signature,
                    magic,
                    input_index,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
                verify_pq(
                    PqAlgorithm::SlhDsaSha2_128s,
                    &unlocking.slh.public_key,
                    &unlocking.slh.signature,
                    magic,
                    input_index,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
            }
            PreparedAuthorization::Legacy(unlocking) => {
                verify_signature(&unlocking.public_key, &unlocking.signature, digest)
                    .map_err(|_| TransactionError::InvalidSignature(input_index))?;
            }
            PreparedAuthorization::PqOnlyMlDsa { unlocking } => {
                verify_pq(
                    crate::PqAlgorithm::MlDsa65,
                    &unlocking.public_key,
                    &unlocking.signature,
                    magic,
                    input_index,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
            }
            PreparedAuthorization::SlhOnly { unlocking } => {
                verify_pq(
                    crate::PqAlgorithm::SlhDsaSha2_128s,
                    &unlocking.public_key,
                    &unlocking.signature,
                    magic,
                    input_index,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
            }
            PreparedAuthorization::HybridMlDsa { unlocking } => {
                // Hybrid authorization is deliberately AND, never a
                // fallback to either classical or PQ validation.
                verify_signature(
                    &unlocking.classical_public_key,
                    &unlocking.classical_signature,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
                verify_pq(
                    crate::PqAlgorithm::MlDsa65,
                    &unlocking.pq_public_key,
                    &unlocking.pq_signature,
                    magic,
                    input_index,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
            }
            PreparedAuthorization::SlhHybrid { unlocking } => {
                // Hybrid authorization is deliberately AND, never a
                // fallback to either classical or PQ validation.
                verify_signature(
                    &unlocking.classical_public_key,
                    &unlocking.classical_signature,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
                verify_pq(
                    crate::PqAlgorithm::SlhDsaSha2_128s,
                    &unlocking.pq_public_key,
                    &unlocking.pq_signature,
                    magic,
                    input_index,
                    digest,
                )
                .map_err(|_| TransactionError::InvalidSignature(input_index))?;
            }
        }
        Ok(())
    }
}

use std::sync::atomic::AtomicBool;

#[cfg(test)]
thread_local! {
    static VERIFY_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn verification_count() -> usize {
    VERIFY_COUNT.with(std::cell::Cell::get)
}
