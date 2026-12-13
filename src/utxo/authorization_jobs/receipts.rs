use std::{
    hash::{BuildHasher, RandomState},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use super::{PreparedAuthorization, PreparedJob, TransactionError};
use crate::{
    Hash256,
    post_quantum::{
        ML_DSA_65_PUBLIC_KEY_LENGTH, ML_DSA_65_SIGNATURE_LENGTH, PQ_SIGNATURE_CONTEXT,
        PQ_SIGNING_MESSAGE_DOMAIN, SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH,
        SLH_DSA_SHA2_128S_SIGNATURE_LENGTH,
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Off,
    Compare,
    Reuse,
}

fn settings() -> (Mode, bool) {
    static CONFIG: OnceLock<(Mode, bool)> = OnceLock::new();
    *CONFIG.get_or_init(|| {
        let mode = match std::env::var("GENSYE_APEX_RECEIPTS").ok().as_deref() {
            Some("compare") => Mode::Compare,
            Some("reuse") => Mode::Reuse,
            _ => Mode::Off,
        };
        let prepare = std::env::var("GENSYE_APEX_PREPARED_ML_KEYS").is_ok_and(|value| value == "1");
        (mode, mode != Mode::Compare && prepare)
    })
}

pub(super) fn reuse_enabled() -> bool {
    settings().0 == Mode::Reuse
}

pub(super) fn reserved_bytes() -> usize {
    let (mode, prepared) = settings();
    let prepared_allowance = if prepared { 80 * 1024 } else { 0 };
    match mode {
        Mode::Off => prepared_allowance,
        Mode::Compare | Mode::Reuse => BYTE_BUDGET + prepared_allowance,
    }
}

pub(super) fn verify(
    job: &PreparedJob,
    cancelled: Option<&AtomicBool>,
    reused: Option<&mut bool>,
) -> Result<(), TransactionError> {
    let (mode, prepare_ml_keys) = settings();
    if mode == Mode::Off || matches!(job.authorization, PreparedAuthorization::Group { .. }) {
        return job.verify_native(prepare_ml_keys);
    }
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE.get_or_init(Cache::new);
    cache.verify_with_hit(mode, &Identity::from_job(job), cancelled, reused, || {
        job.verify_native(prepare_ml_keys)
    })
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Suite {
    Classical,
    Ml,
    Slh,
    ClassicalMl,
    ClassicalSlh,
    MlSlh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParameterSet {
    Secp256k1Ecdsa,
    MlDsa65,
    SlhDsaSha2_128s,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Semantics {
    parameters: ParameterSet,
    provider: &'static str,
    rules: &'static str,
    domain: &'static [u8],
    context: &'static [u8],
}

// These describe the linked providers and verification entry points, not
// runtime inputs. A process, including its cache, has one compiled generation.
const ECDSA: Semantics = Semantics {
    parameters: ParameterSet::Secp256k1Ecdsa,
    provider: "k256 0.14.0 / ecdsa 0.17.0",
    rules: "v1: compressed SEC1, compact low-S, verify_prehash",
    domain: b"",
    context: b"",
};
const ML: Semantics = Semantics {
    parameters: ParameterSet::MlDsa65,
    provider: "fips204 0.5.0",
    rules: "v1: FIPS 204 pure, algorithm ID 1, LE32 input index",
    domain: PQ_SIGNING_MESSAGE_DOMAIN,
    context: PQ_SIGNATURE_CONTEXT,
};
const SLH: Semantics = Semantics {
    parameters: ParameterSet::SlhDsaSha2_128s,
    provider: "fips205 0.5.0",
    rules: "v1: FIPS 205 pure, algorithm ID 2, LE32 input index",
    domain: PQ_SIGNING_MESSAGE_DOMAIN,
    context: PQ_SIGNATURE_CONTEXT,
};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct IndexKey {
    suite: Suite,
    digest: Hash256,
    network_magic: [u8; 4],
    input_index: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Header {
    index: IndexKey,
    // Positions refer to the first and second native provider invocation.
    components: [Option<Semantics>; 2],
    lengths: [usize; 4],
}

struct Identity<'a> {
    header: Header,
    // Key and signature of each component, in native verification order.
    parts: [&'a [u8]; 4],
}

impl<'a> Identity<'a> {
    fn from_job(job: &'a PreparedJob) -> Self {
        use PreparedAuthorization::*;
        let (suite, first, second, parts): (_, _, _, [&[u8]; 4]) = match &job.authorization {
            Group { .. } => unreachable!("GROUP uses a separate provider context"),
            Legacy(u) => (
                Suite::Classical,
                ECDSA,
                None,
                [&u.public_key, &u.signature, &[], &[]],
            ),
            PqOnlyMlDsa { unlocking: u } => {
                (Suite::Ml, ML, None, [&u.public_key, &u.signature, &[], &[]])
            }
            SlhOnly { unlocking: u } => (
                Suite::Slh,
                SLH,
                None,
                [&u.public_key, &u.signature, &[], &[]],
            ),
            HybridMlDsa { unlocking: u } => (
                Suite::ClassicalMl,
                ECDSA,
                Some(ML),
                [
                    &u.classical_public_key,
                    &u.classical_signature,
                    &u.pq_public_key,
                    &u.pq_signature,
                ],
            ),
            SlhHybrid { unlocking: u } => (
                Suite::ClassicalSlh,
                ECDSA,
                Some(SLH),
                [
                    &u.classical_public_key,
                    &u.classical_signature,
                    &u.pq_public_key,
                    &u.pq_signature,
                ],
            ),
            Mixed { unlocking: u } => (
                Suite::MlSlh,
                ML,
                Some(SLH),
                [
                    &u.ml.public_key,
                    &u.ml.signature,
                    &u.slh.public_key,
                    &u.slh.signature,
                ],
            ),
        };
        Self {
            header: Header {
                index: IndexKey {
                    suite,
                    digest: job.digest,
                    network_magic: job.magic,
                    input_index: job.input_index,
                },
                components: [Some(first), second],
                lengths: parts.map(<[u8]>::len),
            },
            parts,
        }
    }
}

struct Receipt {
    header: Header,
    bytes: Box<[u8]>,
}

impl Receipt {
    fn matches(&self, identity: &Identity<'_>) -> bool {
        self.header == identity.header
            && identity
                .parts
                .iter()
                .try_fold(self.bytes.as_ref(), |rest, part| rest.strip_prefix(*part))
                .is_some_and(<[u8]>::is_empty)
    }
}

const BUCKETS: usize = 32;
const WAYS: usize = 4;
const MAX_PAYLOAD_BYTES: usize = ML_DSA_65_PUBLIC_KEY_LENGTH
    + ML_DSA_65_SIGNATURE_LENGTH
    + SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH
    + SLH_DSA_SHA2_128S_SIGNATURE_LENGTH;
const BYTE_BUDGET: usize = 2 * 1024 * 1024;
const _: () = assert!(size_of::<Cache>() + BUCKETS * WAYS * MAX_PAYLOAD_BYTES <= BYTE_BUDGET);

#[derive(Default)]
struct Bucket {
    entries: [Option<Receipt>; WAYS],
    next: usize,
}

struct Cache {
    index: RandomState,
    buckets: [Mutex<Bucket>; BUCKETS],
    fault: AtomicBool,
}

impl Cache {
    fn new() -> Self {
        Self {
            index: RandomState::new(),
            buckets: std::array::from_fn(|_| Mutex::default()),
            fault: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    fn verify(
        &self,
        mode: Mode,
        identity: &Identity<'_>,
        cancelled: Option<&AtomicBool>,
        native: impl FnOnce() -> Result<(), TransactionError>,
    ) -> Result<(), TransactionError> {
        self.verify_with_hit(mode, identity, cancelled, None, native)
    }

    fn verify_with_hit(
        &self,
        mode: Mode,
        identity: &Identity<'_>,
        cancelled: Option<&AtomicBool>,
        reused: Option<&mut bool>,
        native: impl FnOnce() -> Result<(), TransactionError>,
    ) -> Result<(), TransactionError> {
        let index = identity.header.index;
        let divergence = TransactionError::ReceiptVerificationDivergence(index.input_index);
        if self.fault.load(Ordering::Acquire) {
            return Err(divergence);
        }
        // The small keyed index only selects a bucket. Full typed equality is
        // required even when headers intentionally collide in the index.
        let bucket = &self.buckets[(self.index.hash_one(index) % BUCKETS as u64) as usize];
        let found = bucket.try_lock().is_ok_and(|bucket| {
            bucket
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.matches(identity))
        });
        if found && mode == Mode::Reuse {
            if let Some(reused) = reused {
                *reused = true;
            }
            return Ok(());
        }

        let result = native();
        if found && let Err(original) = &result {
            if !self.fault.swap(true, Ordering::AcqRel) {
                eprintln!("apex_receipt_divergence,{index:?},{original:?}");
            }
            return Err(divergence);
        }
        if self.fault.load(Ordering::Acquire) {
            return Err(divergence);
        }
        if !found
            && result.is_ok()
            && let Ok(mut bucket) = bucket.try_lock()
            && !cancelled.is_some_and(|stop| stop.load(Ordering::Acquire))
        {
            bucket.record_verified(identity);
        }
        result
    }
}

impl Bucket {
    // Called only while publishing a completed native success. A racing
    // insertion is harmless. Free the old payload before allocating the new
    // one and never retain shared references into receipt storage.
    fn record_verified(&mut self, identity: &Identity<'_>) {
        let len = identity.parts.iter().map(|part| part.len()).sum();
        if len > MAX_PAYLOAD_BYTES
            || self
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.matches(identity))
        {
            return;
        }
        self.entries[self.next] = None;
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(len).is_err() {
            return;
        }
        for part in identity.parts {
            bytes.extend_from_slice(part);
        }
        self.entries[self.next] = Some(Receipt {
            header: identity.header,
            bytes: bytes.into_boxed_slice(),
        });
        self.next = (self.next + 1) % WAYS;
    }
}

#[cfg(test)]
mod tests;
