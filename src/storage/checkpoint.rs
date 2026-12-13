//! Versioned persistent chainstate checkpoints.
//!
//! A checkpoint is a locally derived, canonical binary image of the complete
//! consensus-relevant chainstate at one active-chain height: every unspent
//! output, the complete spent-outpoint and seen-transaction-id membership
//! sets, issued subsidy, cumulative work, the bounded undo journal, and the
//! identity of the block it describes. It is written only from previously
//! validated and durably committed state, in a single atomic redb transaction,
//! so a crash exposes either the previous complete checkpoint or the new one,
//! never a mixture.
//!
//! On restart the loader authenticates the checkpoint (version, network,
//! genesis, consensus profile, block identity, cumulative work against the authoritative headers,
//! journal ancestry, a canonical digest, and node-local HMAC-SHA256 provenance),
//! restores its state, and then
//! validates the remaining active suffix with the ordinary consensus
//! functions. It never trusts external state and never bypasses suffix
//! validation. A checkpoint that is missing, incompatible or corrupt falls
//! back to the existing full historical replay; corruption of the
//! authoritative block database still fails closed.
//!
//! The digest protects against accidental corruption and internal
//! inconsistency. A separate secret outside the database directory authenticates
//! local provenance. Neither mechanism is proof of independent historical consensus
//! validity; the historical prefix is re-checked structurally and
//! contextually (merkle roots, proof of work, targets, timestamps, hash
//! linkage) while the checkpoint supplies the UTXO and membership state that
//! full replay would otherwise rebuild by re-verifying every historical
//! transaction signature.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use redb::{ReadableTable, TableDefinition, TableError};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    Amount, Block, Blockchain, Hash256, OutPoint, TxOutput, UtxoEntry, UtxoSet,
    consensus::{WorkScore, chain_work_score, validate_successor_with_history},
    platform_fs::create_new_private,
    utxo::{UtxoDelta, UtxoUndo},
};

use super::{ChainStore, CheckpointStorage, StoreError, redb_error};

mod rank64;

/// Checkpoint format version. Bump on any incompatible encoding change; the
/// loader rejects unknown versions and falls back to full replay.
pub(crate) const CHECKPOINT_VERSION: u32 = 3;

const CHECKPOINT_KEY_BYTES: usize = 32;
const KEY_FILE_MAGIC: &[u8] = b"GENSYE-CHECKPOINT-KEY-V1\0";
/// DPAPI's protected representation is larger than the 32-byte secret, while
/// the Unix representation is exactly 32 bytes. This deliberately generous
/// ceiling keeps the local secret loader from allocating based on a corrupted
/// or substituted key file before it has established that the file is sane.
const MAX_CHECKPOINT_KEY_FILE_BYTES: u64 = 64 * 1024;
const AUTH_DOMAIN: &[u8] = b"GENSYE-CHECKPOINT-HMAC-SHA256-V1\0";
/// A checkpoint is optional acceleration. Refuse images above this deterministic
/// logical bound before opening a write transaction, rather than allowing one
/// publication to amplify an unexpectedly large in-memory history into an
/// unbounded table rewrite. The authoritative block commit remains valid.
const MAX_CHECKPOINT_IMAGE_BYTES: u64 = 512 * 1024 * 1024;

pub(crate) const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("checkpoint_meta");
#[derive(Default)]
struct ImageBudget {
    logical: u64,
    physical: u64,
}

impl ImageBudget {
    fn add(total: &mut u64, bytes: usize) -> Result<(), StoreError> {
        *total = total.checked_add(bytes as u64)
            .filter(|&size| size <= MAX_CHECKPOINT_IMAGE_BYTES)
            .ok_or(StoreError::Corrupt("checkpoint exceeds image limit"))?;
        Ok(())
    }

    fn logical(&mut self, bytes: usize) -> Result<(), StoreError> {
        Self::add(&mut self.logical, bytes)
    }

    fn physical(&mut self, bytes: usize) -> Result<(), StoreError> {
        Self::add(&mut self.physical, bytes)
    }

    fn shared_row(&mut self, bytes: usize) -> Result<(), StoreError> {
        self.logical(bytes)?;
        self.physical(bytes + 8)
    }
}

pub(crate) const UTXO_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("checkpoint_utxos");
pub(crate) const SPENT_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("checkpoint_spent");
pub(crate) const SEEN_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("checkpoint_seen");
pub(crate) const JOURNAL_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("checkpoint_journal");
const META_KEY: &str = "state";

const DOMAIN_META: u8 = 1;
const DOMAIN_UTXO: u8 = 2;
const DOMAIN_SPENT: u8 = 3;
const DOMAIN_SEEN: u8 = 4;
const DOMAIN_JOURNAL: u8 = 5;

/// A locking identity is consensus-bounded well below this; the bound only
/// protects decoding from absurd allocations on corrupt rows.
const MAX_RECIPIENT_BYTES: usize = 4_096;
const OUTPOINT_BYTES: usize = 36;
const HASH_BYTES: usize = 32;

/// One decrypted checkpoint row (meta, UTXO, spent, seen or journal) has been
/// decoded into an exact logical state. The loader re-validates the active
/// ancestry before using it.
#[derive(Debug)]
pub(crate) struct CheckpointState {
    pub(crate) meta: CheckpointMeta,
    pub(crate) utxos: UtxoSet,
    pub(crate) journal: VecDeque<(Hash256, UtxoUndo)>,
}

/// Result of trying to reconstruct a chain from a checkpoint.
pub(crate) enum CheckpointLoad {
    /// The checkpoint state plus a fully validated suffix produced a chain
    /// equal to what full replay would produce.
    Loaded(Box<Blockchain>),
    /// The checkpoint is internally consistent but does not describe the
    /// authoritative active chain; the caller must fall back to full replay
    /// with the returned blocks.
    Rejected(String, Vec<Block>),
}

/// The chain identity and monetary totals a checkpoint claims. They are the
/// values the loader cross-checks against the authoritative active chain.
pub(crate) struct CheckpointClaim {
    pub(crate) height: u64,
    pub(crate) block_hash: Hash256,
    pub(crate) cumulative_work: WorkScore,
    pub(crate) issued_subsidy: Amount,
}

#[derive(Debug)]
pub(crate) struct CheckpointMeta {
    pub(crate) version: u32,
    pub(crate) generation: u64,
    pub(crate) network_id: String,
    pub(crate) genesis_hash: Hash256,
    pub(crate) height: u64,
    pub(crate) block_hash: Hash256,
    pub(crate) cumulative_work: WorkScore,
    pub(crate) issued_subsidy: Amount,
    pub(crate) utxo_count: u64,
    pub(crate) spent_count: u64,
    pub(crate) seen_count: u64,
    pub(crate) journal_count: u64,
    /// Absent in v1/v2: those images must be replaced only after full replay.
    pub(crate) consensus_profile: Option<Hash256>,
    pub(crate) digest: Hash256,
    pub(crate) authentication_tag: Option<Hash256>,
}

fn corrupt(reason: impl Into<String>) -> StoreError {
    StoreError::Checkpoint(reason.into())
}

/// Streaming, domain-separated canonical digest over the checkpoint image.
///
/// Every field is length-prefixed so no two different images can produce the
/// same byte stream. Rows are fed in their deterministic row-index order.
struct DigestState {
    hasher: Sha256,
}

/// Streaming RFC 2104 HMAC-SHA256. This local implementation is deliberately
/// tiny and uses the already pinned SHA-256 implementation; it avoids treating
/// the ordinary checkpoint digest as an authenticator.
struct AuthenticationState {
    inner: Sha256,
    outer_pad: [u8; 64],
}

impl AuthenticationState {
    fn new(key: &[u8; CHECKPOINT_KEY_BYTES]) -> Self {
        let mut inner_pad = [0x36_u8; 64];
        let mut outer_pad = [0x5c_u8; 64];
        for (index, byte) in key.iter().enumerate() {
            inner_pad[index] ^= byte;
            outer_pad[index] ^= byte;
        }
        let mut inner = Sha256::new();
        inner.update(inner_pad);
        inner.update(AUTH_DOMAIN);
        Self { inner, outer_pad }
    }

    fn field(&mut self, domain: u8, bytes: &[u8]) {
        self.inner.update([domain]);
        self.inner.update((bytes.len() as u64).to_le_bytes());
        self.inner.update(bytes);
    }

    fn finish(self) -> Hash256 {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(self.outer_pad);
        outer.update(inner_digest);
        Hash256::from_bytes(outer.finalize().into())
    }
}

fn authentication_tags_equal(left: Hash256, right: Hash256) -> bool {
    left.as_bytes()
        .iter()
        .zip(right.as_bytes())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

fn key_path(data_dir: &Path) -> Result<PathBuf, StoreError> {
    let canonical = fs::canonicalize(data_dir).map_err(StoreError::Io)?;
    let parent = canonical
        .parent()
        .ok_or_else(|| corrupt("database directory has no parent for external trust material"))?;
    let mut path_hash = Sha256::new();
    path_hash.update(canonical.to_string_lossy().as_bytes());
    let suffix: String = path_hash.finalize()[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(parent.join(format!(".gensye-checkpoint-{suffix}.key")))
}

#[cfg(windows)]
fn protect_key(key: &[u8; CHECKPOINT_KEY_BYTES]) -> Result<Vec<u8>, StoreError> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData},
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: CHECKPOINT_KEY_BYTES as u32,
        pbData: key.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: both blobs describe live buffers for the duration of the call;
    // the result is copied before freeing the LocalAlloc allocation.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(StoreError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: DPAPI returned `cbData` initialized bytes at `pbData`.
    let protected =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    // SAFETY: DPAPI documents that callers release this allocation with LocalFree.
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(protected)
}

#[cfg(windows)]
fn unprotect_key(bytes: &mut [u8]) -> Result<Zeroizing<[u8; CHECKPOINT_KEY_BYTES]>, StoreError> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len())
            .map_err(|_| corrupt("protected key file is too large"))?,
        pbData: bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input buffer remains live and the output blob is initialized by DPAPI.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(corrupt(format!(
            "local checkpoint authentication secret cannot be unprotected: {}",
            std::io::Error::last_os_error()
        )));
    }
    if output.cbData as usize != CHECKPOINT_KEY_BYTES {
        unsafe { LocalFree(output.pbData.cast()) };
        return Err(corrupt(
            "local checkpoint authentication secret has the wrong length",
        ));
    }
    let mut key = Zeroizing::new([0_u8; CHECKPOINT_KEY_BYTES]);
    // SAFETY: the length was checked above and both buffers are valid.
    unsafe {
        key.copy_from_slice(std::slice::from_raw_parts(
            output.pbData,
            CHECKPOINT_KEY_BYTES,
        ));
        LocalFree(output.pbData.cast());
    }
    Ok(key)
}

#[cfg(unix)]
fn protect_key(key: &[u8; CHECKPOINT_KEY_BYTES]) -> Result<Vec<u8>, StoreError> {
    Ok(key.to_vec())
}

#[cfg(unix)]
fn unprotect_key(bytes: &mut [u8]) -> Result<Zeroizing<[u8; CHECKPOINT_KEY_BYTES]>, StoreError> {
    let key: [u8; CHECKPOINT_KEY_BYTES] = bytes
        .try_into()
        .map_err(|_| corrupt("local checkpoint authentication secret has the wrong length"))?;
    Ok(Zeroizing::new(key))
}

#[cfg(not(any(unix, windows)))]
fn protect_key(_key: &[u8; CHECKPOINT_KEY_BYTES]) -> Result<Vec<u8>, StoreError> {
    Err(corrupt(
        "protected checkpoint key storage is unsupported on this platform",
    ))
}

#[cfg(not(any(unix, windows)))]
fn unprotect_key(_bytes: &mut [u8]) -> Result<Zeroizing<[u8; CHECKPOINT_KEY_BYTES]>, StoreError> {
    Err(corrupt(
        "protected checkpoint key storage is unsupported on this platform",
    ))
}

pub(super) fn load_existing_checkpoint_key(
    data_dir: &Path,
) -> Result<Option<Zeroizing<[u8; CHECKPOINT_KEY_BYTES]>>, StoreError> {
    let path = key_path(data_dir)?;
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StoreError::Io(error)),
    };
    if !metadata.file_type().is_file() {
        return Err(corrupt("checkpoint key path is not a regular file"));
    }
    if metadata.len() > MAX_CHECKPOINT_KEY_FILE_BYTES {
        return Err(corrupt("checkpoint key file exceeds its size limit"));
    }
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StoreError::Io(error)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file
            .metadata()
            .map_err(StoreError::Io)?
            .permissions()
            .mode()
            & 0o077
            != 0
        {
            return Err(corrupt(
                "checkpoint key file permissions are not owner-only",
            ));
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    // The pathname can change between `symlink_metadata` and `open`, and a
    // regular file can grow after its metadata was read. Keep the descriptor
    // read bounded as well so either race still fails closed without an
    // attacker-controlled allocation.
    file.take(MAX_CHECKPOINT_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(StoreError::Io)?;
    if bytes.len() as u64 > MAX_CHECKPOINT_KEY_FILE_BYTES {
        return Err(corrupt("checkpoint key file exceeds its size limit"));
    }
    if !bytes.starts_with(KEY_FILE_MAGIC) {
        return Err(corrupt("checkpoint key file has an invalid format"));
    }
    unprotect_key(&mut bytes[KEY_FILE_MAGIC.len()..]).map(Some)
}

pub(super) fn checkpoint_key_file_exists(data_dir: &Path) -> Result<bool, StoreError> {
    Ok(key_path(data_dir)?.exists())
}

pub(super) fn create_checkpoint_key(
    data_dir: &Path,
) -> Result<Option<Zeroizing<[u8; CHECKPOINT_KEY_BYTES]>>, StoreError> {
    let path = key_path(data_dir)?;
    let mut key = Zeroizing::new([0_u8; CHECKPOINT_KEY_BYTES]);
    getrandom::fill(key.as_mut())
        .map_err(|error| corrupt(format!("checkpoint key generation failed: {error}")))?;
    let protected = protect_key(&key)?;
    match create_new_private(&path) {
        Ok(mut file) => {
            file.write_all(KEY_FILE_MAGIC).map_err(StoreError::Io)?;
            file.write_all(&protected).map_err(StoreError::Io)?;
            file.sync_all().map_err(StoreError::Io)?;
            Ok(Some(key))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            load_existing_checkpoint_key(data_dir)
        }
        Err(error) => Err(StoreError::Io(error)),
    }
}

impl DigestState {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    fn field(&mut self, domain: u8, bytes: &[u8]) {
        self.hasher.update([domain]);
        self.hasher.update((bytes.len() as u64).to_le_bytes());
        self.hasher.update(bytes);
    }

    fn finish(self) -> Hash256 {
        Hash256::from_bytes(self.hasher.finalize().into())
    }
}

fn push_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), StoreError> {
    let length = u32::try_from(value.len()).map_err(|_| corrupt("checkpoint field is too long"))?;
    push_u32(bytes, length);
    bytes.extend_from_slice(value);
    Ok(())
}

fn push_hash(bytes: &mut Vec<u8>, hash: Hash256) {
    bytes.extend_from_slice(hash.as_bytes());
}

fn push_outpoint(bytes: &mut Vec<u8>, outpoint: &OutPoint) {
    push_hash(bytes, outpoint.txid);
    push_u32(bytes, outpoint.output_index);
}

fn push_entry_body(bytes: &mut Vec<u8>, entry: &UtxoEntry) -> Result<(), StoreError> {
    push_u64(bytes, entry.output.value.as_base_units());
    push_bytes(bytes, &entry.output.recipient)?;
    bytes.push(u8::from(entry.is_coinbase));
    push_u64(bytes, entry.block_height);
    Ok(())
}

fn entry_body_size(entry: &UtxoEntry) -> usize {
    // Amount, recipient length, coinbase flag and creation height.
    8 + 4 + entry.output.recipient.len() + 1 + 8
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], StoreError> {
        if self.remaining() < length {
            return Err(corrupt("checkpoint row is truncated"));
        }
        let slice = &self.bytes[self.position..self.position + length];
        self.position += length;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| corrupt("checkpoint u32 is truncated"))?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| corrupt("checkpoint u64 is truncated"))?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn hash(&mut self) -> Result<Hash256, StoreError> {
        let bytes: [u8; HASH_BYTES] = self
            .take(HASH_BYTES)?
            .try_into()
            .map_err(|_| corrupt("checkpoint hash is truncated"))?;
        Ok(Hash256::from_bytes(bytes))
    }

    fn outpoint(&mut self) -> Result<OutPoint, StoreError> {
        Ok(OutPoint {
            txid: self.hash()?,
            output_index: self.u32()?,
        })
    }

    fn var_bytes(&mut self, maximum: usize) -> Result<Vec<u8>, StoreError> {
        let length = self.u32()? as usize;
        if length > maximum {
            return Err(corrupt("checkpoint byte field exceeds its bound"));
        }
        Ok(self.take(length)?.to_vec())
    }

    fn bool_flag(&mut self) -> Result<bool, StoreError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(corrupt("checkpoint boolean flag is invalid")),
        }
    }

    /// Reads a length count and rejects any count that could not fit in the
    /// remaining row bytes at `minimum_element_bytes` per element, so corrupt
    /// data can never drive an oversized allocation.
    fn count(&mut self, minimum_element_bytes: usize) -> Result<usize, StoreError> {
        let count = self.u32()? as usize;
        if count.saturating_mul(minimum_element_bytes) > self.remaining() {
            return Err(corrupt("checkpoint count exceeds its row bound"));
        }
        Ok(count)
    }

    fn finish(&self) -> Result<(), StoreError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(corrupt("checkpoint row has trailing bytes"))
        }
    }
}

fn decode_entry_body(reader: &mut Reader<'_>) -> Result<UtxoEntry, StoreError> {
    let value = Amount::from_base_units(reader.u64()?);
    let recipient = reader.var_bytes(MAX_RECIPIENT_BYTES)?;
    let is_coinbase = reader.bool_flag()?;
    let block_height = reader.u64()?;
    Ok(UtxoEntry {
        output: TxOutput { value, recipient },
        is_coinbase,
        block_height,
    })
}

fn decode_utxo_row(bytes: &[u8]) -> Result<(OutPoint, UtxoEntry), StoreError> {
    let mut reader = Reader::new(bytes);
    let outpoint = reader.outpoint()?;
    let entry = decode_entry_body(&mut reader)?;
    reader.finish()?;
    Ok((outpoint, entry))
}

fn encode_outpoint_row(outpoint: &OutPoint) -> [u8; OUTPOINT_BYTES] {
    let mut row = [0; OUTPOINT_BYTES];
    row[..HASH_BYTES].copy_from_slice(outpoint.txid.as_bytes());
    row[HASH_BYTES..].copy_from_slice(&outpoint.output_index.to_le_bytes());
    row
}

fn decode_outpoint_row(bytes: &[u8]) -> Result<OutPoint, StoreError> {
    let mut reader = Reader::new(bytes);
    let outpoint = reader.outpoint()?;
    reader.finish()?;
    Ok(outpoint)
}

fn decode_seen_row(bytes: &[u8]) -> Result<Hash256, StoreError> {
    let mut reader = Reader::new(bytes);
    let transaction_id = reader.hash()?;
    reader.finish()?;
    Ok(transaction_id)
}

fn encode_undo_row(row: &mut Vec<u8>, hash: &Hash256, undo: &UtxoUndo) -> Result<(), StoreError> {
    row.clear();
    row.reserve(HASH_BYTES + 16 + undo.entries().len() * 48);
    push_hash(row, *hash);
    let entry_count = u32::try_from(undo.entries().len())
        .map_err(|_| corrupt("undo entry count is too large"))?;
    push_u32(row, entry_count);
    for (outpoint, entry) in undo.entries() {
        push_outpoint(row, outpoint);
        match entry {
            Some(entry) => {
                row.push(1);
                push_entry_body(row, entry)?;
            }
            None => row.push(0),
        }
    }
    let spent_count =
        u32::try_from(undo.spent().len()).map_err(|_| corrupt("undo spent count is too large"))?;
    push_u32(row, spent_count);
    for (outpoint, value) in undo.spent() {
        push_outpoint(row, outpoint);
        row.push(u8::from(*value));
    }
    let seen_count =
        u32::try_from(undo.seen().len()).map_err(|_| corrupt("undo seen count is too large"))?;
    push_u32(row, seen_count);
    for (transaction_id, value) in undo.seen() {
        push_hash(row, *transaction_id);
        row.push(u8::from(*value));
    }
    push_u64(row, undo.issued_subsidy().as_base_units());
    Ok(())
}

fn decode_undo_row(bytes: &[u8]) -> Result<(Hash256, UtxoUndo), StoreError> {
    let mut reader = Reader::new(bytes);
    let hash = reader.hash()?;
    let entry_count = reader.count(OUTPOINT_BYTES + 1)?;
    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let outpoint = reader.outpoint()?;
        let present = reader.bool_flag()?;
        let entry = if present {
            Some(decode_entry_body(&mut reader)?)
        } else {
            None
        };
        entries.push((outpoint, entry));
    }
    let spent_count = reader.count(OUTPOINT_BYTES + 1)?;
    let mut spent = Vec::with_capacity(spent_count);
    for _ in 0..spent_count {
        spent.push((reader.outpoint()?, reader.bool_flag()?));
    }
    let seen_count = reader.count(HASH_BYTES + 1)?;
    let mut seen = Vec::with_capacity(seen_count);
    for _ in 0..seen_count {
        seen.push((reader.hash()?, reader.bool_flag()?));
    }
    let issued_subsidy = Amount::from_base_units(reader.u64()?);
    reader.finish()?;
    Ok((
        hash,
        UtxoUndo::from_parts(entries, spent, seen, issued_subsidy),
    ))
}

impl CheckpointMeta {
    fn encode(
        &self,
        include_digest: bool,
        include_authentication: bool,
    ) -> Result<Vec<u8>, StoreError> {
        let mut bytes = Vec::with_capacity(192);
        push_u32(&mut bytes, self.version);
        push_u64(&mut bytes, self.generation);
        push_bytes(&mut bytes, self.network_id.as_bytes())?;
        push_hash(&mut bytes, self.genesis_hash);
        push_u64(&mut bytes, self.height);
        push_hash(&mut bytes, self.block_hash);
        bytes.extend_from_slice(&self.cumulative_work.to_le_bytes());
        push_u64(&mut bytes, self.issued_subsidy.as_base_units());
        push_u64(&mut bytes, self.utxo_count);
        push_u64(&mut bytes, self.spent_count);
        push_u64(&mut bytes, self.seen_count);
        push_u64(&mut bytes, self.journal_count);
        if self.version >= 3 {
            push_hash(
                &mut bytes,
                self.consensus_profile
                    .ok_or_else(|| corrupt("checkpoint consensus profile is missing"))?,
            );
        }
        if include_digest {
            push_hash(&mut bytes, self.digest);
        }
        if include_authentication {
            push_hash(
                &mut bytes,
                self.authentication_tag
                    .ok_or_else(|| corrupt("checkpoint authentication tag is missing"))?,
            );
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader::new(bytes);
        let version = reader.u32()?;
        let generation = reader.u64()?;
        let network_id = String::from_utf8(reader.var_bytes(256)?)
            .map_err(|_| corrupt("checkpoint network id is not UTF-8"))?;
        let genesis_hash = reader.hash()?;
        let height = reader.u64()?;
        let block_hash = reader.hash()?;
        let work_bytes: [u8; 40] = reader
            .take(40)?
            .try_into()
            .map_err(|_| corrupt("checkpoint work score is truncated"))?;
        let cumulative_work = WorkScore::from_le_bytes(work_bytes);
        let issued_subsidy = Amount::from_base_units(reader.u64()?);
        let utxo_count = reader.u64()?;
        let spent_count = reader.u64()?;
        let seen_count = reader.u64()?;
        let journal_count = reader.u64()?;
        let consensus_profile = if version >= 3 {
            Some(reader.hash()?)
        } else {
            None
        };
        let digest = reader.hash()?;
        let authentication_tag = if reader.remaining() == HASH_BYTES {
            Some(reader.hash()?)
        } else {
            None
        };
        reader.finish()?;
        Ok(Self {
            version,
            generation,
            network_id,
            genesis_hash,
            height,
            block_hash,
            cumulative_work,
            issued_subsidy,
            utxo_count,
            spent_count,
            seen_count,
            journal_count,
            consensus_profile,
            digest,
            authentication_tag,
        })
    }
}

fn checkpoint_image_size(
    rank64: bool,
    base_utxos: &UtxoSet,
    delta: &UtxoDelta,
    journal: &VecDeque<(Hash256, UtxoUndo)>,
) -> Result<u64, StoreError> {
    let mut budget = ImageBudget::default();
    // Delta additions and removals describe exact membership changes relative
    // to this base. Account for both sides before walking the live entries.
    let spent = base_utxos.spent_iter().len() - delta.unspent_outpoints().len()
        + delta.spent_outpoints().len();
    let seen = base_utxos.seen_iter().len() - delta.unseen_ids().len() + delta.seen_ids().len();
    budget.logical(spent.saturating_mul(OUTPOINT_BYTES))?;
    budget.logical(seen.saturating_mul(HASH_BYTES))?;
    let row_prefix = OUTPOINT_BYTES + usize::from(rank64);
    let live_count = base_utxos.len() - delta.removed_outpoints().len()
        + delta.inserted_entries().len();
    // Charge the guaranteed fixed-width portion in one step. States over
    // budget on row count alone need no live map traversal at each interval.
    const FIXED_ENTRY_BYTES: usize = 8 + 4 + 1 + 8;
    budget.logical(live_count.saturating_mul(row_prefix + FIXED_ENTRY_BYTES))?;
    for (_, undo) in journal {
        // Block hash, three row counts and issued subsidy.
        budget.logical(HASH_BYTES + 3 * 4 + 8)?;
        budget.logical(undo.spent().len().saturating_mul(OUTPOINT_BYTES + 1))?;
        budget.logical(undo.seen().len().saturating_mul(HASH_BYTES + 1))?;
        for (_, entry) in undo.entries() {
            budget.logical(OUTPOINT_BYTES + 1 + entry.as_ref().map_or(0, entry_body_size))?;
        }
    }
    for (_, entry) in checkpoint_live_entries(base_utxos, delta) {
        budget.logical(entry.output.recipient.len())?;
    }
    Ok(budget.logical)
}

fn checkpoint_live_entries<'a>(
    base: &'a UtxoSet,
    delta: &'a UtxoDelta,
) -> impl Iterator<Item = (&'a OutPoint, &'a UtxoEntry)> {
    base.iter()
        .filter(|(point, _)| delta.removed_outpoints().binary_search(point).is_err())
        .chain(
            delta
                .inserted_entries()
                .iter()
                .map(|(point, entry)| (point, entry)),
        )
}

impl ChainStore {
    /// Publishes (or atomically replaces) the single persistent chainstate
    /// checkpoint. The checkpoint describes the state that results from
    /// applying `delta` to `base_utxos`, with `journal` as the resulting
    /// bounded undo journal. All tables are cleared and rewritten inside one
    /// redb write transaction, so an interruption exposes either the previous
    /// complete checkpoint or the new one.
    pub(crate) fn publish_checkpoint(
        &self,
        claim: CheckpointClaim,
        base_utxos: &UtxoSet,
        delta: &UtxoDelta,
        journal: &VecDeque<(Hash256, UtxoUndo)>,
    ) -> Result<(), StoreError> {
        let key = self
            .checkpoint_key
            .as_ref()
            .ok_or_else(|| corrupt("local checkpoint authentication secret is unavailable"))?;
        let storage = self.checkpoint_storage;
        let ranked = storage == CheckpointStorage::Rank64;
        checkpoint_image_size(ranked, base_utxos, delta, journal)?;
        if storage == CheckpointStorage::Rank64Shadow {
            rank64::verify_shadow(base_utxos, delta)?;
        }
        let CheckpointClaim {
            height,
            block_hash,
            cumulative_work,
            issued_subsidy,
        } = claim;
        let write = self.db.begin_write().map_err(redb_error)?;
        {
            let mut meta_table = write.open_table(META_TABLE).map_err(redb_error)?;
            let mut seen_table = write.open_table(SEEN_TABLE).map_err(redb_error)?;
            let mut journal_table = write.open_table(JOURNAL_TABLE).map_err(redb_error)?;

            seen_table.retain(|_, _| false).map_err(redb_error)?;
            journal_table.retain(|_, _| false).map_err(redb_error)?;

            let generation = match meta_table.get(META_KEY).map_err(redb_error)? {
                Some(value) => CheckpointMeta::decode(value.value())
                    .map(|meta| meta.generation.saturating_add(1))
                    .unwrap_or(0),
                None => 0,
            };

            let mut digest = DigestState::new();
            let mut authentication = AuthenticationState::new(key);
            let mut budget = ImageBudget::default();
            let (utxo_count, spent_count) = if ranked {
                // Check the ancestry in the same write transaction that binds
                // the physical image, journal and metadata to this identity.
                let active = write.open_table(super::ACTIVE).map_err(redb_error)?;
                if !active.get(height).map_err(redb_error)?.is_some_and(|hash| hash.value() == block_hash.as_bytes()) {
                    return Err(StoreError::Corrupt("RANK64 checkpoint is not on the durable active chain"));
                }
                drop(active);
                write.delete_table(UTXO_TABLE).map_err(redb_error)?;
                write.delete_table(SPENT_TABLE).map_err(redb_error)?;
                rank64::write_image(self, &write, base_utxos, delta, &mut digest, &mut authentication, &mut budget)?
            } else {
                write.delete_table(rank64::OUTPUTS).map_err(redb_error)?;
                let mut utxo_table = write.open_table(UTXO_TABLE).map_err(redb_error)?;
                let mut spent_table = write.open_table(SPENT_TABLE).map_err(redb_error)?;
                utxo_table.retain(|_, _| false).map_err(redb_error)?;
                spent_table.retain(|_, _| false).map_err(redb_error)?;
                let mut utxo_count = 0_u64;
                let mut row = Vec::new();
                for (outpoint, entry) in checkpoint_live_entries(base_utxos, delta) {
                    row.clear();
                    push_outpoint(&mut row, outpoint);
                    push_entry_body(&mut row, entry)?;
                    digest.field(DOMAIN_UTXO, &row);
                    authentication.field(DOMAIN_UTXO, &row);
                    utxo_table
                        .insert(utxo_count, row.as_slice())
                        .map_err(redb_error)?;
                    utxo_count = utxo_count.saturating_add(1);
                }

                let mut spent_count = 0_u64;
                for outpoint in base_utxos.spent_iter() {
                    if delta.unspent_outpoints().binary_search(outpoint).is_ok() {
                        continue;
                    }
                    let row = encode_outpoint_row(outpoint);
                    digest.field(DOMAIN_SPENT, &row);
                    authentication.field(DOMAIN_SPENT, &row);
                    spent_table
                        .insert(spent_count, row.as_slice())
                        .map_err(redb_error)?;
                    spent_count = spent_count.saturating_add(1);
                }
                for outpoint in delta.spent_outpoints() {
                    let row = encode_outpoint_row(outpoint);
                    digest.field(DOMAIN_SPENT, &row);
                    authentication.field(DOMAIN_SPENT, &row);
                    spent_table
                        .insert(spent_count, row.as_slice())
                        .map_err(redb_error)?;
                    spent_count = spent_count.saturating_add(1);
                }
                (utxo_count, spent_count)
            };

            let mut seen_count = 0_u64;
            for transaction_id in base_utxos.seen_iter() {
                if delta.unseen_ids().binary_search(transaction_id).is_ok() {
                    continue;
                }
                let row = transaction_id.as_bytes();
                if ranked { budget.shared_row(row.len())?; }
                digest.field(DOMAIN_SEEN, row);
                authentication.field(DOMAIN_SEEN, row);
                seen_table
                    .insert(seen_count, row.as_slice())
                    .map_err(redb_error)?;
                seen_count = seen_count.saturating_add(1);
            }
            for transaction_id in delta.seen_ids() {
                let row = transaction_id.as_bytes();
                if ranked { budget.shared_row(row.len())?; }
                digest.field(DOMAIN_SEEN, row);
                authentication.field(DOMAIN_SEEN, row);
                seen_table
                    .insert(seen_count, row.as_slice())
                    .map_err(redb_error)?;
                seen_count = seen_count.saturating_add(1);
            }

            let mut journal_count = 0_u64;
            let mut row = Vec::new();
            for (hash, undo) in journal {
                encode_undo_row(&mut row, hash, undo)?;
                if ranked { budget.shared_row(row.len())?; }
                digest.field(DOMAIN_JOURNAL, &row);
                authentication.field(DOMAIN_JOURNAL, &row);
                journal_table
                    .insert(journal_count, row.as_slice())
                    .map_err(redb_error)?;
                journal_count = journal_count.saturating_add(1);
            }

            let mut meta = CheckpointMeta {
                version: if ranked { rank64::VERSION } else { CHECKPOINT_VERSION },
                generation,
                network_id: self.params.network_id.to_owned(),
                genesis_hash: crate::chain::deterministic_genesis(&self.params).hash(),
                height,
                block_hash,
                cumulative_work,
                issued_subsidy,
                utxo_count,
                spent_count,
                seen_count,
                journal_count,
                consensus_profile: Some(self.params.checkpoint_profile_at_height(height)),
                digest: Hash256::ZERO,
                authentication_tag: None,
            };
            digest.field(DOMAIN_META, &meta.encode(false, false)?);
            meta.digest = digest.finish();
            authentication.field(DOMAIN_META, &meta.encode(true, false)?);
            meta.authentication_tag = Some(authentication.finish());
            meta_table
                .insert(META_KEY, meta.encode(true, true)?.as_slice())
                .map_err(redb_error)?;
        }
        #[cfg(test)]
        if self
            .fail_next_checkpoint
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            // Dropping the uncommitted transaction is exactly the boundary a
            // process interruption observes: no checkpoint row becomes
            // visible.
            return Err(corrupt("test-injected checkpoint publication failure"));
        }
        write.commit().map_err(redb_error)
    }

    /// Convenience for tests and controlled offline maintenance: publishes a
    /// checkpoint for a fully materialized chain.
    pub fn write_checkpoint_for_chain(&self, chain: &Blockchain) -> Result<(), StoreError> {
        // Never label state validated under other rules with this store's profile.
        if chain.params().checkpoint_consensus_profile()
            != self.params.checkpoint_consensus_profile()
        {
            return Err(corrupt("checkpoint publication consensus profile mismatch"));
        }
        let empty = UtxoDelta::default();
        self.publish_checkpoint(
            CheckpointClaim {
                height: chain.height(),
                block_hash: chain.tip().hash(),
                cumulative_work: chain.cumulative_work(),
                issued_subsidy: chain.utxos().issued_subsidy(),
            },
            chain.utxos(),
            &empty,
            chain.journal(),
        )
    }

    pub(super) fn write_verified_rank64_checkpoint(&self, chain: &Blockchain) -> Result<(), StoreError> {
        rank64::verify_shadow(chain.utxos(), &UtxoDelta::default())?;
        self.write_checkpoint_for_chain(chain)
    }

    /// Height of the published checkpoint, if one is present and decodable.
    pub fn checkpoint_height(&self) -> Result<Option<u64>, StoreError> {
        Ok(self.read_checkpoint_meta()?.map(|meta| meta.height))
    }

    /// Test-only: total encoded checkpoint payload bytes across the four data
    /// tables. It excludes redb page overhead and the metadata row, so it
    /// separates the logical image size from file growth.
    #[cfg(test)]
    pub(crate) fn checkpoint_image_bytes(&self) -> Result<u64, StoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        let mut total = 0_u64;
        for row in read
            .open_table(UTXO_TABLE)
            .map_err(redb_error)?
            .iter()
            .map_err(redb_error)?
        {
            let (_, value) = row.map_err(redb_error)?;
            total = total.saturating_add(value.value().len() as u64);
        }
        for row in read
            .open_table(SPENT_TABLE)
            .map_err(redb_error)?
            .iter()
            .map_err(redb_error)?
        {
            let (_, value) = row.map_err(redb_error)?;
            total = total.saturating_add(value.value().len() as u64);
        }
        for row in read
            .open_table(SEEN_TABLE)
            .map_err(redb_error)?
            .iter()
            .map_err(redb_error)?
        {
            let (_, value) = row.map_err(redb_error)?;
            total = total.saturating_add(value.value().len() as u64);
        }
        for row in read
            .open_table(JOURNAL_TABLE)
            .map_err(redb_error)?
            .iter()
            .map_err(redb_error)?
        {
            let (_, value) = row.map_err(redb_error)?;
            total = total.saturating_add(value.value().len() as u64);
        }
        Ok(total)
    }

    /// Reads and authenticates the complete checkpoint image.
    ///
    /// `Ok(None)` means no checkpoint has ever been published. `Err` means a
    /// checkpoint exists but is unsupported or internally inconsistent; the
    /// caller must fall back to full replay rather than use it.
    #[cfg(test)]
    pub(crate) fn read_checkpoint(&self) -> Result<Option<CheckpointState>, StoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        self.read_checkpoint_in(&read)
    }

    pub(super) fn read_checkpoint_in(
        &self,
        read: &redb::ReadTransaction,
    ) -> Result<Option<CheckpointState>, StoreError> {
        let Some(meta) = Self::read_checkpoint_meta_in(read)? else {
            return Ok(None);
        };
        let ranked = meta.version == rank64::VERSION;
        if !ranked && meta.version != CHECKPOINT_VERSION {
            return Err(corrupt(format!(
                "unsupported checkpoint version {}",
                meta.version
            )));
        }
        if meta.network_id != self.params.network_id {
            return Err(corrupt("checkpoint network identity mismatch"));
        }
        if meta.genesis_hash != crate::chain::deterministic_genesis(&self.params).hash() {
            return Err(corrupt("checkpoint genesis mismatch"));
        }
        if meta.consensus_profile != Some(self.params.checkpoint_profile_at_height(meta.height)) {
            return Err(corrupt("checkpoint consensus profile mismatch"));
        }
        let key = self
            .checkpoint_key
            .as_ref()
            .ok_or_else(|| corrupt("local checkpoint authentication secret is missing"))?;
        let expected_tag = meta
            .authentication_tag
            .ok_or_else(|| corrupt("checkpoint has no authenticated local provenance"))?;

        let seen_table = read
            .open_table(SEEN_TABLE)
            .map_err(|error| corrupt(format!("checkpoint seen table is missing: {error}")))?;
        let journal_table = read
            .open_table(JOURNAL_TABLE)
            .map_err(|error| corrupt(format!("checkpoint journal table is missing: {error}")))?;

        let mut digest = DigestState::new();
        let mut authentication = AuthenticationState::new(key);

        let mut budget = ImageBudget::default();
        let (entries, spent_outpoints) = if ranked {
            match (read.open_table(UTXO_TABLE), read.open_table(SPENT_TABLE)) {
                (Err(TableError::TableDoesNotExist(_)), Err(TableError::TableDoesNotExist(_))) => (),
                _ => return Err(StoreError::Corrupt("incompatible ordinary tables in RANK64 checkpoint")),
            }
            rank64::read_image(read, &mut digest, &mut authentication, &mut budget, meta.utxo_count, meta.spent_count)?
        } else {
            let utxo_table = read
                .open_table(UTXO_TABLE)
                .map_err(|error| corrupt(format!("checkpoint utxo table is missing: {error}")))?;
            let spent_table = read
                .open_table(SPENT_TABLE)
                .map_err(|error| corrupt(format!("checkpoint spent table is missing: {error}")))?;

            let mut entries = BTreeMap::new();
            let mut index = 0_u64;
            for row in utxo_table.iter().map_err(redb_error)? {
                let (key, value) = row.map_err(redb_error)?;
                if key.value() != index || index >= meta.utxo_count {
                    return Err(corrupt("checkpoint utxo rows are not contiguous"));
                }
                budget.logical(value.value().len())?;
                let (outpoint, entry) = decode_utxo_row(value.value())?;
                digest.field(DOMAIN_UTXO, value.value());
                authentication.field(DOMAIN_UTXO, value.value());
                if entries.insert(outpoint, entry).is_some() {
                    return Err(corrupt("checkpoint contains a duplicate utxo"));
                }
                index = index.saturating_add(1);
            }
            if index != meta.utxo_count {
                return Err(corrupt("checkpoint utxo count mismatch"));
            }

            let mut spent_outpoints = BTreeSet::new();
            let mut index = 0_u64;
            for row in spent_table.iter().map_err(redb_error)? {
                let (key, value) = row.map_err(redb_error)?;
                if key.value() != index || index >= meta.spent_count {
                    return Err(corrupt("checkpoint spent rows are not contiguous"));
                }
                budget.logical(value.value().len())?;
                let outpoint = decode_outpoint_row(value.value())?;
                digest.field(DOMAIN_SPENT, value.value());
                authentication.field(DOMAIN_SPENT, value.value());
                if !spent_outpoints.insert(outpoint) {
                    return Err(corrupt("checkpoint contains a duplicate spent outpoint"));
                }
                index = index.saturating_add(1);
            }
            if index != meta.spent_count {
                return Err(corrupt("checkpoint spent count mismatch"));
            }
            (entries, spent_outpoints)
        };

        let mut seen_transaction_ids = BTreeSet::new();
        let mut index = 0_u64;
        for row in seen_table.iter().map_err(redb_error)? {
            let (key, value) = row.map_err(redb_error)?;
            if key.value() != index || index >= meta.seen_count {
                return Err(corrupt("checkpoint seen rows are not contiguous"));
            }
            budget.logical(value.value().len())?;
            if ranked {
                budget.physical(value.value().len() + 8)?;
            }
            let transaction_id = decode_seen_row(value.value())?;
            digest.field(DOMAIN_SEEN, value.value());
            authentication.field(DOMAIN_SEEN, value.value());
            if !seen_transaction_ids.insert(transaction_id) {
                return Err(corrupt("checkpoint contains a duplicate seen transaction"));
            }
            index = index.saturating_add(1);
        }
        if index != meta.seen_count {
            return Err(corrupt("checkpoint seen count mismatch"));
        }

        let mut journal = VecDeque::new();
        let mut index = 0_u64;
        for row in journal_table.iter().map_err(redb_error)? {
            let (key, value) = row.map_err(redb_error)?;
            if key.value() != index || index >= meta.journal_count {
                return Err(corrupt("checkpoint journal rows are not contiguous"));
            }
            budget.logical(value.value().len())?;
            if ranked {
                budget.physical(value.value().len() + 8)?;
            }
            let (hash, undo) = decode_undo_row(value.value())?;
            digest.field(DOMAIN_JOURNAL, value.value());
            authentication.field(DOMAIN_JOURNAL, value.value());
            journal.push_back((hash, undo));
            index = index.saturating_add(1);
        }
        if index != meta.journal_count {
            return Err(corrupt("checkpoint journal count mismatch"));
        }

        digest.field(DOMAIN_META, &meta.encode(false, false)?);
        if digest.finish() != meta.digest {
            return Err(corrupt("checkpoint digest mismatch"));
        }
        authentication.field(DOMAIN_META, &meta.encode(true, false)?);
        if !authentication_tags_equal(authentication.finish(), expected_tag) {
            return Err(corrupt("checkpoint local provenance authentication failed"));
        }

        // Cheap structural invariants over the decoded state. They cost one
        // pass of integer arithmetic and reject a checkpoint whose supply or
        // membership cannot describe any valid chainstate, even if its digest
        // was recomputed consistently.
        let mut unspent_total = Amount::ZERO;
        for (outpoint, entry) in &entries {
            if spent_outpoints.contains(outpoint) {
                return Err(corrupt(
                    "checkpoint records an unspent outpoint as spent as well",
                ));
            }
            if entry.output.value == Amount::ZERO {
                return Err(corrupt("checkpoint contains a zero-value unspent output"));
            }
            if entry.block_height > meta.height {
                return Err(corrupt(
                    "checkpoint unspent output was created above the checkpoint height",
                ));
            }
            unspent_total = unspent_total
                .checked_add(entry.output.value)
                .ok_or_else(|| corrupt("checkpoint unspent total overflows"))?;
        }
        if unspent_total > meta.issued_subsidy || meta.issued_subsidy > self.params.max_money {
            return Err(corrupt("checkpoint supply invariants are violated"));
        }

        let utxos = UtxoSet::from_parts(
            entries,
            spent_outpoints,
            seen_transaction_ids,
            meta.issued_subsidy,
        );
        Ok(Some(CheckpointState {
            meta,
            utxos,
            journal,
        }))
    }

    pub(crate) fn read_checkpoint_meta(&self) -> Result<Option<CheckpointMeta>, StoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        Self::read_checkpoint_meta_in(&read)
    }

    fn read_checkpoint_meta_in(read: &redb::ReadTransaction) -> Result<Option<CheckpointMeta>, StoreError> {
        let table = match read.open_table(META_TABLE) {
            Ok(table) => table,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(redb_error(error)),
        };
        let Some(value) = table.get(META_KEY).map_err(redb_error)? else {
            return Ok(None);
        };
        Ok(Some(CheckpointMeta::decode(value.value())?))
    }

    /// Reconstructs a chain from an authenticated checkpoint plus the
    /// authoritative active blocks.
    ///
    /// The historical prefix is re-validated structurally and contextually
    /// (no UTXO application and no signature verification); the checkpoint
    /// supplies that state. Any authoritative block that fails validation is
    /// an error, never a fallback: a checkpoint must not conceal corruption in
    /// the block database. A checkpoint that is internally valid but does not
    /// describe the active chain is rejected with its blocks returned for full
    /// replay.
    pub(crate) fn chain_from_checkpoint(
        &self,
        checkpoint: CheckpointState,
        blocks: Vec<Block>,
        active_height: u64,
    ) -> Result<CheckpointLoad, StoreError> {
        let checkpoint_height = checkpoint.meta.height;
        if checkpoint_height > active_height {
            return Ok(CheckpointLoad::Rejected(
                "checkpoint height is above the active tip".to_owned(),
                blocks,
            ));
        }
        let checkpoint_index = usize::try_from(checkpoint_height)
            .map_err(|_| corrupt("checkpoint height does not fit this platform"))?;
        for index in 1..=checkpoint_index {
            validate_successor_with_history(&blocks[index], &blocks[..index], &self.params)?;
        }
        if blocks[checkpoint_index].hash() != checkpoint.meta.block_hash {
            return Ok(CheckpointLoad::Rejected(
                "checkpoint block is not on the active chain".to_owned(),
                blocks,
            ));
        }
        let expected_work = chain_work_score(&blocks[..=checkpoint_index]);
        if expected_work != checkpoint.meta.cumulative_work {
            return Ok(CheckpointLoad::Rejected(
                "checkpoint cumulative work does not match the active headers".to_owned(),
                blocks,
            ));
        }
        let journal_length = checkpoint.journal.len();
        if journal_length > checkpoint_index.saturating_add(1) {
            return Ok(CheckpointLoad::Rejected(
                "checkpoint journal extends before genesis".to_owned(),
                blocks,
            ));
        }
        let journal_start = checkpoint_index + 1 - journal_length;
        for (offset, (hash, _)) in checkpoint.journal.iter().enumerate() {
            if blocks[journal_start + offset].hash() != *hash {
                return Ok(CheckpointLoad::Rejected(
                    "checkpoint journal does not match the active ancestry".to_owned(),
                    blocks,
                ));
            }
        }
        // The suffix is validated exactly as full replay validates it; a
        // failure here is authoritative corruption and fails closed.
        let chain = Blockchain::resume_from_checkpoint(
            self.params.clone(),
            blocks,
            checkpoint_height,
            checkpoint.utxos,
            checkpoint.meta.cumulative_work,
            checkpoint.journal,
        )?;
        Ok(CheckpointLoad::Loaded(Box::new(chain)))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    use redb::Database;

    use super::*;
    use crate::{DevnetPolicy, NetworkParams, PublicKeyHash};

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gensye-checkpoint-test-{name}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn open(path: &Path) -> (ChainStore, Blockchain, Vec<Block>) {
        ChainStore::open(path, NetworkParams::devnet(), DevnetPolicy::default()).unwrap()
    }

    /// Builds `blocks` valid DEVNET tip extensions and durably commits each.
    fn build_chain(path: &Path, blocks: usize) -> (ChainStore, Blockchain) {
        let (store, mut chain, _) = open(path);
        let (_, recipient) = key1();
        for _ in 0..blocks {
            let block = chain.mine_to(recipient).unwrap().clone();
            store
                .commit_chain(&chain, std::slice::from_ref(&block))
                .unwrap();
        }
        (store, chain)
    }

    fn key1() -> (crate::KeyPair, PublicKeyHash) {
        let mut bytes = [0_u8; 32];
        bytes[31] = 1;
        let key = crate::KeyPair::from_secret_bytes(bytes).expect("fixture key");
        let recipient = crate::Address::from_public_key(
            NetworkParams::devnet().address_prefix,
            &key.public_key(),
        )
        .public_key_hash();
        (key, recipient)
    }

    #[test]
    fn checkpoint_key_loader_rejects_an_oversized_file_before_reading_it() {
        let path = temp_dir("oversized-key-file");
        fs::create_dir_all(&path).unwrap();
        let key = key_path(&path).unwrap();
        let oversized = vec![0_u8; MAX_CHECKPOINT_KEY_FILE_BYTES as usize + 1];
        fs::write(&key, oversized).unwrap();

        assert!(matches!(
            load_existing_checkpoint_key(&path),
            Err(StoreError::Checkpoint(reason)) if reason == "checkpoint key file exceeds its size limit"
        ));

        fs::remove_file(key).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_key_loader_rejects_a_symbolic_link() {
        let path = temp_dir("key-symlink");
        fs::create_dir_all(&path).unwrap();
        let target = path.join("unrelated");
        fs::write(&target, b"unchanged").unwrap();
        let key = key_path(&path).unwrap();
        std::os::unix::fs::symlink(&target, &key).unwrap();

        assert!(matches!(
            load_existing_checkpoint_key(&path),
            Err(StoreError::Checkpoint(reason)) if reason == "checkpoint key path is not a regular file"
        ));
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");

        fs::remove_file(key).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    /// Builds a chain whose blocks each spend one mature coinbase output, so
    /// the spent-outpoint and seen-transaction tables are populated and every
    /// block carries a signature that full replay must verify.
    fn build_chain_with_spends(path: &Path, blocks: usize) -> (ChainStore, Blockchain) {
        build_chain_with_spends_for_params(path, blocks, NetworkParams::devnet())
    }

    fn build_chain_with_spends_for_params(
        path: &Path,
        blocks: usize,
        params: NetworkParams,
    ) -> (ChainStore, Blockchain) {
        let (store, mut chain, _) =
            ChainStore::open(path, params.clone(), DevnetPolicy::for_network(&params)).unwrap();
        let (key, recipient) = key1();
        let wallet = crate::Wallet::from_key_pair(&params, key);
        for height in 1..=blocks as u64 {
            let mut transactions = Vec::new();
            if height >= 3 {
                let source_height = height - 2;
                let coinbase = &chain.blocks()[source_height as usize].transactions[0];
                let previous = coinbase.outputs[0].clone();
                let mut transaction = crate::Transaction {
                    version: crate::PROTOCOL_VERSION,
                    inputs: vec![crate::TxInput {
                        previous_output: Some(crate::OutPoint {
                            txid: coinbase.txid(),
                            output_index: 0,
                        }),
                        unlocking_data: Vec::new(),
                        sequence: u32::MAX,
                    }],
                    outputs: vec![crate::TxOutput {
                        value: previous
                            .value
                            .checked_sub(Amount::from_base_units(1_000))
                            .expect("fixture fee fits"),
                        recipient: recipient.as_bytes().to_vec(),
                    }],
                    lock_time: 0,
                };
                wallet
                    .sign_transaction(&mut transaction, std::slice::from_ref(&previous), &params)
                    .expect("fixture spend signs");
                transactions.push(transaction);
            }
            let block = chain
                .mine_transactions_to(recipient, transactions)
                .unwrap()
                .clone();
            store
                .commit_chain(&chain, std::slice::from_ref(&block))
                .unwrap();
        }
        (store, chain)
    }

    fn raw_db(path: &Path) -> Database {
        Database::open(path.join("gensye.redb")).unwrap()
    }

    fn flip_last_byte(db: &Database, table: &str, key: u64) {
        let write = db.begin_write().unwrap();
        match table {
            "utxo" => {
                let mut table = write.open_table(UTXO_TABLE).unwrap();
                let mut bytes = table.get(key).unwrap().unwrap().value().to_vec();
                *bytes.last_mut().unwrap() ^= 0x01;
                table.insert(key, bytes.as_slice()).unwrap();
            }
            "spent" => {
                let mut table = write.open_table(SPENT_TABLE).unwrap();
                let mut bytes = table.get(key).unwrap().unwrap().value().to_vec();
                *bytes.last_mut().unwrap() ^= 0x01;
                table.insert(key, bytes.as_slice()).unwrap();
            }
            "seen" => {
                let mut table = write.open_table(SEEN_TABLE).unwrap();
                let mut bytes = table.get(key).unwrap().unwrap().value().to_vec();
                *bytes.last_mut().unwrap() ^= 0x01;
                table.insert(key, bytes.as_slice()).unwrap();
            }
            "journal" => {
                let mut table = write.open_table(JOURNAL_TABLE).unwrap();
                let mut bytes = table.get(key).unwrap().unwrap().value().to_vec();
                *bytes.last_mut().unwrap() ^= 0x01;
                table.insert(key, bytes.as_slice()).unwrap();
            }
            other => panic!("unknown checkpoint table {other}"),
        }
        write.commit().unwrap();
    }

    fn mutate_meta(db: &Database, mutate: impl FnOnce(&mut CheckpointMeta)) {
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(META_TABLE).unwrap();
            let mut meta = CheckpointMeta::decode(table.get(META_KEY).unwrap().unwrap().value())
                .expect("published checkpoint meta decodes");
            mutate(&mut meta);
            let bytes = meta
                .encode(true, meta.authentication_tag.is_some())
                .unwrap();
            table.insert(META_KEY, bytes.as_slice()).unwrap();
        }
        write.commit().unwrap();
    }

    fn recompute_ordinary_digest_without_authentication(db: &Database) {
        let write = db.begin_write().unwrap();
        let mut digest = DigestState::new();
        {
            let table = write.open_table(UTXO_TABLE).unwrap();
            for row in table.iter().unwrap() {
                let (_, value) = row.unwrap();
                digest.field(DOMAIN_UTXO, value.value());
            }
        }
        {
            let table = write.open_table(SPENT_TABLE).unwrap();
            for row in table.iter().unwrap() {
                let (_, value) = row.unwrap();
                digest.field(DOMAIN_SPENT, value.value());
            }
        }
        {
            let table = write.open_table(SEEN_TABLE).unwrap();
            for row in table.iter().unwrap() {
                let (_, value) = row.unwrap();
                digest.field(DOMAIN_SEEN, value.value());
            }
        }
        {
            let table = write.open_table(JOURNAL_TABLE).unwrap();
            for row in table.iter().unwrap() {
                let (_, value) = row.unwrap();
                digest.field(DOMAIN_JOURNAL, value.value());
            }
        }
        {
            let mut table = write.open_table(META_TABLE).unwrap();
            let mut meta =
                CheckpointMeta::decode(table.get(META_KEY).unwrap().unwrap().value()).unwrap();
            digest.field(DOMAIN_META, &meta.encode(false, false).unwrap());
            meta.digest = digest.finish();
            let bytes = meta.encode(true, true).unwrap();
            table.insert(META_KEY, bytes.as_slice()).unwrap();
        }
        write.commit().unwrap();
    }

    fn journal_hashes(state: &CheckpointState) -> Vec<Hash256> {
        state.journal.iter().map(|(hash, _)| *hash).collect()
    }

    #[test]
    fn absent_checkpoint_reads_none() {
        let path = temp_dir("absent");
        let (store, _chain) = build_chain(&path, 2);
        assert_eq!(store.checkpoint_height().unwrap(), None);
        assert!(store.read_checkpoint().unwrap().is_none());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checkpoint_image_budget_rejects_a_row_past_the_limit() {
        let mut budget = ImageBudget {
            logical: MAX_CHECKPOINT_IMAGE_BYTES - HASH_BYTES as u64,
            ..ImageBudget::default()
        };
        budget.logical(HASH_BYTES).unwrap();
        assert!(budget.logical(1).is_err());
        assert_eq!(budget.logical, MAX_CHECKPOINT_IMAGE_BYTES);
    }

    #[test]
    fn checkpoint_round_trips_exact_state() {
        let path = temp_dir("round-trip");
        let (store, chain) = build_chain_with_spends(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        assert_eq!(
            checkpoint_image_size(false, chain.utxos(), &UtxoDelta::default(), chain.journal())
                .unwrap(),
            store.checkpoint_image_bytes().unwrap()
        );
        assert_eq!(store.checkpoint_height().unwrap(), Some(4));

        let state = store
            .read_checkpoint()
            .unwrap()
            .expect("checkpoint present");
        assert_eq!(state.meta.version, CHECKPOINT_VERSION);
        assert_eq!(state.meta.generation, 0);
        assert_eq!(state.meta.network_id, NetworkParams::devnet().network_id);
        assert_eq!(
            state.meta.genesis_hash,
            crate::chain::deterministic_genesis(&NetworkParams::devnet()).hash()
        );
        assert_eq!(state.meta.height, chain.height());
        assert_eq!(state.meta.block_hash, chain.tip().hash());
        assert_eq!(state.meta.cumulative_work, chain.cumulative_work());
        assert_eq!(state.meta.issued_subsidy, chain.utxos().issued_subsidy());
        assert_eq!(state.meta.utxo_count, chain.utxos().len() as u64);
        assert_eq!(state.meta.journal_count, chain.journal().len() as u64);
        assert_eq!(&state.utxos, chain.utxos());
        assert_eq!(journal_hashes(&state), {
            chain
                .journal()
                .iter()
                .map(|(hash, _)| *hash)
                .collect::<Vec<_>>()
        });
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn repeated_publication_replaces_state_and_increments_generation() {
        let path = temp_dir("replacement");
        let (store, chain) = build_chain(&path, 3);
        store.write_checkpoint_for_chain(&chain).unwrap();
        let recipient = PublicKeyHash::from_bytes([0x32; 20]);
        let (store, chain) = {
            let mut chain = chain;
            let block = chain.mine_to(recipient).unwrap().clone();
            store
                .commit_chain(&chain, std::slice::from_ref(&block))
                .unwrap();
            (store, chain)
        };
        store.write_checkpoint_for_chain(&chain).unwrap();
        let state = store.read_checkpoint().unwrap().unwrap();
        assert_eq!(state.meta.generation, 1);
        assert_eq!(state.meta.height, 4);
        assert_eq!(&state.utxos, chain.utxos());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn digest_detects_corruption_in_every_table() {
        for table in ["utxo", "spent", "seen", "journal"] {
            let path = temp_dir(&format!("corrupt-{table}"));
            let (store, chain) = build_chain_with_spends(&path, 4);
            store.write_checkpoint_for_chain(&chain).unwrap();
            drop(store);
            {
                let db = raw_db(&path);
                flip_last_byte(&db, table, 0);
            }
            let (store, _chain, _blocks) = open(&path);
            assert!(
                store.read_checkpoint().is_err(),
                "corruption in the {table} table must be rejected"
            );
            drop(store);
            fs::remove_dir_all(path).unwrap();
        }

        let path = temp_dir("corrupt-meta");
        let (store, chain) = build_chain(&path, 3);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        {
            let db = raw_db(&path);
            mutate_meta(&db, |meta| meta.height += 1);
        }
        let (store, _chain, _blocks) = open(&path);
        assert!(
            store.read_checkpoint().is_err(),
            "meta corruption must be rejected"
        );
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn recomputed_digest_cannot_authenticate_forged_consensus_state() {
        for attack in ["recipient", "spent", "seen", "subsidy", "journal"] {
            let path = temp_dir(&format!("forged-{attack}"));
            let (store, chain) = build_chain_with_spends(&path, 4);
            let replay = full_replay(&chain);
            store.write_checkpoint_for_chain(&chain).unwrap();
            drop(store);
            let db = raw_db(&path);
            match attack {
                "recipient" => {
                    let write = db.begin_write().unwrap();
                    {
                        let mut table = write.open_table(UTXO_TABLE).unwrap();
                        let bytes = table.get(0).unwrap().unwrap().value().to_vec();
                        let (outpoint, mut entry) = decode_utxo_row(&bytes).unwrap();
                        entry.output.recipient[0] ^= 1;
                        let mut forged = Vec::new();
                        push_outpoint(&mut forged, &outpoint);
                        push_entry_body(&mut forged, &entry).unwrap();
                        table.insert(0, forged.as_slice()).unwrap();
                    }
                    write.commit().unwrap();
                }
                "spent" => flip_last_byte(&db, "spent", 0),
                "seen" => flip_last_byte(&db, "seen", 0),
                "subsidy" => mutate_meta(&db, |meta| {
                    meta.issued_subsidy = meta
                        .issued_subsidy
                        .checked_add(Amount::from_base_units(1))
                        .unwrap();
                }),
                "journal" => flip_last_byte(&db, "journal", 0),
                _ => unreachable!(),
            }
            recompute_ordinary_digest_without_authentication(&db);
            drop(db);

            let (store, restored, _) = open(&path);
            assert_equivalent(&restored, &replay);
            let error = store.read_checkpoint().unwrap_err();
            assert!(
                error.to_string().contains("authentication"),
                "{attack} forgery with a recomputed digest reached fast restoration: {error}"
            );
            drop(store);
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn missing_wrong_and_foreign_local_secrets_force_full_replay() {
        let path = temp_dir("secret-boundary");
        let (mut store, chain) = build_chain_with_spends(&path, 4);
        let replay = full_replay(&chain);
        store.write_checkpoint_for_chain(&chain).unwrap();

        let correct_key = store.checkpoint_key.take().unwrap();
        assert!(
            store
                .read_checkpoint()
                .unwrap_err()
                .to_string()
                .contains("missing")
        );
        store.checkpoint_key = Some(Zeroizing::new([0x5a; CHECKPOINT_KEY_BYTES]));
        assert!(
            store
                .read_checkpoint()
                .unwrap_err()
                .to_string()
                .contains("authentication")
        );
        store.checkpoint_key = Some(correct_key);
        assert!(store.read_checkpoint().unwrap().is_some());
        drop(store);

        let copy = temp_dir("foreign-database");
        fs::create_dir_all(&copy).unwrap();
        fs::copy(path.join("gensye.redb"), copy.join("gensye.redb")).unwrap();
        let (copied_store, copied_chain, _) = open(&copy);
        assert_equivalent(&copied_chain, &replay);
        assert!(
            copied_store
                .read_checkpoint()
                .unwrap_err()
                .to_string()
                .contains("authentication")
        );
        copied_store
            .write_checkpoint_for_chain(&copied_chain)
            .unwrap();
        assert!(copied_store.read_checkpoint().unwrap().is_some());
        drop(copied_store);
        fs::remove_dir_all(copy).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn corrupt_external_secret_keeps_startup_on_full_replay() {
        let path = temp_dir("corrupt-external-secret");
        let (store, chain) = build_chain_with_spends(&path, 4);
        let replay = full_replay(&chain);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        fs::write(key_path(&path).unwrap(), b"not-a-valid-protected-key").unwrap();

        let (store, restored, _) = open(&path);
        assert_equivalent(&restored, &replay);
        assert!(store.checkpoint_key.is_none());
        assert!(store.read_checkpoint().is_err());
        assert!(store.write_checkpoint_for_chain(&restored).is_err());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn legacy_checkpoint_is_not_grandfathered_before_full_replay_enrollment() {
        let path = temp_dir("legacy-provenance");
        let (store, chain) = build_chain(&path, 3);
        let replay = full_replay(&chain);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        let db = raw_db(&path);
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(META_TABLE).unwrap();
            let mut meta =
                CheckpointMeta::decode(table.get(META_KEY).unwrap().unwrap().value()).unwrap();
            meta.version = 1;
            meta.authentication_tag = None;
            let bytes = meta.encode(true, false).unwrap();
            table.insert(META_KEY, bytes.as_slice()).unwrap();
        }
        write.commit().unwrap();
        drop(db);

        let (store, restored, _) = open(&path);
        assert_equivalent(&restored, &replay);
        assert!(store.read_checkpoint().is_err());
        store.write_checkpoint_for_chain(&restored).unwrap();
        assert!(store.read_checkpoint().unwrap().is_some());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let path = temp_dir("version");
        let (store, chain) = build_chain(&path, 2);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        {
            let db = raw_db(&path);
            mutate_meta(&db, |meta| meta.version = u32::MAX);
        }
        let (store, _chain, _blocks) = open(&path);
        let error = store.read_checkpoint().unwrap_err();
        assert!(error.to_string().contains("unsupported checkpoint version"));
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn network_and_genesis_mismatch_are_rejected() {
        let path = temp_dir("identity");
        let (store, chain) = build_chain(&path, 2);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        {
            let db = raw_db(&path);
            mutate_meta(&db, |meta| {
                meta.network_id = "gensye-other-devnet".to_owned()
            });
        }
        let (store, _chain, _blocks) = open(&path);
        assert!(store.read_checkpoint().is_err());
        drop(store);

        {
            let db = raw_db(&path);
            mutate_meta(&db, |meta| {
                meta.network_id = NetworkParams::devnet().network_id.to_owned();
                meta.genesis_hash = Hash256::from_bytes([0x55; 32]);
            });
        }
        let (store, _chain, _blocks) = open(&path);
        assert!(store.read_checkpoint().is_err());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn missing_and_truncated_rows_are_rejected() {
        let path = temp_dir("missing-row");
        let (store, chain) = build_chain_with_spends(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        {
            let db = raw_db(&path);
            let write = db.begin_write().unwrap();
            {
                let mut table = write.open_table(UTXO_TABLE).unwrap();
                table.remove(0).unwrap();
            }
            write.commit().unwrap();
        }
        let (store, _chain, _blocks) = open(&path);
        let error = store.read_checkpoint().unwrap_err();
        assert!(
            error.to_string().contains("not contiguous")
                || error.to_string().contains("count mismatch")
        );
        drop(store);
        fs::remove_dir_all(path).unwrap();

        let path = temp_dir("truncated-row");
        let (store, chain) = build_chain_with_spends(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        {
            let db = raw_db(&path);
            let write = db.begin_write().unwrap();
            {
                let mut table = write.open_table(JOURNAL_TABLE).unwrap();
                let bytes = table.get(0).unwrap().unwrap().value().to_vec();
                table.insert(0, &bytes[..bytes.len() - 1]).unwrap();
            }
            write.commit().unwrap();
        }
        let (store, _chain, _blocks) = open(&path);
        assert!(store.read_checkpoint().is_err());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn uncommitted_checkpoint_transaction_preserves_previous_generation() {
        let path = temp_dir("uncommitted");
        let (store, chain) = build_chain(&path, 3);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        {
            let db = raw_db(&path);
            let write = db.begin_write().unwrap();
            {
                let mut meta = write.open_table(META_TABLE).unwrap();
                let garbage = CheckpointMeta {
                    consensus_profile: Some(NetworkParams::devnet().checkpoint_consensus_profile()),
                    version: CHECKPOINT_VERSION,
                    generation: 99,
                    network_id: NetworkParams::devnet().network_id.to_owned(),
                    genesis_hash: Hash256::ZERO,
                    height: 99,
                    block_hash: Hash256::ZERO,
                    cumulative_work: WorkScore::ZERO,
                    issued_subsidy: Amount::ZERO,
                    utxo_count: 0,
                    spent_count: 0,
                    seen_count: 0,
                    journal_count: 0,
                    digest: Hash256::ZERO,
                    authentication_tag: Some(Hash256::ZERO),
                };
                let bytes = garbage.encode(true, true).unwrap();
                meta.insert(META_KEY, bytes.as_slice()).unwrap();
            }
            // Dropping the uncommitted transaction is exactly the boundary a
            // process interruption observes.
        }
        let (store, _chain, _blocks) = open(&path);
        let state = store.read_checkpoint().unwrap().unwrap();
        assert_eq!(state.meta.generation, 0);
        assert_eq!(state.meta.height, chain.height());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    /// Full consensus-state equality between a checkpoint-backed restart and a
    /// Genesis-to-tip full replay.
    fn assert_equivalent(checkpoint_chain: &Blockchain, replay: &Blockchain) {
        assert_eq!(checkpoint_chain.height(), replay.height());
        assert_eq!(checkpoint_chain.tip().hash(), replay.tip().hash());
        assert_eq!(checkpoint_chain.cumulative_work(), replay.cumulative_work());
        assert_eq!(checkpoint_chain.utxos(), replay.utxos());
        assert_eq!(
            checkpoint_chain.utxos().issued_subsidy(),
            replay.utxos().issued_subsidy()
        );
        assert_eq!(
            checkpoint_chain.reorg_journal_hashes(),
            replay.reorg_journal_hashes()
        );
        assert_eq!(
            checkpoint_chain
                .blocks()
                .iter()
                .map(Block::hash)
                .collect::<Vec<_>>(),
            replay.blocks().iter().map(Block::hash).collect::<Vec<_>>()
        );
    }

    fn full_replay(chain: &Blockchain) -> Blockchain {
        Blockchain::validated_from_blocks(NetworkParams::devnet(), chain.blocks().to_vec()).unwrap()
    }

    // R2-F1 uses tiny, genuinely admitted histories and the real close/open path.
    // Snapshots cover logical authoritative rows, not redb's physical bookkeeping.
    fn r2_f1_authoritative_rows(path: &Path) -> Vec<Vec<u8>> {
        let db = raw_db(path);
        let read = db.begin_read().unwrap();
        let mut rows = Vec::new();
        for definition in [
            super::super::META,
            super::super::BLOCKS,
            super::super::TRANSACTION_LOCATIONS,
        ] {
            let table = read.open_table(definition).unwrap();
            for row in table.iter().unwrap() {
                let (key, value) = row.unwrap();
                rows.push(key.value().as_bytes().to_vec());
                rows.push(value.value().to_vec());
            }
        }
        let table = read.open_table(super::super::ACTIVE).unwrap();
        for row in table.iter().unwrap() {
            let (key, value) = row.unwrap();
            rows.push(key.value().to_le_bytes().to_vec());
            rows.push(value.value().to_vec());
        }
        rows
    }

    fn r2_f1_open(
        path: &Path,
        params: &NetworkParams,
    ) -> Result<(ChainStore, Blockchain, Vec<Block>), StoreError> {
        ChainStore::open(path, params.clone(), DevnetPolicy::for_network(params))
    }

    /// Emit the actual old layout with a valid old digest and HMAC, rather
    /// than relying on malformed metadata to exercise legacy rejection.
    fn r2_f1_downgrade_checkpoint(store: &ChainStore, version: u32) {
        assert!(version == 1 || version == 2);
        let mut meta = store.read_checkpoint().unwrap().unwrap().meta;
        meta.version = version;
        meta.consensus_profile = None;
        let write = store.db.begin_write().unwrap();
        let mut digest = DigestState::new();
        let mut auth = AuthenticationState::new(store.checkpoint_key.as_ref().unwrap());
        for (definition, domain) in [
            (UTXO_TABLE, DOMAIN_UTXO),
            (SPENT_TABLE, DOMAIN_SPENT),
            (SEEN_TABLE, DOMAIN_SEEN),
            (JOURNAL_TABLE, DOMAIN_JOURNAL),
        ] {
            let table = write.open_table(definition).unwrap();
            for row in table.iter().unwrap() {
                let (_, value) = row.unwrap();
                digest.field(domain, value.value());
                auth.field(domain, value.value());
            }
        }
        digest.field(DOMAIN_META, &meta.encode(false, false).unwrap());
        meta.digest = digest.finish();
        auth.field(DOMAIN_META, &meta.encode(true, false).unwrap());
        // Version 1 predates local authentication; version 2 authenticates
        // everything except the newly introduced consensus-profile identity.
        meta.authentication_tag = (version == 2).then(|| auth.finish());
        {
            let mut table = write.open_table(META_TABLE).unwrap();
            table
                .insert(
                    META_KEY,
                    meta.encode(true, version == 2).unwrap().as_slice(),
                )
                .unwrap();
        }
        write.commit().unwrap();
    }

    #[test]
    fn r2_f1_compatible_pq_checkpoint_restores_across_restarts() {
        let path = temp_dir("r2-f1-compatible");
        let params = NetworkParams::post_quantum_devnet();
        let (store, chain) = build_chain_with_spends_for_params(&path, 4, params.clone());
        store.write_checkpoint_for_chain(&chain).unwrap();
        let checkpoint = store.read_checkpoint().unwrap().unwrap();
        assert_eq!(checkpoint.meta.version, 3);
        assert_eq!(
            checkpoint.meta.consensus_profile,
            Some(params.checkpoint_consensus_profile())
        );
        assert!(matches!(
            store
                .chain_from_checkpoint(checkpoint, chain.blocks().to_vec(), chain.height())
                .unwrap(),
            CheckpointLoad::Loaded(_)
        ));
        drop(store);
        for _ in 0..2 {
            let (store, recovered, _) = r2_f1_open(&path, &params).unwrap();
            assert!(store.read_checkpoint().unwrap().is_some());
            assert_equivalent(&recovered, &chain);
        }
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn r2_f1_changed_state_c_matches_full_replay_and_preserves_history() {
        // The exact public-library reproducer: height 3, B=1, C=None -> C=2.
        for version in [1, 2, 3] {
            for checkpoint in [false, true] {
                let path = temp_dir("r2-f1-state-c");
                let old = NetworkParams::post_quantum_devnet();
                let (store, mut chain, _) = r2_f1_open(&path, &old).unwrap();
                for _ in 0..3 {
                    let block = chain.mine_to(key1().1).unwrap().clone();
                    store.commit_chain(&chain, &[block]).unwrap();
                }
                let mut changed = old.clone();
                changed.post_quantum_new_output_activation_height = Some(2);
                assert!(changed.post_quantum_configuration_is_valid());
                assert_eq!(
                    chain.genesis_hash(),
                    Blockchain::new(changed.clone()).genesis_hash()
                );
                assert!(
                    crate::validate_node_config(&crate::NodeConfig {
                        params: changed.clone(),
                        policy: DevnetPolicy::for_network(&changed),
                        ..crate::NodeConfig::default()
                    })
                    .is_ok()
                );
                let expected =
                    Blockchain::validated_from_blocks(changed.clone(), chain.blocks().to_vec())
                        .unwrap_err()
                        .to_string();
                assert!(expected.contains("post-quantum ownership"));
                if checkpoint {
                    store.write_checkpoint_for_chain(&chain).unwrap();
                    if version < 3 {
                        r2_f1_downgrade_checkpoint(&store, version);
                    }
                }
                drop(store);
                let before = r2_f1_authoritative_rows(&path);
                for _ in 0..2 {
                    let error = match r2_f1_open(&path, &changed) {
                        Ok(_) => panic!("checkpoint accepted history rejected by full replay"),
                        Err(error) => error.to_string(),
                    };
                    assert!(error.contains(&expected), "{error} != {expected}");
                    assert_eq!(before, r2_f1_authoritative_rows(&path));
                }
                let (store, recovered, _) = r2_f1_open(&path, &old).unwrap();
                assert_equivalent(&recovered, &chain);
                drop(store);
                fs::remove_dir_all(path).unwrap();
            }
        }
    }

    #[test]
    fn r2_f1_changed_b_c_d_and_budgets_replay_valid_history() {
        let old = NetworkParams::post_quantum_devnet();
        let mut profiles = Vec::new();
        let mut b = old.clone();
        b.post_quantum_activation_height = Some(2);
        profiles.push(b);
        let mut c = old.clone();
        c.post_quantum_new_output_activation_height = Some(10);
        profiles.push(c.clone());
        c.post_quantum_mandatory_spending_activation_height = Some(12);
        profiles.push(c);
        let mut tx = old.clone();
        tx.max_post_quantum_inputs = 4;
        profiles.push(tx);
        let mut block = old.clone();
        block.max_post_quantum_inputs_per_block = 8;
        profiles.push(block);
        for changed in profiles {
            assert!(changed.post_quantum_configuration_is_valid());
            let path = temp_dir("r2-f1-valid-fallback");
            let (store, chain) = build_chain_with_spends_for_params(&path, 4, old.clone());
            store.write_checkpoint_for_chain(&chain).unwrap();
            let replay =
                Blockchain::validated_from_blocks(changed.clone(), chain.blocks().to_vec())
                    .unwrap();
            drop(store);
            let before = r2_f1_authoritative_rows(&path);
            for _ in 0..2 {
                let (store, recovered, _) = r2_f1_open(&path, &changed).unwrap();
                assert!(
                    store
                        .read_checkpoint()
                        .unwrap_err()
                        .to_string()
                        .contains("consensus profile mismatch")
                );
                assert_equivalent(&recovered, &replay);
            }
            assert_eq!(before, r2_f1_authoritative_rows(&path));
            let (store, recovered, _) = r2_f1_open(&path, &changed).unwrap();
            store.write_checkpoint_for_chain(&recovered).unwrap();
            drop(store);
            let (store, recovered, _) = r2_f1_open(&path, &changed).unwrap();
            assert!(store.read_checkpoint().unwrap().is_some());
            assert_equivalent(&recovered, &replay);
            drop(store);
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn r2_f1_legacy_valid_history_requires_replay_before_v3_publication() {
        for version in [1, 2] {
            let path = temp_dir("r2-f1-legacy-valid");
            let params = NetworkParams::post_quantum_devnet();
            let (store, chain) = build_chain_with_spends_for_params(&path, 4, params.clone());
            store.write_checkpoint_for_chain(&chain).unwrap();
            r2_f1_downgrade_checkpoint(&store, version);
            drop(store);
            let (store, recovered, _) = r2_f1_open(&path, &params).unwrap();
            assert!(
                store
                    .read_checkpoint()
                    .unwrap_err()
                    .to_string()
                    .contains("unsupported checkpoint version")
            );
            assert_equivalent(&recovered, &chain);
            store.write_checkpoint_for_chain(&recovered).unwrap();
            drop(store);
            let (store, recovered, _) = r2_f1_open(&path, &params).unwrap();
            assert!(store.read_checkpoint().unwrap().is_some());
            assert_equivalent(&recovered, &chain);
            drop(store);
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn r2_f1_non_pq_maturity_change_cannot_reuse_cached_state() {
        let path = temp_dir("r2-f1-maturity");
        let (store, chain) = build_chain_with_spends(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        let mut changed = chain.params().clone();
        changed.coinbase_maturity = 3;
        assert_eq!(
            chain.params().post_quantum_consensus_profile(),
            changed.post_quantum_consensus_profile()
        );
        assert!(
            Blockchain::validated_from_blocks(changed.clone(), chain.blocks().to_vec()).is_err()
        );
        drop(store);
        let before = r2_f1_authoritative_rows(&path);
        for _ in 0..2 {
            assert!(r2_f1_open(&path, &changed).is_err());
        }
        assert_eq!(before, r2_f1_authoritative_rows(&path));
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn r2_f1_profile_identity_is_authenticated_and_cannot_be_relabelled() {
        let path = temp_dir("r2-f1-profile-authentication");
        let old = NetworkParams::post_quantum_devnet();
        let (store, chain) = build_chain_with_spends_for_params(&path, 4, old.clone());
        store.write_checkpoint_for_chain(&chain).unwrap();
        let mut changed = old.clone();
        changed.post_quantum_new_output_activation_height = Some(10);
        let changed_chain =
            Blockchain::validated_from_blocks(changed.clone(), chain.blocks().to_vec()).unwrap();
        assert!(
            store
                .write_checkpoint_for_chain(&changed_chain)
                .unwrap_err()
                .to_string()
                .contains("publication consensus profile mismatch")
        );
        drop(store);
        {
            let db = raw_db(&path);
            mutate_meta(&db, |meta| {
                meta.consensus_profile = Some(changed.checkpoint_consensus_profile())
            });
            recompute_ordinary_digest_without_authentication(&db);
        }
        let (store, recovered, _) = r2_f1_open(&path, &changed).unwrap();
        assert!(
            store
                .read_checkpoint()
                .unwrap_err()
                .to_string()
                .contains("local provenance authentication failed")
        );
        assert_equivalent(&recovered, &changed_chain);
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    /// Signs a transaction spending output zero of `coinbase_height`'s coinbase.
    fn signed_coinbase_spend(
        chain: &Blockchain,
        coinbase_height: u64,
        fee: u64,
        wallet: &crate::Wallet,
        recipient: PublicKeyHash,
        params: &NetworkParams,
    ) -> crate::Transaction {
        let coinbase = &chain.blocks()[coinbase_height as usize].transactions[0];
        let previous = coinbase.outputs[0].clone();
        let mut transaction = crate::Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![crate::TxInput {
                previous_output: Some(crate::OutPoint {
                    txid: coinbase.txid(),
                    output_index: 0,
                }),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![crate::TxOutput {
                value: previous
                    .value
                    .checked_sub(Amount::from_base_units(fee))
                    .expect("fixture fee fits"),
                recipient: recipient.as_bytes().to_vec(),
            }],
            lock_time: 0,
        };
        wallet
            .sign_transaction(&mut transaction, std::slice::from_ref(&previous), params)
            .expect("fixture spend signs");
        transaction
    }

    #[test]
    fn checkpoint_restart_at_tip_matches_full_replay() {
        let path = temp_dir("tip-restart");
        let (store, chain) = build_chain_with_spends(&path, 5);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        assert_eq!(store.checkpoint_height().unwrap(), Some(5));
        let replay = full_replay(&resumed);
        assert_equivalent(&resumed, &replay);
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checkpoint_restart_replays_uncheckpointed_suffix() {
        let path = temp_dir("suffix-restart");
        let (store, mut chain) = build_chain_with_spends(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        let (_, recipient) = key1();
        for _ in 0..3 {
            let block = chain.mine_to(recipient).unwrap().clone();
            store
                .commit_chain(&chain, std::slice::from_ref(&block))
                .unwrap();
        }
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        assert_eq!(store.checkpoint_height().unwrap(), Some(4));
        assert_eq!(resumed.height(), 7);
        let replay = full_replay(&resumed);
        assert_equivalent(&resumed, &replay);
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn stale_checkpoint_after_reorg_falls_back_to_full_replay() {
        let path = temp_dir("stale-reorg");
        let (store, chain) = build_chain_with_spends(&path, 3);
        store.write_checkpoint_for_chain(&chain).unwrap();

        // A competing branch at the same height with different blocks.
        let mut branch = Blockchain::new(NetworkParams::devnet());
        for _ in 0..3 {
            branch
                .mine_to(PublicKeyHash::from_bytes([0x77; 20]))
                .unwrap();
        }
        assert_ne!(branch.tip().hash(), chain.tip().hash());
        store.commit_chain(&branch, branch.blocks()).unwrap();
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        // The checkpoint is internally valid but describes the replaced branch.
        assert!(store.read_checkpoint().unwrap().is_some());
        let replay = full_replay(&resumed);
        assert_equivalent(&resumed, &replay);
        assert_eq!(resumed.tip().hash(), branch.tip().hash());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checkpoint_above_a_shorter_tip_is_rejected() {
        let path = temp_dir("above-tip");
        let (store, chain) = build_chain_with_spends(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        let shorter = Blockchain::new(NetworkParams::devnet());
        store.commit_chain(&shorter, shorter.blocks()).unwrap();
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        assert_eq!(resumed.height(), 0);
        // The checkpoint row itself is still present and decodable.
        assert_eq!(store.checkpoint_height().unwrap(), Some(4));
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checkpoint_does_not_conceal_authoritative_block_corruption() {
        let path = temp_dir("block-corruption");
        let (store, chain) = build_chain_with_spends(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        let corrupted_hash = chain.blocks()[2].hash().to_hex();
        drop(store);
        {
            let db = raw_db(&path);
            let write = db.begin_write().unwrap();
            {
                let mut table = write.open_table(super::super::BLOCKS).unwrap();
                let mut bytes = table
                    .get(corrupted_hash.as_str())
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec();
                let middle = bytes.len() / 2;
                bytes[middle] ^= 0x01;
                table
                    .insert(corrupted_hash.as_str(), bytes.as_slice())
                    .unwrap();
            }
            write.commit().unwrap();
        }
        let result = ChainStore::open(&path, NetworkParams::devnet(), DevnetPolicy::default());
        assert!(
            result.is_err(),
            "a corrupt authoritative block must fail closed even with a checkpoint"
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn historical_membership_rejections_survive_checkpoint_restart() {
        let path = temp_dir("membership");
        let (store, chain) = build_chain_with_spends(&path, 5);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        let params = NetworkParams::devnet();
        // Block three spends the coinbase of block one.
        let spend = resumed.blocks()[3].transactions[1].clone();
        assert!(matches!(
            resumed.utxos().transaction_fee(&spend, 6, &params),
            Err(crate::TransactionError::DuplicateTransactionId(_))
        ));

        let (key, recipient) = key1();
        let wallet = crate::Wallet::from_key_pair(&params, key);
        let source = resumed.blocks()[1].transactions[0].outputs[0].clone();
        let outpoint = spend.inputs[0].previous_output.clone().unwrap();
        let mut double_spend = crate::Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![crate::TxInput {
                previous_output: Some(outpoint.clone()),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![crate::TxOutput {
                value: source
                    .value
                    .checked_sub(Amount::from_base_units(2_000))
                    .expect("fixture fee fits"),
                recipient: recipient.as_bytes().to_vec(),
            }],
            lock_time: 0,
        };
        wallet
            .sign_transaction(&mut double_spend, std::slice::from_ref(&source), &params)
            .expect("double spend signs");
        assert!(matches!(
            resumed.utxos().transaction_fee(&double_spend, 6, &params),
            Err(crate::TransactionError::AlreadySpent(_))
        ));
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn coinbase_maturity_survives_checkpoint_restart() {
        let path = temp_dir("maturity");
        let (store, chain) = build_chain(&path, 4);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        let params = NetworkParams::devnet();
        let (key, recipient) = key1();
        let wallet = crate::Wallet::from_key_pair(&params, key);
        // DEVNET maturity is two: a coinbase at height h is spendable at h+2.
        let mature = signed_coinbase_spend(&resumed, 2, 1_000, &wallet, recipient, &params);
        assert!(resumed.utxos().transaction_fee(&mature, 5, &params).is_ok());
        let immature = signed_coinbase_spend(&resumed, 4, 1_000, &wallet, recipient, &params);
        assert!(matches!(
            resumed.utxos().transaction_fee(&immature, 5, &params),
            Err(crate::TransactionError::ImmatureCoinbase { .. })
        ));
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checkpoint_digest_is_identical_after_restart_round_trip() {
        let path = temp_dir("digest-round-trip");
        let (store, chain) = build_chain_with_spends(&path, 6);
        store.write_checkpoint_for_chain(&chain).unwrap();
        let original = store.read_checkpoint().unwrap().unwrap().meta.digest;
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        let second_path = temp_dir("digest-second");
        let (second, _genesis) = build_chain(&second_path, 0);
        second.write_checkpoint_for_chain(&resumed).unwrap();
        let redone = second.read_checkpoint().unwrap().unwrap().meta.digest;
        assert_eq!(
            original, redone,
            "a checkpoint re-derived from restored state must encode byte-identically"
        );
        drop(second);
        drop(store);
        fs::remove_dir_all(path).unwrap();
        fs::remove_dir_all(second_path).unwrap();
    }

    #[test]
    fn injected_checkpoint_failure_preserves_previous_generation() {
        let path = temp_dir("injected-failure");
        let (store, chain) = build_chain(&path, 3);
        store.write_checkpoint_for_chain(&chain).unwrap();
        let (_, recipient) = key1();
        let mut extended = chain;
        let block = extended.mine_to(recipient).unwrap().clone();
        store
            .commit_chain(&extended, std::slice::from_ref(&block))
            .unwrap();

        store.fail_next_checkpoint();
        assert!(store.write_checkpoint_for_chain(&extended).is_err());
        let state = store.read_checkpoint().unwrap().unwrap();
        assert_eq!(state.meta.generation, 0);
        assert_eq!(state.meta.height, 3);
        drop(store);

        // The store still loads the extended tip through the older checkpoint.
        let (store, resumed, _blocks) = open(&path);
        assert_eq!(resumed.height(), 4);
        assert_eq!(store.checkpoint_height().unwrap(), Some(3));
        assert_equivalent(&resumed, &full_replay(&resumed));
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn repeated_checkpoint_restart_cycles_stay_equivalent() {
        let path = temp_dir("cycles");
        let (store, chain) = build_chain_with_spends(&path, 3);
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        for round in 0..4 {
            if round % 2 == 1 {
                // Corrupt the published checkpoint: the restart must fall back
                // to full replay and still reproduce the exact state.
                let db = raw_db(&path);
                flip_last_byte(&db, "utxo", 0);
                drop(db);
            }
            let (store, mut resumed, _blocks) = open(&path);
            let replay = full_replay(&resumed);
            assert_equivalent(&resumed, &replay);
            let (_, recipient) = key1();
            let block = resumed.mine_to(recipient).unwrap().clone();
            store
                .commit_chain(&resumed, std::slice::from_ref(&block))
                .unwrap();
            store.write_checkpoint_for_chain(&resumed).unwrap();
            assert_eq!(store.checkpoint_height().unwrap(), Some(resumed.height()));
            drop(store);
        }
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn checkpoint_restart_preserves_journal_coverage_boundaries() {
        let path = temp_dir("journal-boundary");
        let (store, chain) = build_chain(&path, 70);
        store.write_checkpoint_for_chain(&chain).unwrap();
        assert_eq!(
            chain.journal().len(),
            crate::chain::MAX_INCREMENTAL_REORG_DEPTH
        );
        drop(store);

        let (store, resumed, _blocks) = open(&path);
        assert_eq!(
            resumed.journal().len(),
            crate::chain::MAX_INCREMENTAL_REORG_DEPTH
        );
        assert!(resumed.undos_to_ancestor(70 - 63).is_some());
        assert!(resumed.undos_to_ancestor(70 - 64).is_some());
        assert!(resumed.undos_to_ancestor(70 - 65).is_none());
        let replay = full_replay(&resumed);
        assert_eq!(
            resumed.reorg_journal_hashes(),
            replay.reorg_journal_hashes()
        );
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    /// A checkpoint whose journal names blocks that are not on the active
    /// ancestry must be rejected even though its digest is internally valid.
    #[test]
    fn fabricated_journal_ancestry_is_rejected() {
        let path = temp_dir("journal-ancestry");
        let (store, chain) = build_chain_with_spends(&path, 4);
        let empty = UtxoDelta::default();
        let mut journal: VecDeque<(Hash256, UtxoUndo)> = VecDeque::new();
        for (_, undo) in chain.journal() {
            journal.push_back((Hash256::ZERO, undo.clone()));
        }
        assert_eq!(journal.len(), chain.journal().len());
        store
            .publish_checkpoint(
                CheckpointClaim {
                    height: 4,
                    block_hash: chain.tip().hash(),
                    cumulative_work: chain.cumulative_work(),
                    issued_subsidy: chain.utxos().issued_subsidy(),
                },
                chain.utxos(),
                &empty,
                &journal,
            )
            .unwrap();
        // Internally valid: only the active-ancestry cross-check can reject it.
        assert!(store.read_checkpoint().unwrap().is_some());
        drop(store);
        let (store, resumed, _blocks) = open(&path);
        assert_eq!(resumed.height(), 4);
        assert_equivalent(&resumed, &full_replay(&resumed));
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    /// A checkpoint whose metadata is internally consistent but disagrees with
    /// the authoritative headers (wrong chainwork) must be rejected, and a
    /// checkpoint whose supply cannot describe any valid chainstate must be
    /// rejected by the structural invariants â€” never silently accepted.
    #[test]
    fn fabricated_work_and_supply_are_rejected() {
        let path = temp_dir("work-cross-check");
        let (store, chain) = build_chain_with_spends(&path, 4);
        let empty = UtxoDelta::default();
        store
            .publish_checkpoint(
                CheckpointClaim {
                    height: 4,
                    block_hash: chain.tip().hash(),
                    cumulative_work: WorkScore::ZERO,
                    issued_subsidy: chain.utxos().issued_subsidy(),
                },
                chain.utxos(),
                &empty,
                chain.journal(),
            )
            .unwrap();
        // The digest is valid for exactly this image, so only the header
        // cross-check can reject it.
        assert!(store.read_checkpoint().unwrap().is_some());
        drop(store);
        let (store, resumed, _blocks) = open(&path);
        assert_eq!(resumed.height(), 4);
        assert_equivalent(&resumed, &full_replay(&resumed));
        drop(store);
        fs::remove_dir_all(path).unwrap();

        for subsidy in [Amount::ZERO, Amount::from_base_units(u64::MAX)] {
            let path = temp_dir("supply-cross-check");
            let (store, chain) = build_chain_with_spends(&path, 4);
            let empty = UtxoDelta::default();
            store
                .publish_checkpoint(
                    CheckpointClaim {
                        height: 4,
                        block_hash: chain.tip().hash(),
                        cumulative_work: chain.cumulative_work(),
                        issued_subsidy: subsidy,
                    },
                    chain.utxos(),
                    &empty,
                    chain.journal(),
                )
                .unwrap();
            let error = store.read_checkpoint().unwrap_err();
            assert!(
                error.to_string().contains("supply invariants"),
                "an impossible issued subsidy must be rejected: {error}"
            );
            drop(store);
            let (store, resumed, _blocks) = open(&path);
            assert_eq!(resumed.height(), 4);
            assert_equivalent(&resumed, &full_replay(&resumed));
            drop(store);
            fs::remove_dir_all(path).unwrap();
        }
    }
}
