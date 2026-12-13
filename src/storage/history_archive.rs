//! Bounded, opt-in archives of exact active-chain snapshots.

use super::{ACTIVE, BLOCKS, ChainStore, KEY_GENESIS, META, StoreError, hash_meta, redb_error};
use crate::{
    Block, Hash256, Transaction,
    archive::{
        self, Error, Hash, MAX_OBJECT_BYTES, Result, SortBudget,
        blocks::{self, MAX_BLOCKS},
        location::{self, BlockLocation, Difference, Location, LocationArchive},
        recovery::ArchiveIdentity,
        wire,
    },
    compression::stream::{Policy, Stats},
    merkle_root,
    network::decode_block,
};
use redb::ReadableTable;
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"GSCIDX\x01\0";
const MANIFEST_BYTES: u64 = 160;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveRange {
    pub first: u64,
    pub last: u64,
}

impl ArchiveRange {
    fn len(self) -> Result<u64> {
        let count = self
            .last
            .checked_sub(self.first)
            .and_then(|span| span.checked_add(1))
            .ok_or(Error::Format("archive height range"))?;
        if count > MAX_BLOCKS {
            return Err(Error::Limit("archive height range"));
        }
        Ok(count)
    }
}

#[derive(Debug)]
pub struct IndexReceipt {
    /// Keep this identity from local construction for authenticated cold reopen.
    pub identity: ArchiveIdentity,
    pub range: ArchiveRange,
    pub end_block: Hash256,
    pub stats: location::BuildStats,
}

#[derive(Clone, Copy)]
struct Manifest {
    range: ArchiveRange,
    network: Hash,
    anchor: Hash256,
    rows: u64,
    encoded: u64,
}

impl Manifest {
    fn encode(self) -> Result<[u8; MANIFEST_BYTES as usize]> {
        let mut bytes = [0; MANIFEST_BYTES as usize];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..40].copy_from_slice(&self.network);
        bytes[40..72].copy_from_slice(self.anchor.as_bytes());
        for (offset, value) in [
            (72, self.range.first),
            (80, self.range.last),
            (88, self.rows),
            (96, self.encoded),
            (104, wire::mul(self.rows, Location::ROW_BYTES as u64)?),
        ] {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        let checksum = wire::digest(&[&bytes[..128]]);
        bytes[128..].copy_from_slice(&checksum);
        Ok(bytes)
    }

    fn decode(bytes: &[u8; MANIFEST_BYTES as usize], length: u64) -> Result<Self> {
        let result = Self {
            network: wire::field(bytes, 8),
            anchor: Hash256::from_bytes(wire::field(bytes, 40)),
            range: ArchiveRange {
                first: wire::u64_at(bytes, 72),
                last: wire::u64_at(bytes, 80),
            },
            rows: wire::u64_at(bytes, 88),
            encoded: wire::u64_at(bytes, 96),
        };
        if &bytes[..8] != MAGIC
            || bytes[112..128] != [0; 16]
            || result.rows < result.range.len()?
            || result.rows > archive::MAX_ROWS
            || wire::add(result.encoded, MANIFEST_BYTES)? != length
            || wire::u64_at(bytes, 104) != wire::mul(result.rows, Location::ROW_BYTES as u64)?
            || wire::digest(&[&bytes[..128]]) != wire::field(bytes, 128)
        {
            return Err(Error::Format("native location manifest"));
        }
        Ok(result)
    }

    fn scope(self) -> Hash {
        wire::digest(&[
            b"Gensye/archive/active-location/v1",
            &self.network,
            self.anchor.as_bytes(),
            &self.range.first.to_le_bytes(),
            &self.range.last.to_le_bytes(),
        ])
    }

    fn check_active(self, active: &impl ReadableTable<u64, &'static [u8]>) -> Result<()> {
        if active_hash(active, self.range.last)? != self.anchor {
            return Err(Error::Incompatible("stale active-chain archive generation"));
        }
        Ok(())
    }
}

fn active_hash(active: &impl ReadableTable<u64, &'static [u8]>, height: u64) -> Result<Hash256> {
    let key = active
        .get(height)
        .map_err(redb_error)?
        .ok_or(Error::Incompatible(
            "archive range is outside the active chain",
        ))?;
    Ok(Hash256::from_bytes(
        key.value()
            .try_into()
            .map_err(|_| StoreError::Corrupt("active hash length"))?,
    ))
}

fn index_path(directory: &Path, identity: ArchiveIdentity) -> PathBuf {
    let hash = Hash256::from_bytes(identity.sha256);
    directory.join(format!("gensye-history-v1-{hash}.loc"))
}

fn network_identity(store: &ChainStore, read: &redb::ReadTransaction, height: u64) -> Result<Hash> {
    let meta = read.open_table(META).map_err(redb_error)?;
    let genesis = hash_meta(&meta, KEY_GENESIS)?;
    Ok(wire::digest(&[
        b"Gensye/archive/network/v1",
        genesis.as_bytes(),
        store.params.checkpoint_profile_at_height(height).as_bytes(),
        store.params.network_id.as_bytes(),
    ]))
}

fn decode_native(store: &ChainStore, bytes: &[u8], hash: Hash256, height: u64) -> Result<Block> {
    let block = decode_block(bytes, &store.params, &store.policy)?;
    if block.hash() != hash
        || block.header.height != height
        || block.transactions.is_empty()
        || block.header.merkle_root != merkle_root(&block.transactions)
    {
        return Err(Error::Integrity("native archived block identity/body"));
    }
    Ok(block)
}

/// Walk exactly the native block framing after the ordinary decoder validated
/// it. Each ordinal and byte interval is calculated from its native tx length.
fn transaction_ranges(
    block: &Block,
    encoded_length: usize,
) -> impl Iterator<Item = Result<(u64, u64)>> + '_ {
    let mut offset = block.header.consensus_encode().len() as u64 + 4;
    block
        .transactions
        .iter()
        .enumerate()
        .map(move |(position, tx)| {
            let length = tx.encoded_len_checked().ok_or(Error::Overflow)? as u64;
            let start = wire::add(offset, 4)?;
            offset = wire::add(start, length)?;
            if offset > encoded_length as u64
                || (position + 1 == block.transactions.len() && offset != encoded_length as u64)
            {
                return Err(Error::Integrity("native block transaction offset"));
            }
            Ok((start, length))
        })
}

fn rows_for_block(
    block: &Block,
    encoded_length: usize,
) -> impl Iterator<Item = Result<Location>> + '_ {
    let location = BlockLocation {
        height: block.header.height,
        block: *block.hash().as_bytes(),
    };
    block
        .transactions
        .iter()
        .zip(transaction_ranges(block, encoded_length))
        .enumerate()
        .map(move |(position, (tx, range))| {
            let (offset, length) = range?;
            Ok(Location {
                txid: *tx.txid().as_bytes(),
                block: location,
                position: position as u64,
                offset,
                length,
            })
        })
}

impl ChainStore {
    /// Build and verify an immutable active-chain range in one redb snapshot.
    /// Only content-addressed files in the supplied auxiliary directory are
    /// published; a failed build leaves all committed generations accessible.
    pub fn build_history_index(
        &self,
        directory: &Path,
        range: ArchiveRange,
        budget: SortBudget,
    ) -> Result<IndexReceipt> {
        let _operation = archive::begin_operation()?;
        let count = range.len()?;
        let read = self.db.begin_read().map_err(redb_error)?;
        let active = read.open_table(ACTIVE).map_err(redb_error)?;
        let bodies = read.open_table(BLOCKS).map_err(redb_error)?;
        let manifest = Manifest {
            range,
            network: network_identity(self, &read, range.last)?,
            anchor: active_hash(&active, range.last)?,
            rows: 0,
            encoded: 0,
        };
        let mut staged = tempfile::NamedTempFile::new_in(directory)?;
        let mut heights = range.first..=range.last;
        let mut pending = Vec::new().into_iter();
        let rows = std::iter::from_fn(|| {
            loop {
                if let Some(row) = pending.next() {
                    return Some(Ok(row));
                }
                let height = heights.next()?;
                let one_block = || -> Result<Vec<Location>> {
                    let hash = active_hash(&active, height)?;
                    let stored = bodies
                        .get(hash.to_hex().as_str())
                        .map_err(redb_error)?
                        .ok_or(StoreError::MissingBlock(hash))?;
                    let bytes = stored.value();
                    let block = decode_native(self, bytes, hash, height)?;
                    let mut rows = Vec::new();
                    rows.try_reserve_exact(block.transactions.len())
                        .map_err(|_| Error::Resource("native block location rows"))?;
                    for row in rows_for_block(&block, bytes.len()) {
                        rows.push(row?);
                    }
                    Ok(rows)
                };
                match one_block() {
                    Ok(rows) => pending = rows.into_iter(),
                    Err(error) => return Some(Err(error)),
                }
            }
        });
        let stats = location::build(
            rows,
            manifest.scope(),
            staged.as_file_mut(),
            directory,
            budget,
        )?;
        if stats.blocks != count {
            return Err(Error::Integrity("native archive block coverage"));
        }
        let manifest = Manifest {
            rows: stats.rows,
            encoded: stats.archive_bytes,
            ..manifest
        };
        staged.seek(SeekFrom::Start(stats.archive_bytes))?;
        staged.write_all(&manifest.encode()?)?;
        let identity = ArchiveIdentity::from_source(staged.as_file_mut())?;
        read_index(staged.as_file_mut(), identity)?.1.verify()?;
        staged.as_file().sync_all()?;
        drop(bodies);
        drop(active);
        drop(read);

        let destination = index_path(directory, identity);
        let existing = match File::open(&destination) {
            Ok(file) => {
                read_index(BufReader::new(file), identity)?;
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        // Hold the canonical writer only for the final boundary check and rename.
        let check = self.db.begin_write().map_err(redb_error)?;
        manifest.check_active(&check.open_table(ACTIVE).map_err(redb_error)?)?;
        if !existing {
            wire::publish_new(staged, &destination)?;
        }
        drop(check);
        Ok(IndexReceipt {
            identity,
            range,
            end_block: manifest.anchor,
            stats,
        })
    }

    /// Reopen a locally constructed immutable generation using its independent
    /// receipt. Stale ranges fail closed, including with a previously opened reader.
    pub fn open_history_index(
        &self,
        directory: &Path,
        identity: ArchiveIdentity,
    ) -> Result<HistoryArchive<'_>> {
        let _operation = archive::begin_operation()?;
        let (manifest, archive) = read_index(
            BufReader::new(File::open(index_path(directory, identity))?),
            identity,
        )?;
        let read = self.db.begin_read().map_err(redb_error)?;
        if network_identity(self, &read, manifest.range.last)? != manifest.network {
            return Err(Error::Incompatible("native archive network or profile"));
        }
        manifest.check_active(&read.open_table(ACTIVE).map_err(redb_error)?)?;
        Ok(HistoryArchive {
            store: self,
            manifest,
            archive,
        })
    }

    /// Export exact active-chain canonical bytes through QUANTA in one snapshot.
    /// The caller keeps output private until success and retains the raw digest
    /// returned in the statistics for independent recovery verification.
    pub fn pack_history_blocks(
        &self,
        range: ArchiveRange,
        scratch: &Path,
        output: impl Write,
        policy: Policy,
    ) -> Result<Stats> {
        let _operation = archive::begin_operation()?;
        range.len()?;
        let read = self.db.begin_read().map_err(redb_error)?;
        let active = read.open_table(ACTIVE).map_err(redb_error)?;
        let bodies = read.open_table(BLOCKS).map_err(redb_error)?;
        active_hash(&active, range.last)?;
        let mut stage = BufWriter::new(tempfile::tempfile_in(scratch)?);
        let mut total = 0;
        for height in range.first..=range.last {
            let hash = active_hash(&active, height)?;
            let stored = bodies
                .get(hash.to_hex().as_str())
                .map_err(redb_error)?
                .ok_or(StoreError::MissingBlock(hash))?;
            let raw = stored.value();
            total = wire::add(total, raw.len() as u64 + 4)?;
            if total > MAX_OBJECT_BYTES {
                return Err(Error::Limit("decoded block archive bytes"));
            }
            decode_native(self, raw, hash, height)?;
            let length = u32::try_from(raw.len()).map_err(|_| Error::Overflow)?;
            stage.write_all(&length.to_le_bytes())?;
            stage.write_all(raw)?;
        }
        let mut stage = stage.into_inner().map_err(|error| error.into_error())?;
        stage.rewind()?;
        blocks::pack(stage, output, policy)
    }
}

fn read_index<R: Read + Seek>(
    mut file: R,
    identity: ArchiveIdentity,
) -> Result<(Manifest, LocationArchive<R>)> {
    let length = file.seek(SeekFrom::End(0))?;
    if length != identity.length || !(MANIFEST_BYTES..=MAX_OBJECT_BYTES).contains(&length) {
        return Err(Error::Format("native location file length"));
    }
    file.seek(SeekFrom::Start(length - MANIFEST_BYTES))?;
    let manifest = Manifest::decode(&wire::read_array(&mut file)?, length)?;
    file.rewind()?;
    if wire::digest_stream(Read::take(&mut file, length))? != identity.sha256 {
        return Err(Error::Integrity("native index receipt digest"));
    }
    let index = LocationArchive::open_prefix(file, manifest.encoded, Some(manifest.scope()))?;
    if index.len() != manifest.rows || index.block_count() != manifest.range.len()? {
        return Err(Error::Integrity("native index manifest coverage"));
    }
    Ok((manifest, index))
}

/// A verified, active-only historical view. Retired sibling blocks remain
/// available from the ordinary native store. Each operation observes one fresh
/// active-chain snapshot and returns an error if the indexed range was detached.
pub struct HistoryArchive<'a> {
    store: &'a ChainStore,
    manifest: Manifest,
    archive: LocationArchive<BufReader<File>>,
}

impl HistoryArchive<'_> {
    pub fn range(&self) -> ArchiveRange {
        self.manifest.range
    }

    fn snapshot(&self) -> Result<redb::ReadTransaction> {
        let read = self.store.db.begin_read().map_err(redb_error)?;
        self.manifest
            .check_active(&read.open_table(ACTIVE).map_err(redb_error)?)?;
        Ok(read)
    }

    /// Exact lookup within the indexed active interval; other history is out of scope.
    pub fn find_tx(&mut self, id: Hash256) -> Result<Option<Location>> {
        let _snapshot = self.snapshot()?;
        self.archive.find_tx(*id.as_bytes())
    }

    /// Retrieve canonical transaction bytes and identity from the native block.
    pub fn transaction(&mut self, id: Hash256) -> Result<Option<Transaction>> {
        let read = self.snapshot()?;
        let Some(row) = self.archive.find_tx(*id.as_bytes())? else {
            return Ok(None);
        };
        let bodies = read.open_table(BLOCKS).map_err(redb_error)?;
        let hash = Hash256::from_bytes(row.block.block);
        let stored = bodies
            .get(hash.to_hex().as_str())
            .map_err(redb_error)?
            .ok_or(StoreError::MissingBlock(hash))?;
        let bytes = stored.value();
        let block = decode_native(self.store, bytes, hash, row.block.height)?;
        let ordinal = usize::try_from(row.position).map_err(|_| Error::Overflow)?;
        let range = transaction_ranges(&block, bytes.len()).nth(ordinal).transpose()?;
        let transaction = block
            .transactions
            .into_iter()
            .nth(ordinal)
            .ok_or(Error::Integrity("native archive transaction location"))?;
        if range != Some((row.offset, row.length)) || transaction.txid().as_bytes() != &row.txid {
            return Err(Error::Integrity("native archive transaction location"));
        }
        Ok(Some(transaction))
    }

    pub fn by_height(
        &mut self,
        range: ArchiveRange,
        visit: impl FnMut(Location) -> Result<()>,
    ) -> Result<()> {
        range.len()?;
        if range.first < self.manifest.range.first || range.last > self.manifest.range.last {
            return Err(Error::Incompatible("scan outside indexed range"));
        }
        let _snapshot = self.snapshot()?;
        self.archive.by_height(range.first..=range.last, visit)
    }

    pub fn reconcile_sorted(
        &mut self,
        observed: impl IntoIterator<Item = Result<Location>>,
        report: impl FnMut(Difference) -> Result<()>,
    ) -> Result<u64> {
        let _snapshot = self.snapshot()?;
        self.archive.reconcile_sorted(observed, report)
    }
}
