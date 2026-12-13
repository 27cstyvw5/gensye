//! Full-ID and chronological indexes for an immutable chain-scoped location map.

use super::{
    Error, Hash, Result, SortBudget, SortStats, numbers,
    sort::{self, Fixed},
    wire,
};
use std::{
    cmp::Ordering,
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    ops::RangeBounds,
    path::Path,
};

const MAGIC: &[u8; 8] = b"GSCLOC\x01\0";
pub const PAGE_ROWS: usize = numbers::MAX_VALUES;
const HEADER: u64 = 128;
const ENTRY: u64 = 120;
const MAX_PAGE: u64 = 1 + 64 * PAGE_ROWS as u64;
const ID_CACHE_PAGES: usize = 32;
const BLOCK_CACHE_PAGES: usize = 32;
const POSITION_CACHE_PAGES: usize = 16;
const RANGE_BATCH_ROWS: usize = 4096;
const FENCE_CACHE_ENTRIES: usize = 64;
type FenceCache = [Option<(u64, Fence)>; FENCE_CACHE_ENTRIES];
type Fence = [u8; 40];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlockLocation {
    pub height: u64,
    pub block: Hash,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Location {
    pub txid: Hash,
    pub block: BlockLocation,
    pub position: u64,
    pub offset: u64,
    pub length: u64,
}

impl Location {
    pub const ROW_BYTES: usize = 96;

    pub fn to_bytes(self) -> [u8; Self::ROW_BYTES] {
        let mut bytes = [0; Self::ROW_BYTES];
        bytes[..32].copy_from_slice(&self.txid);
        bytes[32..64].copy_from_slice(&self.block.block);
        for (i, v) in [self.block.height, self.position, self.offset, self.length]
            .iter()
            .enumerate()
        {
            bytes[64 + 8 * i..72 + 8 * i].copy_from_slice(&v.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: [u8; Self::ROW_BYTES]) -> Result<Self> {
        let row = Self {
            txid: wire::field(&bytes, 0),
            block: BlockLocation {
                height: wire::u64_at(&bytes, 64),
                block: wire::field(&bytes, 32),
            },
            position: wire::u64_at(&bytes, 72),
            offset: wire::u64_at(&bytes, 80),
            length: wire::u64_at(&bytes, 88),
        };
        row.checked_end()?;
        Ok(row)
    }

    pub fn read(input: &mut impl Read) -> Result<Option<Self>> {
        wire::record(input)?.map(Self::from_bytes).transpose()
    }

    fn checked_end(self) -> Result<u64> {
        if self.length == 0 {
            return Err(Error::Format("zero location length"));
        }
        wire::add(self.offset, self.length)
    }

    /// Copy the exact referenced byte range from the caller's immutable block stream.
    /// The caller establishes the source's block identity and content.
    pub fn copy_record(self, source: &mut (impl Read + Seek), sink: &mut impl Write) -> Result<()> {
        let end = self.checked_end()?;
        if end > source.seek(SeekFrom::End(0))? {
            return Err(Error::Truncated);
        }
        source.seek(SeekFrom::Start(self.offset))?;
        if io::copy(&mut source.take(self.length), sink)? != self.length {
            return Err(Error::Truncated);
        }
        Ok(())
    }
}

#[derive(Eq, PartialEq)]
struct Chronological(Location);

impl Ord for Chronological {
    fn cmp(&self, other: &Self) -> Ordering {
        let key = |r: &Location| (r.block, r.position, r.txid, r.offset, r.length);
        key(&self.0).cmp(&key(&other.0))
    }
}
impl PartialOrd for Chronological {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Fixed<96> for Chronological {
    fn decode(bytes: [u8; 96]) -> Result<Self> {
        Ok(Self(Location::from_bytes(bytes)?))
    }
    fn encode(&self) -> [u8; 96] {
        self.0.to_bytes()
    }
    fn validate(&self) -> Result<()> {
        self.0.checked_end().map(|_| ())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct IdRow {
    id: Hash,
    block: u64,
    position: u64,
    offset: u64,
    length: u64,
}

impl Fixed<64> for IdRow {
    fn decode(bytes: [u8; 64]) -> Result<Self> {
        let row = Self {
            id: wire::field(&bytes, 0),
            block: wire::u64_at(&bytes, 32),
            position: wire::u64_at(&bytes, 40),
            offset: wire::u64_at(&bytes, 48),
            length: wire::u64_at(&bytes, 56),
        };
        row.checked_end()?;
        Ok(row)
    }

    fn encode(&self) -> [u8; 64] {
        let mut out = [0; 64];
        out[..32].copy_from_slice(&self.id);
        for (i, v) in [self.block, self.position, self.offset, self.length]
            .iter()
            .enumerate()
        {
            out[32 + i * 8..40 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
}

impl IdRow {
    fn checked_end(self) -> Result<u64> {
        if self.length == 0 {
            return Err(Error::Format("zero location length"));
        }
        wire::add(self.offset, self.length)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Position {
    block: u64,
    position: u64,
    ordinal: u64,
}

impl Fixed<24> for Position {
    fn decode(bytes: [u8; 24]) -> Result<Self> {
        Ok(Self {
            block: wire::u64_at(&bytes, 0),
            position: wire::u64_at(&bytes, 8),
            ordinal: wire::u64_at(&bytes, 16),
        })
    }

    fn encode(&self) -> [u8; 24] {
        let mut out = [0; 24];
        out[..8].copy_from_slice(&self.block.to_le_bytes());
        out[8..16].copy_from_slice(&self.position.to_le_bytes());
        out[16..].copy_from_slice(&self.ordinal.to_le_bytes());
        out
    }
}

trait PageRow: Copy {
    const KIND: u8;
    const RAW_SIZE: usize;
    fn key(self) -> Fence;
    fn encode_plain(self, out: &mut Vec<u8>);
    fn decode_plain(input: &mut &[u8]) -> Result<Self>;
    fn encode_lanes(rows: &[Self], out: &mut Vec<u8>);
    fn decode_lanes(input: &mut &[u8], n: usize) -> Result<Vec<Self>>;
}

fn lane<T>(rows: &[T], field: impl Fn(&T) -> u64, out: &mut Vec<u8>) {
    numbers::write_archive(&rows.iter().map(field).collect::<Vec<_>>(), out);
}

impl PageRow for BlockLocation {
    const KIND: u8 = 0;
    const RAW_SIZE: usize = 40;

    fn key(self) -> Fence {
        let mut out = [0; 40];
        out[..8].copy_from_slice(&self.height.to_be_bytes());
        out[8..].copy_from_slice(&self.block);
        out
    }

    fn encode_plain(self, out: &mut Vec<u8>) {
        out.extend(self.height.to_le_bytes());
        out.extend(self.block);
    }

    fn decode_plain(input: &mut &[u8]) -> Result<Self> {
        Ok(Self {
            height: u64::from_le_bytes(wire::read_array(input)?),
            block: wire::read_array(input)?,
        })
    }

    fn encode_lanes(rows: &[Self], out: &mut Vec<u8>) {
        lane(rows, |r| r.height, out);
        for r in rows {
            out.extend(r.block);
        }
    }

    fn decode_lanes(input: &mut &[u8], n: usize) -> Result<Vec<Self>> {
        numbers::read_archive(input, n)?
            .into_iter()
            .map(|height| {
                Ok(Self {
                    height,
                    block: wire::read_array(input)?,
                })
            })
            .collect()
    }
}

impl PageRow for IdRow {
    const KIND: u8 = 1;
    const RAW_SIZE: usize = 64;

    fn key(self) -> Fence {
        let mut out = [0; 40];
        out[..32].copy_from_slice(&self.id);
        out
    }

    fn encode_plain(self, out: &mut Vec<u8>) {
        out.extend(self.encode());
    }

    fn decode_plain(input: &mut &[u8]) -> Result<Self> {
        Self::decode(wire::read_array(input)?)
    }

    fn encode_lanes(rows: &[Self], out: &mut Vec<u8>) {
        for r in rows {
            out.extend(r.id);
        }
        lane(rows, |r| r.block, out);
        lane(rows, |r| r.position, out);
        lane(rows, |r| r.offset, out);
        lane(rows, |r| r.length, out);
    }

    fn decode_lanes(input: &mut &[u8], n: usize) -> Result<Vec<Self>> {
        let ids = (0..n)
            .map(|_| wire::read_array(input))
            .collect::<Result<Vec<_>>>()?;
        let blocks = numbers::read_archive(input, n)?;
        let positions = numbers::read_archive(input, n)?;
        let offsets = numbers::read_archive(input, n)?;
        let lengths = numbers::read_archive(input, n)?;
        ids.into_iter()
            .enumerate()
            .map(|(i, id)| {
                let row = Self {
                    id,
                    block: blocks[i],
                    position: positions[i],
                    offset: offsets[i],
                    length: lengths[i],
                };
                row.checked_end()?;
                Ok(row)
            })
            .collect()
    }
}

impl PageRow for Position {
    const KIND: u8 = 2;
    const RAW_SIZE: usize = 24;

    fn key(self) -> Fence {
        let mut out = [0; 40];
        out[..8].copy_from_slice(&self.block.to_be_bytes());
        out[8..16].copy_from_slice(&self.position.to_be_bytes());
        out
    }

    fn encode_plain(self, out: &mut Vec<u8>) {
        out.extend(self.encode());
    }

    fn decode_plain(input: &mut &[u8]) -> Result<Self> {
        Self::decode(wire::read_array(input)?)
    }

    fn encode_lanes(rows: &[Self], out: &mut Vec<u8>) {
        lane(rows, |r| r.block, out);
        lane(rows, |r| r.position, out);
        lane(rows, |r| r.ordinal, out);
    }

    fn decode_lanes(input: &mut &[u8], n: usize) -> Result<Vec<Self>> {
        let blocks = numbers::read_archive(input, n)?;
        let positions = numbers::read_archive(input, n)?;
        let ordinals = numbers::read_archive(input, n)?;
        Ok((0..n)
            .map(|i| Self {
                block: blocks[i],
                position: positions[i],
                ordinal: ordinals[i],
            })
            .collect())
    }
}

fn encode_page<T: PageRow>(rows: &[T]) -> Vec<u8> {
    let raw = 1 + rows.len() * T::RAW_SIZE;
    let mut page = Vec::with_capacity(raw);
    page.push(1);
    T::encode_lanes(rows, &mut page);
    if page.len() >= raw {
        page.clear();
        page.push(0);
        for row in rows {
            row.encode_plain(&mut page);
        }
    }
    page
}

fn decode_page<T: PageRow>(page: &[u8], n: usize) -> Result<Vec<T>> {
    let (&mode, mut input) = page.split_first().ok_or(Error::Truncated)?;
    let rows = match mode {
        0 => (0..n)
            .map(|_| T::decode_plain(&mut input))
            .collect::<Result<Vec<_>>>()?,
        1 => T::decode_lanes(&mut input, n)?,
        _ => return Err(Error::Format("location page mode")),
    };
    wire::end(&mut input)?;
    if rows.windows(2).any(|w| w[0].key() >= w[1].key()) {
        return Err(Error::Format("location page ordering"));
    }
    if encode_page(&rows) != page {
        return Err(Error::Format("location page representation"));
    }
    Ok(rows)
}

#[derive(Clone, Copy, Debug, Default)]
struct Section {
    start: u64,
    directory: u64,
    rows: u64,
}

impl Section {
    fn pages(self) -> u64 {
        self.rows.div_ceil(PAGE_ROWS as u64)
    }
    fn end(self) -> Result<u64> {
        wire::add(self.directory, wire::mul(self.pages(), ENTRY)?)
    }
}

fn page_digest(kind: u8, page_number: u64, payload: &[u8]) -> Hash {
    wire::digest(&[
        b"Gensye/location/page/v1",
        &[kind],
        &page_number.to_le_bytes(),
        payload,
    ])
}
fn entry_digest(kind: u8, page_number: u64, entry_body: &[u8]) -> Hash {
    wire::digest(&[
        b"Gensye/location/entry/v1",
        &[kind],
        &page_number.to_le_bytes(),
        entry_body,
    ])
}

struct SectionWriter<T> {
    pages: Vec<T>,
    entries: BufWriter<File>,
    section: Section,
    offset: u64,
    page_number: u64,
}

impl<T: PageRow> SectionWriter<T> {
    fn new(start: u64, scratch: &Path) -> Result<Self> {
        Ok(Self {
            pages: Vec::with_capacity(PAGE_ROWS),
            entries: BufWriter::new(tempfile::tempfile_in(scratch)?),
            section: Section {
                start,
                ..Section::default()
            },
            offset: start,
            page_number: 0,
        })
    }

    fn push(&mut self, row: T, out: &mut impl Write) -> Result<()> {
        self.pages.push(row);
        self.section.rows = wire::add(self.section.rows, 1)?;
        if self.pages.len() == PAGE_ROWS {
            self.flush(out)?;
        }
        Ok(())
    }

    fn flush(&mut self, out: &mut impl Write) -> Result<()> {
        if self.pages.is_empty() {
            return Ok(());
        }
        let bytes = encode_page(&self.pages);
        let mut entry = [0; ENTRY as usize];
        entry[..40].copy_from_slice(&self.pages[0].key());
        entry[40..48].copy_from_slice(&self.offset.to_le_bytes());
        entry[48..56].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        entry[56..88].copy_from_slice(&page_digest(T::KIND, self.page_number, &bytes));
        let check = entry_digest(T::KIND, self.page_number, &entry[..88]);
        entry[88..].copy_from_slice(&check);
        self.entries.write_all(&entry)?;
        out.write_all(&bytes)?;
        self.offset = wire::add(self.offset, bytes.len() as u64)?;
        self.page_number += 1;
        self.pages.clear();
        Ok(())
    }

    fn finish(mut self, out: &mut impl Write) -> Result<Section> {
        self.flush(out)?;
        self.section.directory = self.offset;
        let mut file = self.entries.into_inner().map_err(|e| e.into_error())?;
        file.rewind()?;
        let bytes = io::copy(&mut file, out)?;
        if wire::add(self.offset, bytes)? != self.section.end()? {
            return Err(Error::Integrity("location directory length"));
        }
        Ok(self.section)
    }
}

#[derive(Debug)]
pub struct BuildStats {
    pub blocks: u64,
    pub rows: u64,
    pub archive_bytes: u64,
    pub location_sort: SortStats,
    pub id_sort: SortStats,
    pub pointer_sort: SortStats,
    /// Maximum logical bytes held in temporary runs, spools and directory files.
    pub peak_scratch_bytes: u64,
}

/// Build from an arbitrary input order. The seekable destination must be empty and private
/// until this function succeeds. The scratch directory must already exist.
pub fn build<W: Write + Seek>(
    rows: impl IntoIterator<Item = Result<Location>>,
    chain: Hash,
    destination: W,
    scratch: &Path,
    budget: SortBudget,
) -> Result<BuildStats> {
    let mut out = BufWriter::new(destination);
    if out.seek(SeekFrom::End(0))? != 0 {
        return Err(Error::Format("nonempty location destination"));
    }
    out.write_all(&[0; HEADER as usize])?;
    let mut sorted = sort::external(
        rows.into_iter().map(|r| r.map(Chronological)),
        scratch,
        budget,
    )?;
    let location_sort = sorted.stats;
    let count = location_sort.rows;
    let mut blocks = SectionWriter::new(HEADER, scratch)?;
    let mut ids = BufWriter::new(tempfile::tempfile_in(scratch)?);
    let mut previous: Option<Location> = None;
    while let Some(Chronological(row)) = sorted.read()? {
        if let Some(last) = previous.filter(|last| last.block == row.block) {
            if last.position == row.position {
                return Err(Error::Duplicate("block position"));
            }
            if row.offset < last.checked_end()? {
                return Err(Error::Format("overlapping or reversed block offsets"));
            }
        } else {
            blocks.push(row.block, &mut out)?;
        }
        ids.write_all(
            &IdRow {
                id: row.txid,
                block: blocks.section.rows - 1,
                position: row.position,
                offset: row.offset,
                length: row.length,
            }
            .encode(),
        )?;
        previous = Some(row);
    }
    drop(sorted);
    let blocks = blocks.finish(&mut out)?;
    let mut ids = BufReader::new(ids.into_inner().map_err(|e| e.into_error())?);
    ids.rewind()?;
    let mut sorted = sort::external(
        std::iter::from_fn(|| IdRow::read(&mut ids).transpose()),
        scratch,
        budget,
    )?;
    drop(ids);
    let id_sort = sorted.stats;
    let mut ids = SectionWriter::new(blocks.end()?, scratch)?;
    let mut pointers = BufWriter::new(tempfile::tempfile_in(scratch)?);
    let mut previous = None;
    while let Some(row) = sorted.read()? {
        if previous == Some(row.id) {
            return Err(Error::Duplicate("transaction ID"));
        }
        pointers.write_all(
            &Position {
                block: row.block,
                position: row.position,
                ordinal: ids.section.rows,
            }
            .encode(),
        )?;
        ids.push(row, &mut out)?;
        previous = Some(row.id);
    }
    drop(sorted);
    let ids = ids.finish(&mut out)?;
    let mut pointers = BufReader::new(pointers.into_inner().map_err(|e| e.into_error())?);
    pointers.rewind()?;
    let mut sorted = sort::external(
        std::iter::from_fn(|| Position::read(&mut pointers).transpose()),
        scratch,
        budget,
    )?;
    drop(pointers);
    let pointer_sort = sorted.stats;
    let mut positions = SectionWriter::new(ids.end()?, scratch)?;
    while let Some(row) = sorted.read()? {
        positions.push(row, &mut out)?;
    }
    let positions = positions.finish(&mut out)?;
    let archive_bytes = positions.end()?;
    if out.stream_position()? != archive_bytes {
        return Err(Error::Integrity("location output length"));
    }
    let mut header = [0; HEADER as usize];
    header[..8].copy_from_slice(MAGIC);
    header[8..40].copy_from_slice(&chain);
    for (i, section) in [blocks, ids, positions].iter().enumerate() {
        let offset = 40 + i * 16;
        header[offset..offset + 8].copy_from_slice(&section.directory.to_le_bytes());
        header[offset + 8..offset + 16].copy_from_slice(&section.rows.to_le_bytes());
    }
    header[88..96].copy_from_slice(&archive_bytes.to_le_bytes());
    let check = wire::digest(&[&header[..96]]);
    header[96..].copy_from_slice(&check);
    out.rewind()?;
    out.write_all(&header)?;
    out.flush()?;
    let dir = wire::mul(ids.pages(), ENTRY)?;
    let block_dir = wire::mul(blocks.pages(), ENTRY)?;
    let peak_scratch_bytes = [
        location_sort.peak_run_bytes,
        wire::add(wire::mul(count, 160)?, block_dir)?,
        wire::add(wire::mul(count, 64)?, id_sort.peak_run_bytes)?,
        wire::add(wire::mul(count, 88)?, dir)?,
        wire::add(wire::mul(count, 24)?, pointer_sort.peak_run_bytes)?,
        wire::add(wire::mul(count, 24)?, dir)?,
    ]
    .into_iter()
    .max()
    .unwrap();
    Ok(BuildStats {
        blocks: blocks.rows,
        rows: count,
        archive_bytes,
        location_sort,
        id_sort,
        pointer_sort,
        peak_scratch_bytes,
    })
}

struct Entry {
    fence: Fence,
    offset: u64,
    bytes: u64,
    digest: Hash,
}

#[derive(Clone)]
struct Page<T> {
    number: u64,
    rows: Vec<T>,
}

pub struct LocationArchive<R> {
    reader: R,
    chain: Hash,
    blocks: Section,
    ids: Section,
    positions: Section,
    block_cache: [Option<Page<BlockLocation>>; BLOCK_CACHE_PAGES],
    id_cache: [Option<Page<IdRow>>; ID_CACHE_PAGES],
    id_fences: FenceCache,
    block_fences: FenceCache,
    position_fences: FenceCache,
    position_cache: [Option<Page<Position>>; POSITION_CACHE_PAGES],
}

fn entry<T: PageRow>(
    reader: &mut (impl Read + Seek),
    section: Section,
    number: u64,
) -> Result<Entry> {
    if number >= section.pages() {
        return Err(Error::Format("directory index"));
    }
    let at = wire::add(section.directory, wire::mul(number, ENTRY)?)?;
    reader.seek(SeekFrom::Start(at))?;
    let bytes = wire::read_array::<{ ENTRY as usize }>(reader)?;
    if entry_digest(T::KIND, number, &bytes[..88]) != wire::field(&bytes, 88) {
        return Err(Error::Integrity("location directory"));
    }
    let offset = wire::u64_at(&bytes, 40);
    let length = wire::u64_at(&bytes, 48);
    if length == 0
        || length > MAX_PAGE
        || offset < section.start
        || wire::add(offset, length)? > section.directory
    {
        return Err(Error::Format("location page span"));
    }
    Ok(Entry {
        fence: wire::field(&bytes, 0),
        offset,
        bytes: length,
        digest: wire::field(&bytes, 56),
    })
}

fn load<T: PageRow>(
    reader: &mut (impl Read + Seek),
    section: Section,
    number: u64,
) -> Result<Page<T>> {
    let entry = entry::<T>(reader, section, number)?;
    let n = (section.rows - number * PAGE_ROWS as u64).min(PAGE_ROWS as u64) as usize;
    if entry.bytes > (1 + n * T::RAW_SIZE) as u64 {
        return Err(Error::Format("oversized location page"));
    }
    reader.seek(SeekFrom::Start(entry.offset))?;
    let mut bytes = wire::zeroed(entry.bytes as usize)?;
    reader.read_exact(&mut bytes)?;
    if page_digest(T::KIND, number, &bytes) != entry.digest {
        return Err(Error::Integrity("location page"));
    }
    let rows = decode_page::<T>(&bytes, n)?;
    if rows[0].key() != entry.fence {
        return Err(Error::Integrity("location fence"));
    }
    Ok(Page { number, rows })
}

fn cached<'a, T: PageRow>(
    reader: &mut (impl Read + Seek),
    section: Section,
    cache: &'a mut Option<Page<T>>,
    number: u64,
) -> Result<&'a Page<T>> {
    if cache.as_ref().is_none_or(|p| p.number != number) {
        *cache = Some(load(reader, section, number)?);
    }
    Ok(cache.as_ref().unwrap())
}

fn number_and_index(ordinal: u64) -> (u64, usize) {
    (
        ordinal / PAGE_ROWS as u64,
        (ordinal % PAGE_ROWS as u64) as usize,
    )
}

fn fence_page<T: PageRow>(
    reader: &mut (impl Read + Seek),
    section: Section,
    cache: &mut FenceCache,
    key: Fence,
) -> Result<Option<u64>> {
    let (mut low, mut high) = (0, section.pages());
    while low < high {
        let mid = low + (high - low) / 2;
        let slot = &mut cache[(mid % FENCE_CACHE_ENTRIES as u64) as usize];
        let fence = match *slot {
            Some((index, fence)) if index == mid => fence,
            _ => {
                let fence = entry::<T>(reader, section, mid)?.fence;
                *slot = Some((mid, fence));
                fence
            }
        };
        if fence <= key {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Ok(low.checked_sub(1))
}

fn verify_section<T: PageRow>(reader: &mut (impl Read + Seek), section: Section) -> Result<()> {
    let mut offset = section.start;
    let mut previous = None;
    for number in 0..section.pages() {
        let meta = entry::<T>(reader, section, number)?;
        let page = load::<T>(reader, section, number)?;
        if meta.offset != offset || previous.is_some_and(|last| last >= meta.fence) {
            return Err(Error::Integrity("location directory coverage"));
        }
        offset = wire::add(offset, meta.bytes)?;
        previous = page.rows.last().map(|row| row.key());
    }
    if offset != section.directory {
        return Err(Error::Integrity("location directory end"));
    }
    Ok(())
}

impl<R: Read + Seek> LocationArchive<R> {
    pub fn open(mut reader: R, expected_chain: Option<Hash>) -> Result<Self> {
        let length = reader.seek(SeekFrom::End(0))?;
        Self::open_prefix(reader, length, expected_chain)
    }

    pub(crate) fn open_prefix(
        mut reader: R,
        length: u64,
        expected_chain: Option<Hash>,
    ) -> Result<Self> {
        if !(HEADER..=super::MAX_OBJECT_BYTES).contains(&length) {
            return Err(Error::Limit("location archive bytes"));
        }
        reader.rewind()?;
        let header = wire::read_array::<{ HEADER as usize }>(&mut reader)?;
        if &header[..8] != MAGIC {
            return Err(Error::Format("location archive version"));
        }
        if wire::digest(&[&header[..96]]) != wire::field(&header, 96) {
            return Err(Error::Integrity("location header"));
        }
        let chain = wire::field(&header, 8);
        if expected_chain.is_some_and(|expected| chain != expected) {
            return Err(Error::Incompatible("chain identity"));
        }
        let section = |start, i| Section {
            start,
            directory: wire::u64_at(&header, i),
            rows: wire::u64_at(&header, i + 8),
        };
        let blocks = section(HEADER, 40);
        let ids = section(blocks.end()?, 56);
        let positions = section(ids.end()?, 72);
        for s in [blocks, ids, positions] {
            let data = s
                .directory
                .checked_sub(s.start)
                .ok_or(Error::Format("location section order"))?;
            if data < s.pages() || data > wire::mul(s.pages(), MAX_PAGE)? || s.end()? > length {
                return Err(Error::Format("location section span"));
            }
        }
        if positions.end()? != length
            || length != wire::u64_at(&header, 88)
            || ids.rows > super::MAX_ROWS
            || ids.rows != positions.rows
            || blocks.rows > ids.rows
            || (blocks.rows == 0) != (ids.rows == 0)
        {
            return Err(Error::Format("location archive length or counts"));
        }
        Ok(Self {
            reader,
            chain,
            blocks,
            ids,
            positions,
            block_cache: Default::default(),
            id_cache: Default::default(),
            id_fences: [None; FENCE_CACHE_ENTRIES],
            block_fences: [None; FENCE_CACHE_ENTRIES],
            position_fences: [None; FENCE_CACHE_ENTRIES],
            position_cache: Default::default(),
        })
    }

    /// Verify the whole immutable object against a digest supplied out of band.
    pub fn open_verified(
        mut reader: R,
        expected_chain: Option<Hash>,
        expected_digest: Hash,
    ) -> Result<Self> {
        let length = reader.seek(SeekFrom::End(0))?;
        if length > super::MAX_OBJECT_BYTES {
            return Err(Error::Limit("location archive bytes"));
        }
        reader.rewind()?;
        if wire::digest_stream((&mut reader).take(length))? != expected_digest {
            return Err(Error::Integrity("expected location archive digest"));
        }
        Self::open(reader, expected_chain)
    }

    pub fn chain(&self) -> Hash {
        self.chain
    }
    pub fn len(&self) -> u64 {
        self.ids.rows
    }
    pub fn block_count(&self) -> u64 {
        self.blocks.rows
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn block_page(&mut self, number: u64) -> Result<&Page<BlockLocation>> {
        cached(
            &mut self.reader,
            self.blocks,
            &mut self.block_cache[(number % BLOCK_CACHE_PAGES as u64) as usize],
            number,
        )
    }

    fn id_page(&mut self, number: u64) -> Result<&Page<IdRow>> {
        cached(
            &mut self.reader,
            self.ids,
            &mut self.id_cache[(number % ID_CACHE_PAGES as u64) as usize],
            number,
        )
    }

    fn position_page(&mut self, number: u64) -> Result<&Page<Position>> {
        cached(
            &mut self.reader,
            self.positions,
            &mut self.position_cache[(number % POSITION_CACHE_PAGES as u64) as usize],
            number,
        )
    }

    fn resolve(&mut self, row: IdRow) -> Result<Location> {
        if row.block >= self.blocks.rows {
            return Err(Error::Integrity("block ordinal"));
        }
        let (page, index) = number_and_index(row.block);
        Ok(Location {
            txid: row.id,
            block: self.block_page(page)?.rows[index],
            position: row.position,
            offset: row.offset,
            length: row.length,
        })
    }

    fn primary_row(&mut self, pointer: Position) -> Result<IdRow> {
        if pointer.ordinal >= self.ids.rows {
            return Err(Error::Integrity("transaction ordinal"));
        }
        let (page, index) = number_and_index(pointer.ordinal);
        let row = self.id_page(page)?.rows[index];
        if (row.block, row.position) != (pointer.block, pointer.position) {
            return Err(Error::Integrity("location pointer"));
        }
        Ok(row)
    }

    pub fn find_tx(&mut self, id: Hash) -> Result<Option<Location>> {
        let key = IdRow {
            id,
            block: 0,
            position: 0,
            offset: 0,
            length: 0,
        }
        .key();
        let Some(number) =
            fence_page::<IdRow>(&mut self.reader, self.ids, &mut self.id_fences, key)?
        else {
            return Ok(None);
        };
        let rows = &self.id_page(number)?.rows;
        let Ok(at) = rows.binary_search_by_key(&id, |r| r.id) else {
            return Ok(None);
        };
        let row = rows[at];
        self.resolve(row).map(Some)
    }

    fn first_ge<T: PageRow>(
        reader: &mut R,
        section: Section,
        cache: &mut FenceCache,
        key: Fence,
    ) -> Result<u64> {
        let Some(number) = fence_page::<T>(reader, section, cache, key)? else {
            return Ok(0);
        };
        let page = load::<T>(reader, section, number)?;
        Ok(number * PAGE_ROWS as u64 + page.rows.partition_point(|row| row.key() < key) as u64)
    }

    fn find_block(&mut self, block: BlockLocation) -> Result<Option<u64>> {
        let key = block.key();
        let Some(number) = fence_page::<BlockLocation>(
            &mut self.reader,
            self.blocks,
            &mut self.block_fences,
            key,
        )?
        else {
            return Ok(None);
        };
        let rows = &self.block_page(number)?.rows;
        Ok(rows
            .binary_search(&block)
            .ok()
            .map(|i| number * PAGE_ROWS as u64 + i as u64))
    }

    pub fn at(&mut self, block: BlockLocation, position: u64) -> Result<Option<Location>> {
        let Some(block) = self.find_block(block)? else {
            return Ok(None);
        };
        let key = Position {
            block,
            position,
            ordinal: 0,
        }
        .key();
        let Some(number) = fence_page::<Position>(
            &mut self.reader,
            self.positions,
            &mut self.position_fences,
            key,
        )?
        else {
            return Ok(None);
        };
        let rows = &self.position_page(number)?.rows;
        let Ok(i) = rows.binary_search_by_key(&key, |row| row.key()) else {
            return Ok(None);
        };
        let pointer = rows[i];
        let row = self.primary_row(pointer)?;
        self.resolve(row).map(Some)
    }

    pub fn by_block(
        &mut self,
        block: BlockLocation,
        visit: impl FnMut(Location) -> Result<()>,
    ) -> Result<()> {
        if let Some(ordinal) = self.find_block(block)? {
            self.visit_blocks(ordinal, wire::add(ordinal, 1)?, visit)?;
        }
        Ok(())
    }

    /// Range of block heights in chronological order, also ordered by block hash and position.
    pub fn by_height(
        &mut self,
        heights: impl RangeBounds<u64>,
        visit: impl FnMut(Location) -> Result<()>,
    ) -> Result<()> {
        use std::ops::Bound;
        let mut block_bound = |height: u64, after: bool| -> Result<u64> {
            let Some(height) = height.checked_add(u64::from(after)) else {
                return Ok(self.blocks.rows);
            };
            let key = BlockLocation {
                height,
                block: [0; 32],
            }
            .key();
            Self::first_ge::<BlockLocation>(
                &mut self.reader,
                self.blocks,
                &mut self.block_fences,
                key,
            )
        };
        let start = match heights.start_bound() {
            Bound::Included(&n) => block_bound(n, false)?,
            Bound::Excluded(&n) => block_bound(n, true)?,
            Bound::Unbounded => 0,
        };
        let stop = match heights.end_bound() {
            Bound::Included(&n) => block_bound(n, true)?,
            Bound::Excluded(&n) => block_bound(n, false)?,
            Bound::Unbounded => self.blocks.rows,
        };
        self.visit_blocks(start, stop, visit)
    }

    fn visit_blocks(
        &mut self,
        start: u64,
        stop: u64,
        mut visit: impl FnMut(Location) -> Result<()>,
    ) -> Result<()> {
        if start >= stop {
            return Ok(());
        }
        let key = Position {
            block: start,
            position: 0,
            ordinal: 0,
        }
        .key();
        let start = Self::first_ge::<Position>(
            &mut self.reader,
            self.positions,
            &mut self.position_fences,
            key,
        )?;
        self.walk_positions(start, Some(stop), |_, row| visit(row))
    }

    fn walk_positions(
        &mut self,
        mut ordinal: u64,
        stop_block: Option<u64>,
        mut visit: impl FnMut(Position, Location) -> Result<()>,
    ) -> Result<()> {
        let mut pointers = Vec::new();
        let mut order = Vec::new();
        let mut resolved = Vec::new();
        let mut done = false;
        while ordinal < self.positions.rows && !done {
            pointers.clear();
            order.clear();
            resolved.clear();
            while pointers.len() < RANGE_BATCH_ROWS && ordinal < self.positions.rows {
                let (page, index) = number_and_index(ordinal);
                let pointer = self.position_page(page)?.rows[index];
                if stop_block.is_some_and(|stop| pointer.block >= stop) {
                    done = true;
                    break;
                }
                order.push((pointer.ordinal, pointers.len()));
                pointers.push(pointer);
                ordinal += 1;
            }

            // Cluster block-order requests by primary page, then restore their order.
            order.sort_unstable();
            resolved.resize(pointers.len(), None);
            for &(_, slot) in &order {
                resolved[slot] = Some(self.primary_row(pointers[slot])?);
            }
            for (&pointer, row) in pointers.iter().zip(resolved.iter().copied()) {
                let row = self.resolve(row.expect("every requested primary row was loaded"))?;
                visit(pointer, row)?;
            }
        }
        Ok(())
    }

    /// Iterate the archive in canonical full transaction ID order.
    pub fn for_each(&mut self, mut visit: impl FnMut(Location) -> Result<()>) -> Result<()> {
        for ordinal in 0..self.ids.rows {
            visit(self.location_by_ordinal(ordinal)?)?;
        }
        Ok(())
    }

    fn location_by_ordinal(&mut self, ordinal: u64) -> Result<Location> {
        let (page, index) = number_and_index(ordinal);
        let row = self.id_page(page)?.rows[index];
        self.resolve(row)
    }

    /// Compare full rows with an observed stream in strictly ascending full-ID
    /// order. Runs in linear time in the two row counts, with bounded page caches.
    /// Reports findings only. The caller independently establishes lineages.
    pub fn reconcile_sorted(
        &mut self,
        observed: impl IntoIterator<Item = Result<Location>>,
        mut report: impl FnMut(Difference) -> Result<()>,
    ) -> Result<u64> {
        let mut expected = (0..self.len()).map(|ordinal| self.location_by_ordinal(ordinal));
        let mut observed = observed.into_iter().enumerate();
        let mut previous: Option<Hash> = None;
        let mut next_observed = || -> Result<Option<Location>> {
            let Some((ordinal, row)) = observed.next() else {
                return Ok(None);
            };
            if ordinal as u64 >= super::MAX_ROWS {
                return Err(Error::Limit("reconciliation rows"));
            }
            let row = row?;
            row.checked_end()?;
            if let Some(id) = previous {
                match id.cmp(&row.txid) {
                    Ordering::Equal => return Err(Error::Duplicate("observed transaction ID")),
                    Ordering::Greater => {
                        return Err(Error::Format("observed transaction ID order"));
                    }
                    Ordering::Less => {}
                }
            }
            previous = Some(row.txid);
            Ok(Some(row))
        };
        let mut left = expected.next().transpose()?;
        let mut right = next_observed()?;
        let mut matched = 0;
        while left.is_some() || right.is_some() {
            match (left, right) {
                (Some(a), Some(b)) if a.txid == b.txid => {
                    if a == b {
                        matched += 1;
                    } else {
                        report(Difference::Conflict {
                            expected: a,
                            observed: b,
                        })?;
                    }
                    left = expected.next().transpose()?;
                    right = next_observed()?;
                }
                (Some(a), b) if b.is_none_or(|b| a.txid < b.txid) => {
                    report(Difference::Missing(a))?;
                    left = expected.next().transpose()?;
                }
                (_, Some(b)) => {
                    report(Difference::Unexpected(b))?;
                    right = next_observed()?;
                }
                (None, None) => break,
                (Some(_), None) => unreachable!("handled by the earlier guard"),
            }
        }
        Ok(matched)
    }

    /// Scan all checksums, ordering, section coverage and index cross-references.
    pub fn verify(&mut self) -> Result<()> {
        verify_section::<BlockLocation>(&mut self.reader, self.blocks)?;
        verify_section::<IdRow>(&mut self.reader, self.ids)?;
        verify_section::<Position>(&mut self.reader, self.positions)?;
        let mut previous_block = None;
        let mut previous_end = 0;
        self.walk_positions(0, None, |pointer, row| {
            if previous_block == Some(pointer.block) {
                if row.offset < previous_end {
                    return Err(Error::Integrity("location offsets overlap"));
                }
            } else {
                let expected = previous_block.map_or(0, |b| b + 1);
                if pointer.block != expected {
                    return Err(Error::Integrity("location block coverage"));
                }
            }
            previous_block = Some(pointer.block);
            previous_end = row.checked_end()?;
            Ok(())
        })?;
        if previous_block.map_or(0, |b| b + 1) != self.blocks.rows {
            return Err(Error::Integrity("location block coverage"));
        }
        Ok(())
    }
}

/// A difference between exact full-ID location records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Difference {
    Missing(Location),
    Unexpected(Location),
    Conflict {
        expected: Location,
        observed: Location,
    },
}
