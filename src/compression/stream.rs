//! Self-contained, bounded exact byte streams with explicit representation tags.

use super::{
    Error, Hash, Result,
    quanta::{self, Kind},
    wire,
};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use zstd::zstd_safe::{self, CParameter, DParameter};

const MAGIC: &[u8; 8] = b"GSCQNT\x01\0";
const HEADER_BYTES: u64 = 16;
const RECORD_BYTES: u64 = 9;
const TRAILER_BYTES: u64 = RECORD_BYTES + 32;
const MAX_CHUNKS: u64 = 1 << 20;
const WINDOW_LOG: u32 = 20;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    object: u64,
    chunk: usize,
    wire: u64,
    chunks: u64,
}

impl Limits {
    pub fn new(max_object_bytes: u64, max_chunk_bytes: usize) -> Result<Self> {
        if !(1..=quanta::MAX_BYTES).contains(&max_chunk_bytes) {
            return Err(Error::Limit("stream chunk bytes"));
        }
        Ok(Self {
            object: max_object_bytes,
            chunk: max_chunk_bytes,
            wire: u64::MAX,
            chunks: MAX_CHUNKS,
        })
    }

    pub(crate) fn native_object(object: u64, chunks: u64) -> Result<Self> {
        let overhead = wire::add(
            HEADER_BYTES + TRAILER_BYTES,
            wire::mul(RECORD_BYTES, chunks)?,
        )?;
        Ok(Self {
            wire: wire::add(object, overhead)?,
            chunks,
            ..Self::new(object, quanta::MAX_BYTES)?
        })
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            object: 64 << 20,
            chunk: quanta::MAX_BYTES,
            wire: u64::MAX,
            chunks: MAX_CHUNKS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    Literal,
    /// Compare literal and LZ4 with a 2 percent, 64-byte minimum gain.
    Fast,
    /// Compare conventional codecs and consider competitive structured Q1/B1.
    Compact,
    /// Try the frozen structured family, falling back to plain bytes.
    Reference,
    Lz4,
    Zstd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Representation {
    Literal = 0,
    Q1 = 1,
    B1 = 2,
    Zstd = 3,
    Lz4 = 4,
}

impl Representation {
    fn read(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Literal),
            1 => Ok(Self::Q1),
            2 => Ok(Self::B1),
            3 => Ok(Self::Zstd),
            4 => Ok(Self::Lz4),
            _ => Err(Error::Unsupported("stream representation")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub raw_bytes: u64,
    pub wire_bytes: u64,
    pub chunks: u64,
    pub representations: [u64; 5],
    pub structured_plans: u64,
    pub structured_encodes: u64,
    pub sha256: Hash,
}

impl Stats {
    fn new() -> Self {
        Self {
            wire_bytes: HEADER_BYTES + TRAILER_BYTES,
            ..Self::default()
        }
    }

    fn chunk(
        &mut self,
        raw: usize,
        encoded: usize,
        method: Representation,
        limits: Limits,
    ) -> Result<()> {
        self.raw_bytes = wire::add(self.raw_bytes, raw as u64)?;
        self.wire_bytes = wire::add(self.wire_bytes, RECORD_BYTES + encoded as u64)?;
        self.chunks = wire::add(self.chunks, 1)?;
        if self.raw_bytes > limits.object {
            return Err(Error::Limit("stream object"));
        }
        if self.wire_bytes > limits.wire || self.chunks > limits.chunks {
            return Err(Error::Limit("stream envelope"));
        }
        self.representations[method as usize] += 1;
        Ok(())
    }
}

fn kind_tag(kind: Kind) -> u8 {
    match kind {
        Kind::Bytes => 0,
        Kind::Transactions => 1,
        Kind::Block => 2,
    }
}

fn load_kind(tag: u8) -> Result<Kind> {
    match tag {
        0 => Ok(Kind::Bytes),
        1 => Ok(Kind::Transactions),
        2 => Ok(Kind::Block),
        _ => Err(Error::Unsupported("stream object kind")),
    }
}

fn record_header(tag: u8, raw: usize, encoded: usize) -> [u8; 9] {
    let mut bytes = [0; 9];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&(raw as u32).to_le_bytes());
    bytes[5..9].copy_from_slice(&(encoded as u32).to_le_bytes());
    bytes
}

#[derive(Default)]
struct Candidates {
    best: Vec<u8>,
    scratch: Vec<u8>,
    zstd: Option<zstd::bulk::Compressor<'static>>,
}

impl Candidates {
    fn choose(
        &mut self,
        raw: &[u8],
        kind: Kind,
        whole: bool,
        policy: Policy,
        stats: &mut Stats,
    ) -> Result<Representation> {
        self.best.clear();
        let mut method = Representation::Literal;
        let mut ceiling = raw.len();
        if matches!(policy, Policy::Fast | Policy::Compact | Policy::Lz4) && raw.len() >= 64 {
            let size = lz4_flex::block::get_maximum_output_size(raw.len());
            resize(&mut self.scratch, size)?;
            let n = lz4_flex::block::compress_into(raw, &mut self.scratch)
                .map_err(|_| Error::Resource("LZ4 output"))?;
            let min_gain = if policy == Policy::Fast {
                64.max(raw.len() / 50)
            } else {
                1
            };
            if n + min_gain <= ceiling {
                method = Representation::Lz4;
                ceiling = n;
                self.scratch.truncate(n);
                std::mem::swap(&mut self.best, &mut self.scratch);
            }
        }
        if matches!(policy, Policy::Compact | Policy::Zstd) && raw.len() >= 64 {
            if self.zstd.is_none() {
                let mut zstd = zstd::bulk::Compressor::new(3)?;
                zstd.set_parameter(CParameter::WindowLog(WINDOW_LOG))?;
                self.zstd = Some(zstd);
            }
            resize(&mut self.scratch, zstd_safe::compress_bound(raw.len()))?;
            let n = self
                .zstd
                .as_mut()
                .unwrap()
                .compress_to_buffer(raw, self.scratch.as_mut_slice())?;
            if n < ceiling {
                method = Representation::Zstd;
                ceiling = n;
                self.scratch.truncate(n);
                std::mem::swap(&mut self.best, &mut self.scratch);
            }
        }
        if whole && kind != Kind::Bytes && matches!(policy, Policy::Compact | Policy::Reference) {
            stats.structured_plans += 1;
            let threshold = if policy == Policy::Compact {
                64.max(raw.len() / 100)
            } else {
                1
            };
            if let Some(size) = quanta::structured_size(raw, kind)?
                && size + threshold <= ceiling
            {
                quanta::encode_into(raw, kind, &mut self.scratch)?;
                if self.scratch.len() != size {
                    return Err(Error::Integrity("QUANTA size plan"));
                }
                stats.structured_encodes += 1;
                method = if kind == Kind::Block {
                    Representation::B1
                } else {
                    Representation::Q1
                };
                std::mem::swap(&mut self.best, &mut self.scratch);
            }
        }
        Ok(method)
    }
}

fn resize(buffer: &mut Vec<u8>, size: usize) -> Result<()> {
    buffer
        .try_reserve_exact(size.saturating_sub(buffer.len()))
        .map_err(|_| Error::Resource("stream work buffer"))?;
    buffer.resize(size, 0);
    Ok(())
}

fn read_chunk(source: &mut impl BufRead, buffer: &mut Vec<u8>, max: usize) -> Result<()> {
    buffer.clear();
    while buffer.len() < max {
        let bytes = match source.fill_buf() {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        let n = bytes.len().min(max - buffer.len());
        if n == 0 {
            break;
        }
        buffer
            .try_reserve(n)
            .map_err(|_| Error::Resource("stream input buffer"))?;
        buffer.extend_from_slice(&bytes[..n]);
        source.consume(n);
    }
    Ok(())
}

/// Encode an exact byte stream into a private destination. Source length is
/// discovered under caller limits. Commit the destination after success.
pub fn encode<R: Read, W: Write>(
    source: R,
    mut destination: W,
    kind: Kind,
    limits: Limits,
    policy: Policy,
) -> Result<Stats> {
    let mut source = BufReader::new(source);
    let mut stats = Stats::new();
    let mut raw = Vec::new();
    let mut candidates = Candidates::default();
    let mut hash = Sha256::new();
    let mut header = [0; HEADER_BYTES as usize];
    header[..8].copy_from_slice(MAGIC);
    header[8] = kind_tag(kind);
    header[12..].copy_from_slice(&(limits.chunk as u32).to_le_bytes());
    destination.write_all(&header)?;
    loop {
        let remaining = limits.object - stats.raw_bytes;
        let max_read = remaining.saturating_add(1).min(limits.chunk as u64);
        read_chunk(&mut source, &mut raw, max_read as usize)?;
        if raw.is_empty() {
            break;
        }
        if raw.len() as u64 > remaining {
            return Err(Error::Limit("stream object"));
        }
        let whole = if stats.chunks == 0 {
            loop {
                match source.fill_buf() {
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    result => break result?.is_empty(),
                }
            }
        } else {
            false
        };
        let method = candidates.choose(&raw, kind, whole, policy, &mut stats)?;
        let payload = if method == Representation::Literal {
            &raw
        } else {
            &candidates.best
        };
        stats.chunk(raw.len(), payload.len(), method, limits)?;
        hash.update(&raw);
        destination.write_all(&record_header(method as u8, raw.len(), payload.len()))?;
        destination.write_all(payload)?;
    }
    stats.sha256 = hash.finalize().into();
    destination.write_all(&record_header(255, 0, 0))?;
    destination.write_all(&stats.sha256)?;
    destination.flush()?;
    Ok(stats)
}

fn check_zstd(data: &[u8], raw: usize) -> Result<()> {
    if !data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || data.len() < 6 {
        return Err(Error::Format("Zstd frame magic"));
    }
    let frame = zstd_safe::find_frame_compressed_size(data)
        .map_err(|_| Error::Format("Zstd frame size"))?;
    let content =
        zstd_safe::get_frame_content_size(data).map_err(|_| Error::Format("Zstd content size"))?;
    if frame != data.len() || content != Some(raw as u64) {
        return Err(Error::Format("Zstd frame or content length"));
    }
    let window = if data[4] & 32 != 0 {
        raw as u64
    } else {
        let descriptor = data[5];
        let base = 1u64 << (10 + (descriptor >> 3));
        base + (base / 8) * u64::from(descriptor & 7)
    };
    if window > 1 << WINDOW_LOG {
        return Err(Error::Limit("Zstd window"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Expect {
    pub kind: Option<Kind>,
    pub sha256: Option<Hash>,
}

/// Decode into a private staging sink. Every output byte remains provisional
/// until the trailer, exact input consumption, and any supplied digest pass.
pub fn decode<R: Read, W: Write>(
    mut source: R,
    mut staging: W,
    limits: Limits,
    expected: Expect,
) -> Result<Stats> {
    let header = wire::read_array::<{ HEADER_BYTES as usize }>(&mut source)?;
    if &header[..8] != MAGIC || header[9..12] != [0; 3] {
        return Err(Error::Unsupported("stream version or options"));
    }
    let kind = load_kind(header[8])?;
    if expected.kind.is_some_and(|want| want != kind) {
        return Err(Error::Integrity("expected object kind"));
    }
    let chunk = u32::from_le_bytes(header[12..].try_into().unwrap()) as usize;
    if !(1..=limits.chunk).contains(&chunk) {
        return Err(Error::Limit("stream declared chunk bytes"));
    }
    let mut hash = Sha256::new();
    let mut stats = Stats::new();
    let mut encoded = Vec::new();
    let mut output = Vec::new();
    let mut zstd = None;
    let mut last = false;
    loop {
        let mut record = &wire::read_array::<9>(&mut source)?[..];
        let tag = wire::byte(&mut record)?;
        let raw = wire::u32(&mut record)? as usize;
        let size = wire::u32(&mut record)? as usize;
        if tag == 255 {
            if size != 0 || raw != 0 {
                return Err(Error::Format("stream trailer"));
            }
            let declared = wire::read_array::<32>(&mut source)?;
            wire::end(&mut source)?;
            stats.sha256 = hash.finalize().into();
            if declared != stats.sha256 || expected.sha256.is_some_and(|want| stats.sha256 != want)
            {
                return Err(Error::Integrity("stream canonical SHA-256"));
            }
            staging.flush()?;
            return Ok(stats);
        }
        let method = Representation::read(tag)?;
        let literal = method == Representation::Literal;
        if last
            || raw == 0
            || raw > chunk
            || size == 0
            || (literal && size != raw)
            || (!literal && size >= raw)
        {
            return Err(Error::Format("stream record length or order"));
        }
        stats.chunk(raw, size, method, limits)?;
        resize(&mut encoded, size)?;
        source.read_exact(&mut encoded)?;
        output.clear();
        match method {
            Representation::Literal => {}
            Representation::Q1 | Representation::B1 => {
                let want = if method == Representation::Q1 {
                    Kind::Transactions
                } else {
                    Kind::Block
                };
                if want != kind || stats.chunks != 1 || encoded.get(2) != Some(&1) {
                    return Err(Error::Format("structured stream kind or placement"));
                }
                quanta::decode_into(&encoded, want, raw, &mut output)?;
                last = true;
            }
            Representation::Lz4 => {
                resize(&mut output, raw)?;
                if lz4_flex::block::decompress_into(&encoded, &mut output)
                    .map_err(|_| Error::Format("LZ4 block"))?
                    != raw
                {
                    return Err(Error::Format("LZ4 output length"));
                }
            }
            Representation::Zstd => {
                check_zstd(&encoded, raw)?;
                if zstd.is_none() {
                    let mut session = zstd::bulk::Decompressor::new()?;
                    session.set_parameter(DParameter::WindowLogMax(WINDOW_LOG))?;
                    zstd = Some(session);
                }
                resize(&mut output, raw)?;
                if zstd
                    .as_mut()
                    .unwrap()
                    .decompress_to_buffer(&encoded, output.as_mut_slice())
                    .map_err(|_| Error::Format("Zstd frame"))?
                    != raw
                {
                    return Err(Error::Format("Zstd output length"));
                }
            }
        }
        let data = if literal { &encoded } else { &output };
        if data.len() != raw {
            return Err(Error::Format("stream reconstructed length"));
        }
        hash.update(data);
        staging.write_all(data)?;
        last |= raw < chunk;
    }
}
