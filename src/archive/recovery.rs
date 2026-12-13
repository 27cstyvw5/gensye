//! FORGE's systematic RS(6,4) matrix with streaming, independently anchored recovery.

use super::{Error, Hash, Result, wire};
use sha2::{Digest, Sha256};
use std::{
    array,
    io::{Read, Seek, SeekFrom, Write},
    sync::OnceLock,
};

pub const SHARD_BYTES: usize = 64 * 1024;
pub const STRIPE_BYTES: usize = 4 * SHARD_BYTES;
const MAGIC: &[u8; 8] = b"GSCRS6\x01\0";
const HEADER_BYTES: u64 = 88;

// FORGE II APX-07. V * inverse(V[0..4]), at x=1..6 over GF(2^8) modulo 0x11d.
const MATRIX: [[u8; 4]; 6] = [
    [1, 0, 0, 0],
    [0, 1, 0, 0],
    [0, 0, 1, 0],
    [0, 0, 0, 1],
    [82, 247, 2, 166],
    [247, 7, 4, 245],
];

fn product(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        a = (a << 1) ^ if a & 128 != 0 { 0x1d } else { 0 };
        b >>= 1;
    }
    result
}

fn table() -> &'static [[u8; 256]; 256] {
    static TABLE: OnceLock<[[u8; 256]; 256]> = OnceLock::new();
    TABLE.get_or_init(|| array::from_fn(|a| array::from_fn(|b| product(a as u8, b as u8))))
}

fn invert(rows: [[u8; 4]; 4]) -> Result<[[u8; 4]; 4]> {
    let gf = table();
    let mut a: [[u8; 8]; 4] = array::from_fn(|i| {
        array::from_fn(|j| {
            if j < 4 {
                rows[i][j]
            } else {
                u8::from(j - 4 == i)
            }
        })
    });
    for col in 0..4 {
        let pivot = (col..4)
            .find(|&r| a[r][col] != 0)
            .ok_or(Error::Integrity("RS matrix"))?;
        a.swap(pivot, col);
        let inv = gf[usize::from(a[col][col])]
            .iter()
            .position(|&x| x == 1)
            .ok_or(Error::Integrity("RS pivot"))?;
        for x in &mut a[col] {
            *x = gf[inv][usize::from(*x)];
        }
        let pivot_row = a[col];
        for (i, row) in a.iter_mut().enumerate() {
            if i != col {
                let factor = usize::from(row[col]);
                for (v, b) in row.iter_mut().zip(pivot_row) {
                    *v ^= gf[factor][usize::from(b)];
                }
            }
        }
    }
    Ok(array::from_fn(|i| array::from_fn(|j| a[i][j + 4])))
}

fn combine(row: [u8; 4], data: [&[u8]; 4], out: &mut [u8]) {
    if let Some(i) = MATRIX[..4].iter().position(|r| *r == row) {
        out.copy_from_slice(data[i]);
        return;
    }
    out.fill(0);
    for (coefficient, input) in row.into_iter().zip(data) {
        if coefficient == 0 {
            continue;
        }
        let lookup = &table()[usize::from(coefficient)];
        for (result, &byte) in out.iter_mut().zip(input) {
            *result ^= lookup[usize::from(byte)];
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveIdentity {
    pub length: u64,
    pub sha256: Hash,
}

impl ArchiveIdentity {
    pub fn from_source(source: &mut (impl Read + Seek)) -> Result<Self> {
        let length = source.seek(SeekFrom::End(0))?;
        if length > super::MAX_OBJECT_BYTES {
            return Err(Error::Limit("archive object bytes"));
        }
        source.rewind()?;
        let mut input = Read::take(&mut *source, length);
        let sha256 = wire::digest_stream(&mut input)?;
        if input.limit() != 0 {
            return Err(Error::Truncated);
        }
        wire::end(&mut *source)?;
        source.rewind()?;
        Ok(Self { length, sha256 })
    }

    pub fn shard_file_bytes(self) -> Result<u64> {
        if self.length > super::MAX_OBJECT_BYTES {
            return Err(Error::Limit("archive object bytes"));
        }
        let payload = self.length.div_ceil(4);
        let stripes = self.length.div_ceil(STRIPE_BYTES as u64);
        wire::add(HEADER_BYTES, wire::add(payload, wire::mul(stripes, 32)?)?)
    }
}

fn shard_header(id: ArchiveIdentity, index: usize) -> [u8; HEADER_BYTES as usize] {
    let mut bytes = [0; HEADER_BYTES as usize];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..16].copy_from_slice(&id.length.to_le_bytes());
    bytes[16..48].copy_from_slice(&id.sha256);
    bytes[48] = index as u8;
    let digest = wire::digest(&[b"Gensye/RS/header/v1", &bytes[..56]]);
    bytes[56..].copy_from_slice(&digest);
    bytes
}

fn share_digest(id: ArchiveIdentity, index: usize, stripe: u64, data: &[u8]) -> Hash {
    wire::digest(&[
        b"Gensye/RS/share/v1",
        &id.sha256,
        &id.length.to_le_bytes(),
        &[index as u8],
        &stripe.to_le_bytes(),
        data,
    ])
}

/// Generate six shard streams from exact source bytes. Destinations must be private
/// until success, including verification against the immutable source identity.
pub fn encode<R: Read, W: Write>(
    mut source: R,
    identity: ArchiveIdentity,
    shards: &mut [W; 6],
) -> Result<()> {
    identity.shard_file_bytes()?;
    for (i, output) in shards.iter_mut().enumerate() {
        output.write_all(&shard_header(identity, i))?;
    }
    let mut bytes = wire::zeroed(STRIPE_BYTES)?;
    let mut parity = wire::zeroed(SHARD_BYTES)?;
    let mut hash = Sha256::new();
    let mut remaining = identity.length;
    let mut stripe = 0;
    while remaining != 0 {
        let n = remaining.min(STRIPE_BYTES as u64) as usize;
        let width = n.div_ceil(4);
        source.read_exact(&mut bytes[..n])?;
        bytes[n..4 * width].fill(0);
        hash.update(&bytes[..n]);
        let data = array::from_fn(|i| &bytes[i * width..(i + 1) * width]);
        for (i, output) in shards.iter_mut().enumerate() {
            let share = if i < 4 {
                data[i]
            } else {
                combine(MATRIX[i], data, &mut parity[..width]);
                &parity[..width]
            };
            output.write_all(share)?;
            output.write_all(&share_digest(identity, i, stripe, share))?;
        }
        stripe += 1;
        remaining -= n as u64;
    }
    wire::end(&mut source)?;
    if Hash::from(hash.finalize()) != identity.sha256 {
        return Err(Error::Integrity("archive input digest"));
    }
    for output in shards {
        output.flush()?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RecoveryStats {
    pub stripes: u64,
    pub bytes: u64,
    pub unavailable_shards: usize,
    pub corrupt_shares: u64,
}

fn inspect<R: Read + Seek>(source: &mut R) -> Result<Option<(ArchiveIdentity, usize)>> {
    let length = source.seek(SeekFrom::End(0))?;
    if length < HEADER_BYTES {
        return Ok(None);
    }
    source.rewind()?;
    let header = wire::read_array::<{ HEADER_BYTES as usize }>(source)?;
    if &header[..8] != MAGIC
        || header[48] >= 6
        || header[49..56] != [0; 7]
        || wire::digest(&[b"Gensye/RS/header/v1", &header[..56]]) != wire::field(&header, 56)
    {
        return Ok(None);
    }
    let id = ArchiveIdentity {
        length: wire::u64_at(&header, 8),
        sha256: wire::field(&header, 16),
    };
    let expected_len = id.shard_file_bytes();
    if !matches!(expected_len, Ok(bytes) if bytes == length) {
        return Ok(None);
    }
    Ok(Some((id, usize::from(header[48]))))
}

/// Restore exact bytes using an independent expected SHA-256. Reject foreign
/// identities and repeated indices. Corrupt shares with failed checksums count
/// as erasures. The sink is provisional until the final digest matches.
pub fn recover<R: Read + Seek>(
    offered: &mut [R],
    expected_sha256: Hash,
    mut private_output: impl Write,
) -> Result<RecoveryStats> {
    if offered.len() > 6 {
        return Err(Error::Limit("offered shards"));
    }
    let mut indexes = [None; 6];
    let mut identity = None;
    for (i, source) in offered.iter_mut().enumerate() {
        let Some((id, index)) = inspect(source)? else {
            continue;
        };
        if id.sha256 != expected_sha256 || identity.is_some_and(|prior| prior != id) {
            return Err(Error::Incompatible(
                "archive shard identity or expected digest",
            ));
        }
        if indexes[index].replace(i).is_some() {
            return Err(Error::Duplicate("shard index"));
        }
        identity = Some(id);
    }
    let available = indexes.iter().flatten().count();
    if available < 4 {
        return Err(Error::InsufficientShards {
            stripe: 0,
            valid: available,
        });
    }
    let id = identity.unwrap();
    let mut stats = RecoveryStats {
        unavailable_shards: 6 - available,
        ..RecoveryStats::default()
    };
    let mut shares: [Vec<u8>; 6] = array::from_fn(|_| Vec::new());
    for share in &mut shares {
        *share = wire::zeroed(SHARD_BYTES)?;
    }
    let mut recovered = wire::zeroed(STRIPE_BYTES)?;
    let mut remaining = id.length;
    let mut hash = Sha256::new();
    let mut last_set = None;
    let mut inverse = [[0; 4]; 4];
    while remaining != 0 {
        let n = remaining.min(STRIPE_BYTES as u64) as usize;
        let width = n.div_ceil(4);
        let mut valid = [0; 4];
        let mut count = 0;
        for (i, candidate) in indexes.iter().enumerate() {
            let Some(j) = candidate else {
                continue;
            };
            let source = &mut offered[*j];
            let share = &mut shares[i][..width];
            source.read_exact(share)?;
            let checksum = wire::read_array::<32>(source)?;
            if checksum != share_digest(id, i, stats.stripes, share) {
                stats.corrupt_shares = wire::add(stats.corrupt_shares, 1)?;
            } else if count < 4 {
                valid[count] = i;
                count += 1;
            }
        }
        if count < 4 {
            return Err(Error::InsufficientShards {
                stripe: stats.stripes,
                valid: count,
            });
        }
        if last_set != Some(valid) {
            inverse = invert(valid.map(|i| MATRIX[i]))?;
            last_set = Some(valid);
        }
        let data = valid.map(|i| &shares[i][..width]);
        for (row, out) in inverse
            .into_iter()
            .zip(recovered[..width * 4].chunks_exact_mut(width))
        {
            combine(row, data, out);
        }
        if recovered[n..width * 4].iter().any(|&v| v != 0) {
            return Err(Error::Integrity("archive stripe padding"));
        }
        hash.update(&recovered[..n]);
        private_output.write_all(&recovered[..n])?;
        stats.stripes += 1;
        stats.bytes = wire::add(stats.bytes, n as u64)?;
        remaining -= n as u64;
    }
    if Hash::from(hash.finalize()) != expected_sha256 {
        return Err(Error::Integrity("independent archive digest"));
    }
    private_output.flush()?;
    Ok(stats)
}

/// Recover to an atomically installed new file. An incorrect digest or any
/// other failure leaves an existing destination intact and publishes no bytes.
pub fn recover_file<R: Read + Seek>(
    offered: &mut [R],
    expected_sha256: Hash,
    destination: &std::path::Path,
) -> Result<RecoveryStats> {
    let _operation = super::begin_operation()?;
    let directory = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    let stats = recover(offered, expected_sha256, staged.as_file_mut())?;
    staged.as_file().sync_all()?;
    wire::publish_new(staged, destination)?;
    Ok(stats)
}
