//! QUANTA framing for a bounded sequence of canonical native blocks.

use super::{Error, Hash, MAX_OBJECT_BYTES, Result, wire};
use crate::{
    Block, DevnetPolicy, NetworkParams,
    compression::{
        quanta::Kind,
        stream::{self, Expect, Limits, Policy, Stats},
    },
    merkle_root,
    network::decode_block,
};
use std::{
    io::{Read, Seek, Write},
    path::Path,
};

pub const MAX_BLOCKS: u64 = 4096;

fn limits() -> Result<Limits> {
    // One MiB per chunk, with a 64 MiB decoded archive cap.
    Ok(Limits::native_object(MAX_OBJECT_BYTES, 64)?)
}

/// Compress the length-prefixed stream produced by the native store. Output is
/// provisional until success. The returned SHA-256 covers exact framed bytes.
pub(crate) fn pack(source: impl Read, output: impl Write, policy: Policy) -> Result<Stats> {
    Ok(stream::encode(
        source,
        output,
        Kind::Bytes,
        limits()?,
        policy,
    )?)
}

/// Reconstruct into private scratch and authenticate the entire byte stream
/// before exposing blocks. Each block also passes the native structural
/// decoder and Merkle check. Use the ordinary chain validator for consensus.
pub fn visit_recovered(
    source: impl Read,
    expected_sha256: Hash,
    scratch: &Path,
    params: &NetworkParams,
    policy: &DevnetPolicy,
    mut visit: impl FnMut(Block, &[u8]) -> Result<()>,
) -> Result<Stats> {
    let _operation = super::begin_operation()?;
    let mut staged = tempfile::tempfile_in(scratch)?;
    let stats = stream::decode(
        source,
        &mut staged,
        limits()?,
        Expect {
            kind: Some(Kind::Bytes),
            sha256: Some(expected_sha256),
        },
    )?;
    staged.rewind()?;
    let mut count = 0;
    let mut previous: Option<(u64, crate::Hash256)> = None;
    while let Some(prefix) = wire::record::<4>(&mut staged)? {
        let length = u32::from_le_bytes(prefix) as usize;
        if length > params.max_block_bytes || count == MAX_BLOCKS {
            return Err(Error::Limit("archived block length or count"));
        }
        let mut bytes = wire::zeroed(length)?;
        staged.read_exact(&mut bytes)?;
        let block = decode_block(&bytes, params, policy)?;
        if block.header.merkle_root != merkle_root(&block.transactions) {
            return Err(Error::Integrity("archived block Merkle root"));
        }
        if let Some((height, hash)) = previous
            && (height.checked_add(1) != Some(block.header.height)
                || hash != block.header.previous_block_hash)
        {
            return Err(Error::Integrity("archived block sequence"));
        }
        previous = Some((block.header.height, block.hash()));
        visit(block, &bytes)?;
        count += 1;
    }
    if count == 0 {
        return Err(Error::Format("empty block archive"));
    }
    Ok(stats)
}
