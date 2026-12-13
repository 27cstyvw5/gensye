//! Canonical fold of disjoint authenticated Patricia intervals.

use super::{Domain, Error, Key, Result};
use crate::{
    Hash256,
    membership::{MAX_KEY_BITS, MAX_KEY_BYTES, Node, empty_root_hash},
};

pub(crate) type Bytes = [u8; MAX_KEY_BYTES];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Span {
    pub low: Bytes,
    pub high: Bytes,
    pub hash: Hash256,
}

impl Span {
    pub fn of(node: &Node) -> Self {
        let (low, bits) = node.bounds_prefix();
        let mut high = low;
        let full = bits / 8;
        let rem = bits % 8;
        if rem != 0 {
            high[full] |= 255 >> rem;
        }
        high[bits.div_ceil(8)..node.domain().key_bytes()].fill(255);
        Self {
            low,
            high,
            hash: node.hash(),
        }
    }

    pub fn covers(self, key: Bytes) -> bool {
        self.low <= key && key <= self.high
    }
}

pub(crate) fn bytes(key: Key) -> Bytes {
    let mut fixed = [0; MAX_KEY_BYTES];
    fixed[..key.as_bytes().len()].copy_from_slice(key.as_bytes());
    fixed
}

pub(crate) fn bit(key: Bytes, index: usize) -> bool {
    key[index / 8] & (128 >> (index % 8)) != 0
}

fn common(low: Bytes, high: Bytes) -> usize {
    low.iter()
        .zip(high)
        .enumerate()
        .find_map(|(i, (a, b))| (a != &b).then(|| i * 8 + (a ^ b).leading_zeros() as usize))
        .unwrap_or(MAX_KEY_BITS)
}

pub(crate) fn fold(domain: Domain, spans: &[Span]) -> Result<(Hash256, usize)> {
    if spans.windows(2).any(|pair| pair[0].high >= pair[1].low) {
        return Err(Error::Invalid(
            "overlapping or unordered Patricia intervals",
        ));
    }
    if spans.is_empty() {
        return Ok((empty_root_hash(domain), 0));
    }
    fn combine(domain: Domain, spans: &[Span], used_bits: usize) -> Result<Hash256> {
        if spans.len() == 1 {
            return Ok(spans[0].hash);
        }
        let prefix = common(spans[0].low, spans.last().unwrap().high);
        if prefix < used_bits || prefix >= domain.key_bits() {
            return Err(Error::Invalid("non-advancing Patricia split"));
        }
        let at = spans.partition_point(|p| !bit(p.low, prefix));
        if at == 0 || at == spans.len() || bit(spans[at - 1].high, prefix) {
            return Err(Error::Invalid("atom crosses Patricia split"));
        }
        let left = combine(domain, &spans[..at], prefix + 1)?;
        let right = combine(domain, &spans[at..], prefix + 1)?;
        let key = Key::from_parts(domain, &spans[0].low[..domain.key_bytes()])?;
        Ok(Node::branch_at(domain, key, prefix, left, right)?.hash())
    }
    Ok((combine(domain, spans, 0)?, spans.len() - 1))
}
