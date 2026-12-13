//! The frozen ML-DSA-65 colexicographic hint representation.

use super::{Error, Result, wire};
use std::{cmp::Ordering, sync::OnceLock};

pub const SIGNATURE_BYTES: usize = 3309;
pub const PREFIX_BYTES: usize = 3248;
const POSITIONS: usize = 1536;
const MAX_HINTS: usize = 55;
const LIMBS: usize = 6;
const WIDTH: [usize; 56] = [
    0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 22, 23,
    24, 25, 25, 26, 27, 27, 28, 29, 29, 30, 31, 31, 32, 33, 33, 34, 35, 35, 36, 37, 37, 38, 39, 39,
    40, 40, 41, 42, 42, 43,
];

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Wide([u64; LIMBS]);

impl Ord for Wide {
    fn cmp(&self, rhs: &Self) -> Ordering {
        self.0.iter().rev().cmp(rhs.0.iter().rev())
    }
}
impl PartialOrd for Wide {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}

impl Wide {
    fn checked_add(mut self, rhs: Self) -> Result<Self> {
        let mut carry = false;
        for (lhs, rhs) in self.0.iter_mut().zip(rhs.0) {
            (*lhs, carry) = lhs.carrying_add(rhs, carry);
        }
        if carry {
            Err(Error::Overflow)
        } else {
            Ok(self)
        }
    }
    fn checked_sub(mut self, rhs: Self) -> Result<Self> {
        let mut borrow = false;
        for (lhs, rhs) in self.0.iter_mut().zip(rhs.0) {
            (*lhs, borrow) = lhs.borrowing_sub(rhs, borrow);
        }
        if borrow {
            Err(Error::Overflow)
        } else {
            Ok(self)
        }
    }
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut buf = [0; 8 * LIMBS];
        buf[..bytes.len()].copy_from_slice(bytes);
        Self(std::array::from_fn(|i| {
            u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().unwrap())
        }))
    }
    fn push(self, width: usize, out: &mut Vec<u8>) {
        let mut remaining = width;
        for word in self.0 {
            let count = remaining.min(8);
            out.extend_from_slice(&word.to_le_bytes()[..count]);
            remaining -= count;
            if remaining == 0 {
                break;
            }
        }
    }
}

struct Choose(Box<[Wide]>);

impl Choose {
    fn get(&self, n: usize, k: usize) -> Wide {
        self.0[k * (POSITIONS + 1) + n]
    }
    fn row(&self, k: usize) -> &[Wide] {
        let start = k * (POSITIONS + 1);
        &self.0[start..start + POSITIONS + 1]
    }
}

fn table() -> Result<&'static Choose> {
    static TABLE: OnceLock<Choose> = OnceLock::new();
    if let Some(table) = TABLE.get() {
        return Ok(table);
    }
    // Serialize the initial table construction. Fallible
    // allocation is kept outside the published result so it may be retried.
    static INITIALIZE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = INITIALIZE
        .lock()
        .map_err(|_| Error::Resource("binomial initialization"))?;
    if let Some(table) = TABLE.get() {
        return Ok(table);
    }
    let stride = POSITIONS + 1;
    let size = stride * (MAX_HINTS + 1);
    let mut data = Vec::new();
    data.try_reserve_exact(size)
        .map_err(|_| Error::Resource("binomial table"))?;
    data.resize(size, Wide::default());
    let one = Wide::from_bytes(&[1]);
    data[..stride].fill(one);
    for k in 1..=MAX_HINTS {
        let start = k * stride;
        for n in k..=POSITIONS {
            data[start + n] = data[start + n - 1].checked_add(data[start + n - 1 - stride])?;
        }
    }
    let _ = TABLE.set(Choose(data.into_boxed_slice()));
    Ok(TABLE.get().unwrap())
}

pub(crate) struct Hint {
    positions: [u16; MAX_HINTS],
    count: usize,
}

impl Hint {
    pub(crate) fn parse(signature: &[u8]) -> Result<Self> {
        if signature.len() != SIGNATURE_BYTES {
            return Err(Error::Format("ML-DSA-65 signature length"));
        }
        let positions = &signature[PREFIX_BYTES..PREFIX_BYTES + MAX_HINTS];
        let ends = &signature[PREFIX_BYTES + MAX_HINTS..];
        let mut absolute = [0; MAX_HINTS];
        let mut start = 0;
        for (group, &end) in ends.iter().enumerate() {
            let end = usize::from(end);
            if !(start..=MAX_HINTS).contains(&end)
                || positions[start..end].windows(2).any(|p| p[0] >= p[1])
            {
                return Err(Error::Format("ML-DSA-65 hint positions"));
            }
            for at in start..end {
                absolute[at] = (256 * group) as u16 + u16::from(positions[at]);
            }
            start = end;
        }
        if positions[start..].iter().any(|&p| p != 0) {
            return Err(Error::Format("ML-DSA-65 hint padding"));
        }
        Ok(Self {
            positions: absolute,
            count: start,
        })
    }
    pub(crate) fn bytes(&self) -> usize {
        PREFIX_BYTES + 1 + WIDTH[self.count]
    }

    pub(crate) fn pack(&self, signature: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let mut rank = Wide::default();
        if self.count != 0 {
            let choices = table()?;
            for (i, &position) in self.positions[..self.count].iter().enumerate() {
                rank = rank.checked_add(choices.get(usize::from(position), i + 1))?;
            }
        }
        out.extend_from_slice(&signature[..PREFIX_BYTES]);
        out.push(self.count as u8);
        rank.push(WIDTH[self.count], out);
        Ok(())
    }
}

pub(crate) fn read(input: &mut &[u8], out: &mut Vec<u8>) -> Result<()> {
    let prefix = wire::take(input, PREFIX_BYTES)?;
    let count = usize::from(wire::byte(input)?);
    let width = *WIDTH
        .get(count)
        .ok_or(Error::Format("ML-DSA-65 hint count"))?;
    let mut rank = Wide::from_bytes(wire::take(input, width)?);
    let mut positions = [0u16; MAX_HINTS];
    if count != 0 {
        let table = table()?;
        if rank >= table.get(POSITIONS, count) {
            return Err(Error::Format("ML-DSA-65 hint rank"));
        }
        let mut upper = POSITIONS;
        for i in (1..=count).rev() {
            let candidates = &table.row(i)[i - 1..upper];
            let pivot = candidates.partition_point(|&coefficient| coefficient <= rank);
            let position = i + pivot - 2;
            rank = rank.checked_sub(candidates[pivot - 1])?;
            positions[i - 1] = position as u16;
            upper = position;
        }
        if rank != Wide::default() {
            return Err(Error::Format("ML-DSA-65 hint residual"));
        }
    }
    out.extend_from_slice(prefix);
    out.extend(positions[..count].iter().map(|&p| p as u8));
    out.extend(std::iter::repeat_n(0, MAX_HINTS - count));
    for group in 1..=6 {
        let end = positions[..count].partition_point(|&p| usize::from(p) < 256 * group);
        out.push(end as u8);
    }
    Ok(())
}

pub fn encode(signature: &[u8]) -> Result<Vec<u8>> {
    let hint = Hint::parse(signature)?;
    let mut out = Vec::with_capacity(hint.bytes());
    hint.pack(signature, &mut out)?;
    Ok(out)
}

pub fn decode(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(SIGNATURE_BYTES);
    read(&mut input, &mut out)?;
    if !input.is_empty() {
        return Err(Error::Format("trailing ML-DSA-65 hint bytes"));
    }
    Ok(out)
}
