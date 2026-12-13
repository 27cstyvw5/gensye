//! Exact QUANTA N1 lanes and the extended archive lane.

use super::{Error, Result, wire};
use std::io::Read;

pub const MAX_VALUES: usize = 256;

/// Write a minimal unsigned LEB128 integer.
pub fn write_var(mut value: u64, out: &mut Vec<u8>) {
    while value >= 128 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Read a minimal unsigned LEB128 integer without overflow.
pub fn read_var(input: &mut impl Read) -> Result<u64> {
    let mut result = 0;
    for i in 0..10 {
        let [byte] = wire::read_array(input)?;
        if i == 9 && byte > 1 {
            return Err(Error::Overflow);
        }
        result |= u64::from(byte & 127) << (7 * i);
        if byte & 128 == 0 {
            return if i != 0 && byte == 0 {
                Err(Error::Format("variable integer"))
            } else {
                Ok(result)
            };
        }
    }
    Err(Error::Overflow)
}

fn width(value: u64) -> usize {
    (64 - value.leading_zeros()) as usize
}

fn var_len(value: u64) -> usize {
    width(value).div_ceil(7).max(1)
}

fn packed_len(n: usize, bits: usize) -> usize {
    1 + (n * bits).div_ceil(8)
}

fn maximum(values: impl Iterator<Item = u64>) -> usize {
    width(values.max().unwrap_or(0))
}

fn pack(values: impl Iterator<Item = u64>, bits: usize, out: &mut Vec<u8>) {
    out.push(bits as u8);
    let mut buffered = 0;
    let mut word = 0u128;
    for value in values {
        word |= u128::from(value) << buffered;
        buffered += bits;
        while buffered >= 8 {
            out.push(word as u8);
            word >>= 8;
            buffered -= 8;
        }
    }
    if buffered != 0 {
        out.push(word as u8);
    }
}

fn unpack(input: &mut &[u8], n: usize) -> Result<Vec<u64>> {
    let bits = usize::from(wire::read_array::<1>(input)?[0]);
    if bits > 64 {
        return Err(Error::Format("bit width"));
    }
    let mask = (1u128 << bits) - 1;
    let mut buffered = 0;
    let mut word = 0u128;
    let mut values = Vec::with_capacity(n);
    for _ in 0..n {
        while buffered < bits {
            word |= u128::from(wire::read_array::<1>(input)?[0]) << buffered;
            buffered += 8;
        }
        values.push((word & mask) as u64);
        word >>= bits;
        buffered -= bits;
    }
    if word != 0 {
        return Err(Error::Format("bit padding"));
    }
    Ok(values)
}

fn lane(values: &[u64], archive: bool, out: &mut Vec<u8>) {
    let n = values.len();
    let first = values.first().copied().unwrap_or(0);
    let low = values.iter().copied().min().unwrap_or(0);
    let high = values.iter().copied().max().unwrap_or(0);
    let xor = || {
        values
            .iter()
            .copied()
            .zip(std::iter::once(0).chain(values.iter().copied()))
            .map(|(a, b)| a ^ b)
    };
    let delta = || values.windows(2).map(|w| w[1] - w[0]);
    let q = || values.iter().map(|x| x / 10_000);
    let rem = || values.iter().map(|x| x % 10_000);
    let xor_bits = maximum(xor());
    let q_bits = width(high / 10_000);
    let rem_bits = if archive { 0 } else { maximum(rem()) };
    let ascending = archive && n > 1 && values.windows(2).all(|w| w[0] <= w[1]);
    let delta_bits = if ascending { maximum(delta()) } else { 0 };
    let sizes = [
        8 * n,
        values.iter().map(|&v| var_len(v)).sum(),
        packed_len(n, width(high)),
        var_len(low) + packed_len(n, width(high - low)),
        packed_len(n, xor_bits),
        if archive {
            usize::MAX
        } else {
            packed_len(n, q_bits) + packed_len(n, rem_bits)
        },
        if ascending {
            var_len(first) + packed_len(n - 1, delta_bits)
        } else {
            usize::MAX
        },
    ];
    let mode = (0..sizes.len()).min_by_key(|&i| (sizes[i], i)).unwrap();
    out.push(mode as u8);
    match mode {
        0 => values.iter().for_each(|v| out.extend(v.to_le_bytes())),
        1 => values.iter().for_each(|&v| write_var(v, out)),
        2 => pack(values.iter().copied(), width(high), out),
        3 => {
            write_var(low, out);
            pack(values.iter().map(|&v| v - low), width(high - low), out);
        }
        4 => pack(xor(), xor_bits, out),
        5 => {
            pack(q(), q_bits, out);
            pack(rem(), rem_bits, out);
        }
        _ => {
            write_var(first, out);
            pack(delta(), delta_bits, out);
        }
    }
}

fn read_lane(input: &mut &[u8], n: usize, archive: bool) -> Result<Vec<u64>> {
    let start = *input;
    let [mode] = wire::read_array(input)?;
    let mut values;
    match mode {
        0 => {
            values = (0..n)
                .map(|_| Ok(u64::from_le_bytes(wire::read_array(input)?)))
                .collect::<Result<_>>()?
        }
        1 => values = (0..n).map(|_| read_var(input)).collect::<Result<_>>()?,
        2 => values = unpack(input, n)?,
        3 => {
            let base = read_var(input)?;
            values = unpack(input, n)?;
            for v in &mut values {
                *v = wire::add(base, *v)?;
            }
        }
        4 => {
            values = unpack(input, n)?;
            let mut last = 0;
            for v in &mut values {
                last ^= *v;
                *v = last;
            }
        }
        5 if !archive => {
            values = unpack(input, n)?;
            for (v, r) in values.iter_mut().zip(unpack(input, n)?) {
                if r >= 10_000 {
                    return Err(Error::Format("numerical remainder"));
                }
                *v = wire::add(wire::mul(*v, 10_000)?, r)?;
            }
        }
        6 if archive && n > 1 => {
            let mut last = read_var(input)?;
            values = Vec::with_capacity(n);
            values.push(last);
            for delta in unpack(input, n - 1)? {
                last = wire::add(last, delta)?;
                values.push(last);
            }
        }
        _ => return Err(Error::Format("numerical lane mode")),
    }
    let mut canonical = Vec::new();
    lane(&values, archive, &mut canonical);
    if canonical != start[..start.len() - input.len()] {
        return Err(Error::Format("numerical lane"));
    }
    Ok(values)
}

/// Exact byte-compatible QUANTA N1 representation.
pub fn encode(values: &[u64]) -> Result<Vec<u8>> {
    if values.len() > MAX_VALUES {
        return Err(Error::Limit("numerical lane"));
    }
    let mut out = b"N1".to_vec();
    write_var(values.len() as u64, &mut out);
    lane(values, false, &mut out);
    Ok(out)
}

pub fn decode(bytes: &[u8]) -> Result<Vec<u64>> {
    let mut input = bytes.strip_prefix(b"N1").ok_or(Error::Format("N1 magic"))?;
    let n = read_var(&mut input)?;
    if n > MAX_VALUES as u64 {
        return Err(Error::Limit("numerical lane"));
    }
    let values = read_lane(&mut input, n as usize, false)?;
    wire::end(&mut input)?;
    Ok(values)
}

#[cfg(feature = "archive")]
pub(crate) fn write_archive(values: &[u64], out: &mut Vec<u8>) {
    lane(values, true, out);
}

#[cfg(feature = "archive")]
pub(crate) fn read_archive(input: &mut &[u8], count: usize) -> Result<Vec<u64>> {
    read_lane(input, count, true)
}
