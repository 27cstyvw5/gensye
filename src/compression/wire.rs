use super::{Error, Result};
use std::io::Read;

pub(crate) fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Overflow)
}

pub(crate) fn mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or(Error::Overflow)
}

pub(crate) fn read_array<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn record<const N: usize>(input: &mut impl Read) -> Result<Option<[u8; N]>> {
    let mut bytes = [0; N];
    match input.read_exact(&mut bytes[..1]) {
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    input.read_exact(&mut bytes[1..])?;
    Ok(Some(bytes))
}

pub(crate) fn end(input: &mut impl Read) -> Result<()> {
    if record::<1>(input)?.is_some() {
        return Err(Error::Format("trailing bytes"));
    }
    Ok(())
}

pub(crate) fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = input.split_at_checked(n).ok_or(Error::Truncated)?;
    *input = b;
    Ok(a)
}

pub(crate) fn array<'a, const N: usize>(input: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    Ok(take(input, N)?.try_into().unwrap())
}

pub(crate) fn byte(input: &mut &[u8]) -> Result<u8> {
    Ok(array::<1>(input)?[0])
}

pub(crate) fn u32(input: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(*array(input)?))
}

pub(crate) fn u64(input: &mut &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(*array(input)?))
}

/// Slice-path LEB128. The tenth octet carries at most one bit.
pub(crate) fn var(input: &mut &[u8], max: u64) -> Result<u64> {
    let mut n = 0;
    for i in 0..10 {
        let v = byte(input)?;
        if i == 9 && v > 1 {
            return Err(Error::Overflow);
        }
        n |= u64::from(v & 127) << (7 * i);
        if v < 128 {
            if (i != 0 && v == 0) || n > max {
                return Err(Error::Format("variable integer"));
            }
            return Ok(n);
        }
    }
    Err(Error::Overflow)
}

pub(crate) fn var_len(value: u64) -> usize {
    ((64 - value.leading_zeros()) as usize).div_ceil(7).max(1)
}
