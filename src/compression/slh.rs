//! Exact SLH-DSA-SHA2-128s equality residual over the 63 frozen authentication nodes.

use super::{Error, Result, wire};

pub(crate) const SIGNATURE_BYTES: usize = 7856;
const NODES: usize = 63;
const NODE_BYTES: usize = 16;

fn offset(node: usize) -> usize {
    2928 + node / 9 * 704 + 560 + 16 * (node % 9)
}

fn mask(signature: &[u8], previous: &[u8]) -> u64 {
    let mut mask = 0;
    for node in 0..NODES {
        let at = offset(node);
        mask |= u64::from(signature[at..at + NODE_BYTES] == previous[at..at + NODE_BYTES]) << node;
    }
    mask
}

pub(crate) struct Residual(Option<u64>);
impl Residual {
    pub(crate) fn plan(signature: &[u8], previous: Option<&[u8]>) -> Self {
        Self(previous.map(|p| mask(signature, p)))
    }
    pub(crate) fn bytes(&self) -> usize {
        match self.0 {
            None => SIGNATURE_BYTES,
            Some(0) => SIGNATURE_BYTES + 1,
            Some(mask) => SIGNATURE_BYTES + 9 - NODE_BYTES * mask.count_ones() as usize,
        }
    }
    pub(crate) fn write(self, signature: &[u8], out: &mut Vec<u8>) {
        match self.0 {
            None => out.extend_from_slice(signature),
            Some(0) => {
                out.push(0);
                out.extend_from_slice(signature);
            }
            Some(mask) => {
                out.push(1);
                out.extend(mask.to_le_bytes());
                let mut last = 0;
                for node in 0..NODES {
                    if mask & (1 << node) != 0 {
                        let at = offset(node);
                        out.extend_from_slice(&signature[last..at]);
                        last = at + NODE_BYTES;
                    }
                }
                out.extend_from_slice(&signature[last..]);
            }
        }
    }
}

pub(crate) fn read(input: &mut &[u8], previous: Option<usize>, output: &mut Vec<u8>) -> Result<()> {
    let Some(previous) = previous else {
        output.extend_from_slice(wire::take(input, SIGNATURE_BYTES)?);
        return Ok(());
    };
    let expected = match wire::byte(input)? {
        0 => 0,
        1 => {
            let value = wire::u64(input)?;
            if value == 0 || value >> 63 != 0 {
                return Err(Error::Format("SLH authentication mask"));
            }
            value
        }
        _ => return Err(Error::Format("SLH residual tag")),
    };
    let start = output.len();
    let mut last = 0;
    for node in 0..NODES {
        if expected & (1 << node) != 0 {
            let at = offset(node);
            output.extend_from_slice(wire::take(input, at - last)?);
            output.extend_from_within(previous + at..previous + at + NODE_BYTES);
            last = at + NODE_BYTES;
        }
    }
    output.extend_from_slice(wire::take(input, SIGNATURE_BYTES - last)?);
    if mask(
        &output[start..],
        &output[previous..previous + SIGNATURE_BYTES],
    ) != expected
    {
        return Err(Error::Format("nonmaximal SLH authentication mask"));
    }
    Ok(())
}
