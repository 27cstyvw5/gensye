//! Exact QUANTA L1 location-pair interchange.

use super::{Error, Hash, Result, numbers, wire};
use std::collections::BTreeMap;

pub const MAX_ROWS: usize = 8192;
pub type Pair = (Hash, Hash);

pub fn encode_locations(rows: &[Pair]) -> Result<Vec<u8>> {
    if rows.len() > MAX_ROWS {
        return Err(Error::Limit("L1 rows"));
    }
    if rows.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(Error::Format("L1 transaction ID order"));
    }
    let mut grouped: BTreeMap<Hash, Vec<&Hash>> = BTreeMap::new();
    for (id, block) in rows {
        grouped.entry(*block).or_default().push(id);
    }
    let mut plain = b"L1\0".to_vec();
    numbers::write_var(rows.len() as u64, &mut plain);
    let mut packed = b"L1\x01".to_vec();
    numbers::write_var(grouped.len() as u64, &mut packed);
    for (block, ids) in grouped {
        packed.extend(block);
        numbers::write_var(ids.len() as u64, &mut packed);
        for id in ids {
            packed.extend(id);
        }
    }
    if packed.len() < plain.len() + rows.len() * 64 {
        return Ok(packed);
    }
    for (id, block) in rows {
        plain.extend(id);
        plain.extend(block);
    }
    Ok(plain)
}

pub fn decode_locations(bytes: &[u8]) -> Result<Vec<Pair>> {
    if bytes.len() > 5 + 64 * MAX_ROWS {
        return Err(Error::Limit("L1 byte length"));
    }
    let mut input = bytes.strip_prefix(b"L1").ok_or(Error::Format("L1 magic"))?;
    let [mode] = wire::read_array(&mut input)?;
    let count = numbers::read_var(&mut input)?;
    if count > MAX_ROWS as u64 {
        return Err(Error::Limit("L1 rows"));
    }
    let mut rows = Vec::new();
    match mode {
        0 => {
            for _ in 0..count {
                rows.push((wire::read_array(&mut input)?, wire::read_array(&mut input)?));
            }
        }
        1 => {
            for _ in 0..count {
                let block = wire::read_array(&mut input)?;
                let n = numbers::read_var(&mut input)?;
                if n == 0 || n > (MAX_ROWS - rows.len()) as u64 {
                    return Err(Error::Limit("L1 group rows"));
                }
                for _ in 0..n {
                    rows.push((wire::read_array(&mut input)?, block));
                }
            }
            rows.sort_unstable();
        }
        _ => return Err(Error::Format("L1 mode")),
    }
    wire::end(&mut input)?;
    if encode_locations(&rows)? != bytes {
        return Err(Error::Format("L1 representation"));
    }
    Ok(rows)
}
