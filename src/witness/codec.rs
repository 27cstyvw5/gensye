//! The experimental versioned shared frontier envelope.

use super::{
    Boundary, Error, Key, Limits, Result, Witness,
    anchor::{DOMAINS, index},
    interval::Span,
    proof::{Atom, Frontier, needs_value, prefix_bytes},
    reserve, reserve_work,
};
use crate::{
    aegis_state_commitment::PARENT_STATE_BYTES,
    authenticated_utxo::{MAX_RECIPIENT_BYTES, decode_value, encode_value},
    membership::{MAX_KEY_BYTES, MAX_NODE_BYTES, Node},
};
use std::io::{Read, Write};

const MAX_VALUE_BYTES: usize = 22 + MAX_RECIPIENT_BYTES;

const MAGIC: &[u8; 8] = b"GSCWIT\x01\0";

struct Output<W> {
    writer: W,
    used: usize,
    cap: usize,
}
impl<W: Write> Output<W> {
    fn emit(&mut self, data: &[u8]) -> Result<()> {
        self.used = self
            .used
            .checked_add(data.len())
            .ok_or(Error::Limit("witness byte count"))?;
        if self.used > self.cap {
            return Err(Error::Limit("witness byte count"));
        }
        Ok(self.writer.write_all(data)?)
    }
}

/// Encode to a private sink with the bounds applied before each write.
pub fn encode(witness: &Witness, writer: impl Write, limits: Limits) -> Result<usize> {
    let _work = reserve_work()?;
    let limits = limits.checked()?;
    let count: usize = DOMAINS.iter().map(|&d| witness.queries(d).len()).sum();
    if count > limits.max_queries || witness.atom_count() > limits.max_atoms {
        return Err(Error::Limit("witness query or atom count"));
    }
    let mut out = Output {
        writer,
        used: 0,
        cap: limits.max_bytes,
    };
    out.emit(MAGIC)?;
    out.emit(&witness.boundary().encode())?;
    for domain in DOMAINS {
        let frontier = &witness.frontiers[index(domain)];
        out.emit(&(frontier.keys.len() as u32).to_be_bytes())?;
        out.emit(&(frontier.atoms.len() as u32).to_be_bytes())?;
        let mut previous = None;
        for &key in &frontier.keys {
            let prefix = prefix_bytes(previous, key);
            out.emit(&[prefix as u8])?;
            out.emit(&key.as_bytes()[prefix..])?;
            previous = Some(key);
        }
        for atom in &frontier.atoms {
            let node = atom.node.encode();
            out.emit(&[node.len() as u8])?;
            out.emit(&node)?;
            match &atom.value {
                Some(value) => {
                    let bytes = encode_value(value)?;
                    out.emit(&(bytes.len() as u16).to_be_bytes())?;
                    out.emit(&bytes)?;
                }
                None if needs_value(&frontier.keys, &atom.node) => out.emit(&[0; 2])?,
                None => {}
            }
        }
    }
    out.writer.flush()?;
    Ok(out.used)
}

/// Decode strict binary syntax without treating the enclosed boundary as trusted.
/// Counts and bytes are bounded individually before parsing node and value records.
pub fn decode(mut input: &[u8], limits: Limits) -> Result<Witness> {
    let _work = reserve_work()?;
    let limits = limits.checked()?;
    if input.len() > limits.max_bytes {
        return Err(Error::Limit("encoded bytes"));
    }
    if &array::<8>(&mut input)? != MAGIC {
        return Err(Error::UnsupportedVersion);
    }
    let boundary =
        Boundary::decode(&array::<PARENT_STATE_BYTES>(&mut input)?).map_err(Error::Invalid)?;
    let mut frontiers: [Frontier; 3] = Default::default();
    let mut total_keys = 0;
    let mut total_atoms = 0;

    for domain in DOMAINS {
        let queries = u32::from_be_bytes(array(&mut input)?) as usize;
        let atoms = u32::from_be_bytes(array(&mut input)?) as usize;
        if queries > limits.max_queries - total_keys
            || atoms > limits.max_atoms - total_atoms
            || (queries == 0 && atoms != 0)
            || atoms > 1 + queries * domain.key_bits()
        {
            return Err(Error::Limit("witness declared counts"));
        }
        total_keys += queries;
        total_atoms += atoms;
        let frontier = &mut frontiers[index(domain)];
        let mut previous: Option<Key> = None;
        let width = domain.key_bytes();
        for _ in 0..queries {
            let retained = array::<1>(&mut input)?[0] as usize;
            if retained >= width || (previous.is_none() && retained != 0) {
                return Err(Error::Invalid("query shared prefix length"));
            }
            let mut raw = [0; MAX_KEY_BYTES];
            if let Some(last) = previous {
                raw[..retained].copy_from_slice(&last.as_bytes()[..retained]);
            }
            input.read_exact(&mut raw[retained..width])?;
            let key = Key::from_parts(domain, &raw[..width])?;
            if previous.is_some_and(|last| last >= key) || prefix_bytes(previous, key) != retained {
                return Err(Error::Invalid("query order or canonical prefix"));
            }
            if frontier.keys.len() == frontier.keys.capacity() {
                reserve(&mut frontier.keys, 1)?;
            }
            frontier.keys.push(key);
            previous = Some(key);
        }
        let mut previous_high = None;
        for _ in 0..atoms {
            let len = array::<1>(&mut input)?[0] as usize;
            if len == 0 || len > MAX_NODE_BYTES {
                return Err(Error::Invalid("atom length"));
            }
            let mut raw = [0; MAX_NODE_BYTES];
            input.read_exact(&mut raw[..len])?;
            let node = Node::decode(domain, &raw[..len])?;
            let span = Span::of(&node);
            if previous_high.is_some_and(|last| last >= span.low) {
                return Err(Error::Invalid("atom order or overlap"));
            }
            previous_high = Some(span.high);
            let value = if needs_value(&frontier.keys, &node) {
                let n = u16::from_be_bytes(array(&mut input)?) as usize;
                if n > MAX_VALUE_BYTES {
                    return Err(Error::Limit("witness live value bytes"));
                }
                if n != 0 {
                    let (value, rest) = input
                        .split_at_checked(n)
                        .ok_or(Error::Invalid("truncated live value"))?;
                    input = rest;
                    Some(decode_value(value)?)
                } else {
                    None
                }
            } else {
                None
            };
            if frontier.atoms.len() == frontier.atoms.capacity() {
                reserve(&mut frontier.atoms, 1)?;
            }
            frontier.atoms.push(Atom { node, value });
        }
    }
    if !input.is_empty() {
        return Err(Error::Invalid("trailing bytes"));
    }
    Ok(Witness {
        boundary,
        frontiers,
    })
}

fn array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let mut buffer = [0; N];
    input.read_exact(&mut buffer)?;
    Ok(buffer)
}
