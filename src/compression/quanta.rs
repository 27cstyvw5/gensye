//! Frozen Q1 transaction-page and B1 block representations.

use super::{
    Error, Result,
    hints::{self, Hint},
    numbers,
    slh::{self, Residual},
    wire,
};
use std::collections::HashMap;

pub const MAX_BYTES: usize = 1 << 20;
pub const MAX_ROWS: usize = 256;
const RECIPIENT_BYTES: usize = 128;
const MAX_ENTRIES: usize = 4 * MAX_ROWS;
const TX_PREFIX: &[u8] = b"\x01\0\0\0\x01\0\0\0\x01";
const TX_TAIL: &[u8] = b"\xff\xff\xff\xff\x02\0\0\0";
const BLOCK_PREFIX_BYTES: usize = 132;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Bytes,
    Transactions,
    Block,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Domain {
    Ml,
    Slh,
    Ec,
    Recipient,
}

#[derive(Clone, Copy)]
enum Part {
    Marker(&'static [u8]),
    Key(Domain, usize),
    MlSignature,
    SlhSignature,
    EcSignature,
}

impl Part {
    fn len(self) -> usize {
        match self {
            Self::Marker(m) => m.len(),
            Self::Key(_, n) => n,
            Self::MlSignature => hints::SIGNATURE_BYTES,
            Self::SlhSignature => slh::SIGNATURE_BYTES,
            Self::EcSignature => 64,
        }
    }
}

const ML: Part = Part::Key(Domain::Ml, 1952);
const SLH: Part = Part::Key(Domain::Slh, 32);
const EC: Part = Part::Key(Domain::Ec, 33);
const MS: Part = Part::MlSignature;
const SS: Part = Part::SlhSignature;
const ES: Part = Part::EcSignature;
const MT: Part = Part::Marker(b"\x02\x01");
const ST: Part = Part::Marker(b"\x04\x02");

struct Layout {
    prefix: &'static [u8],
    parts: &'static [Part],
}

impl Layout {
    fn get(suite: u8) -> Result<Self> {
        let (prefix, parts): (&[u8], &[Part]) = match suite {
            2 => (b"\x02\x01", &[ML, MS]),
            3 => (b"\x03\x01", &[ES, EC, ML, MS]),
            4 => (b"\x04\x02", &[SLH, SS]),
            5 => (b"\x05\x02", &[ES, EC, SLH, SS]),
            6 => (b"\x06", &[MT, ML, MS, ST, SLH, SS]),
            _ => return Err(Error::Format("Q1 authorization suite")),
        };
        Ok(Self { prefix, parts })
    }

    fn witness_len(&self) -> usize {
        self.prefix.len() + self.parts.iter().map(|p| p.len()).sum::<usize>()
    }
}

#[derive(Clone, Copy)]
struct Entry<'a, P> {
    bytes: &'a [u8],
    domain: Domain,
    previous: Option<P>,
}

struct Dict<'a, P> {
    entries: Vec<Entry<'a, P>>,
    indexes: HashMap<&'a [u8], usize>,
}

impl<'a, P: Copy> Dict<'a, P> {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            indexes: HashMap::new(),
        }
    }

    fn add(&mut self, domain: Domain, bytes: &'a [u8]) -> Result<usize> {
        let index = self.entries.len();
        if index == MAX_ENTRIES {
            return Err(Error::Limit("Q1 dictionary entries"));
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| Error::Resource("Q1 dictionary entries"))?;
        self.indexes
            .try_reserve(1)
            .map_err(|_| Error::Resource("Q1 dictionary indexes"))?;
        self.entries.push(Entry {
            bytes,
            domain,
            previous: None,
        });
        self.indexes.insert(bytes, index);
        Ok(index)
    }

    fn put(&mut self, domain: Domain, bytes: &'a [u8], emit: &mut Emit<'_>) -> Result<usize> {
        if let Some(&index) = self.indexes.get(bytes) {
            if self.entries[index].domain != domain {
                return Err(Error::Unsupported("cross-domain Q1 literal reuse"));
            }
            emit.var((index + 1) as u64);
            return Ok(index);
        }
        let index = self.add(domain, bytes)?;
        emit.bytes(&[0]);
        if domain == Domain::Recipient {
            emit.var(bytes.len() as u64);
        }
        emit.bytes(bytes);
        Ok(index)
    }

    fn read(
        &mut self,
        input: &mut &'a [u8],
        domain: Domain,
        fixed: Option<usize>,
    ) -> Result<usize> {
        let reference = wire::var(input, self.entries.len() as u64)? as usize;
        if reference != 0 {
            let at = reference - 1;
            if self.entries[at].domain != domain {
                return Err(Error::Format("Q1 dictionary domain"));
            }
            return Ok(at);
        }
        let n = match fixed {
            Some(n) => n,
            None => wire::var(input, RECIPIENT_BYTES as u64)? as usize,
        };
        let bytes = wire::take(input, n)?;
        if self.indexes.contains_key(bytes) {
            return Err(Error::Format("duplicate Q1 literal"));
        }
        self.add(domain, bytes)
    }
}

struct Row<'a> {
    suite: u8,
    prior: &'a [u8],
    index: u32,
    layout: Layout,
    fields: [&'a [u8]; 6],
    outputs: [(u64, &'a [u8]); 2],
}

fn take_frame<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = wire::u32(input)? as usize;
    wire::take(input, n)
}

fn dissect(mut tx: &[u8]) -> Result<Row<'_>> {
    tx = tx
        .strip_prefix(TX_PREFIX)
        .ok_or(Error::Unsupported("Q1 transaction shape"))?;
    let prior = wire::take(&mut tx, 32)?;
    let index = wire::u32(&mut tx)?;
    let mut witness = take_frame(&mut tx)?;
    let suite = *witness
        .first()
        .ok_or(Error::Unsupported("Q1 empty witness"))?;
    let layout = Layout::get(suite)?;
    witness = witness
        .strip_prefix(layout.prefix)
        .ok_or(Error::Format("Q1 witness marker"))?;
    let mut fields = [&[][..]; 6];
    for (&part, field) in layout.parts.iter().zip(&mut fields) {
        *field = wire::take(&mut witness, part.len())?;
        if let Part::Marker(marker) = part
            && *field != marker
        {
            return Err(Error::Format("Q1 hybrid witness marker"));
        }
    }
    if !witness.is_empty() {
        return Err(Error::Format("Q1 witness length"));
    }
    tx = tx
        .strip_prefix(TX_TAIL)
        .ok_or(Error::Unsupported("Q1 sequence or outputs"))?;
    let mut outputs = [(0, &[][..]); 2];
    for (amount, recipient) in &mut outputs {
        *amount = wire::u64(&mut tx)?;
        *recipient = take_frame(&mut tx)?;
        if recipient.len() > RECIPIENT_BYTES {
            return Err(Error::Unsupported("Q1 recipient length"));
        }
    }
    if tx != [0; 8] {
        return Err(Error::Unsupported("Q1 lock time or trailing bytes"));
    }
    Ok(Row {
        suite,
        prior,
        index,
        layout,
        fields,
        outputs,
    })
}

struct Emit<'a> {
    out: Option<&'a mut Vec<u8>>,
    len: usize,
}
impl Emit<'_> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.len += bytes.len();
        if let Some(out) = self.out.as_deref_mut() {
            out.extend_from_slice(bytes);
        }
    }

    fn var(&mut self, value: u64) {
        self.len += wire::var_len(value);
        if let Some(out) = self.out.as_deref_mut() {
            numbers::write_var(value, out);
        }
    }

    fn hint(&mut self, sig: &[u8]) -> Result<()> {
        let hint = Hint::parse(sig)?;
        self.len += hint.bytes();
        if let Some(out) = self.out.as_deref_mut() {
            hint.pack(sig, out)?;
        }
        Ok(())
    }

    fn slh(&mut self, signature: &[u8], previous: Option<&[u8]>) {
        let residual = Residual::plan(signature, previous);
        self.len += residual.bytes();
        if let Some(out) = self.out.as_deref_mut() {
            residual.write(signature, out);
        }
    }
}

fn encode_rows(raw: &[u8], emit: &mut Emit<'_>) -> Result<()> {
    // At most 256 borrowed frames. Replay only their individual field layouts.
    let mut frames = [&[][..]; MAX_ROWS];
    let mut count = 0;
    let mut remaining = raw;
    while !remaining.is_empty() {
        let slot = frames
            .get_mut(count)
            .ok_or(Error::Unsupported("Q1 row count"))?;
        *slot = take_frame(&mut remaining)?;
        count += 1;
    }
    let mut dict = Dict::new();
    emit.var(count as u64);
    for &tx in &frames[..count] {
        let row = dissect(tx)?;
        emit.bytes(&[row.suite]);
        emit.bytes(row.prior);
        emit.var(u64::from(row.index));
        let mut slh_key = None;
        for (&part, data) in row.layout.parts.iter().zip(row.fields) {
            match part {
                Part::Marker(_) => {}
                Part::Key(domain, _) => {
                    let i = dict.put(domain, data, emit)?;
                    if domain == Domain::Slh {
                        slh_key = Some(i);
                    }
                }
                Part::MlSignature => emit.hint(data)?,
                Part::SlhSignature => {
                    let entry = &mut dict.entries
                        [slh_key.expect("SLH layout defines key before signature")];
                    emit.slh(data, entry.previous);
                    entry.previous = Some(data);
                }
                Part::EcSignature => emit.bytes(data),
            }
        }
        for (amount, recipient) in row.outputs {
            emit.var(amount);
            dict.put(Domain::Recipient, recipient, emit)?;
        }
    }
    Ok(())
}

fn choose_q1(raw: &[u8], out: Option<&mut Vec<u8>>) -> Result<Option<usize>> {
    let mut emit = Emit { out, len: 3 };
    match encode_rows(raw, &mut emit) {
        Ok(()) => Ok((emit.len < raw.len() + 3).then_some(emit.len)),
        Err(Error::Unsupported(_) | Error::Format(_) | Error::Truncated) => Ok(None),
        Err(error) => Err(error),
    }
}

fn block_parts(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32::from_le_bytes(raw.get(128..132)?.try_into().unwrap()) as usize;
    raw.split_at_checked(BLOCK_PREFIX_BYTES.checked_add(n)?)
}

/// Exact byte estimate for the structured candidate, with format metadata included.
/// Returns None when the reference uses a literal page or the shape is outside
/// the frozen structured domain. The estimate avoids rank arithmetic and copies.
pub fn structured_size(raw: &[u8], kind: Kind) -> Result<Option<usize>> {
    if raw.len() > MAX_BYTES {
        return Err(Error::Limit("QUANTA v1 source bytes"));
    }
    match kind {
        Kind::Bytes => Ok(None),
        Kind::Transactions => choose_q1(raw, None),
        Kind::Block => {
            let Some((prefix, remaining)) = block_parts(raw) else {
                return Ok(None);
            };
            Ok(choose_q1(remaining, None)?
                .map(|n| n + prefix.len() + 3)
                .filter(|&n| n < raw.len() + 3))
        }
    }
}

fn valid_kind(kind: Kind) -> Result<&'static [u8; 2]> {
    match kind {
        Kind::Transactions => Ok(b"Q1"),
        Kind::Block => Ok(b"B1"),
        Kind::Bytes => Err(Error::Unsupported("QUANTA v1 opaque kind")),
    }
}

pub fn encode(raw: &[u8], kind: Kind) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_into(raw, kind, &mut out)?;
    Ok(out)
}

pub fn encode_into(raw: &[u8], kind: Kind, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    let result = encode_inner(raw, kind, out);
    if result.is_err() {
        out.clear();
    }
    result
}

fn encode_inner(raw: &[u8], kind: Kind, out: &mut Vec<u8>) -> Result<()> {
    let magic = valid_kind(kind)?;
    if raw.len() > MAX_BYTES {
        return Err(Error::Limit("QUANTA v1 source bytes"));
    }
    out.try_reserve(raw.len() + 3)
        .map_err(|_| Error::Resource("QUANTA encoded bytes"))?;
    out.extend(magic);
    out.push(1);
    let useful = match kind {
        Kind::Transactions => choose_q1(raw, Some(out))?.is_some(),
        Kind::Block => match block_parts(raw) {
            Some((head, tail)) => {
                out.extend_from_slice(head);
                out.extend(b"Q1\x01");
                choose_q1(tail, Some(out))?.is_some() && out.len() < raw.len() + 3
            }
            None => false,
        },
        Kind::Bytes => unreachable!(),
    };
    if !useful {
        out.truncate(3);
        out[2] = 0;
        out.extend_from_slice(raw);
    }
    Ok(())
}

fn room(out: &mut Vec<u8>, count: usize, ceiling: usize) -> Result<()> {
    let total = out.len().checked_add(count).ok_or(Error::Overflow)?;
    if total > ceiling {
        return Err(Error::Limit("QUANTA decoded bytes"));
    }
    out.try_reserve(count)
        .map_err(|_| Error::Resource("QUANTA decoded bytes"))
}

fn decode_row<'a>(
    input: &mut &'a [u8],
    dict: &mut Dict<'a, usize>,
    out: &mut Vec<u8>,
    ceiling: usize,
) -> Result<()> {
    let layout = Layout::get(wire::byte(input)?)?;
    let prior = wire::take(input, 32)?;
    let index = wire::var(input, u32::MAX.into())? as u32;
    let start = out.len();
    let witness_len = layout.witness_len();
    let fixed = 4 + TX_PREFIX.len() + 32 + 4 + 4 + witness_len + TX_TAIL.len() + 8;
    room(out, fixed, ceiling)?;
    out.extend([0; 4]);
    out.extend(TX_PREFIX);
    out.extend_from_slice(prior);
    out.extend(index.to_le_bytes());
    out.extend((witness_len as u32).to_le_bytes());
    out.extend(layout.prefix);
    let mut slh_key = None;
    for &part in layout.parts {
        match part {
            Part::Marker(mark) => out.extend(mark),
            Part::Key(domain, len) => {
                let key = dict.read(input, domain, Some(len))?;
                if domain == Domain::Slh {
                    slh_key = Some(key);
                }
                out.extend_from_slice(dict.entries[key].bytes);
            }
            Part::MlSignature => hints::read(input, out)?,
            Part::SlhSignature => {
                let entry =
                    &mut dict.entries[slh_key.expect("SLH layout defines key before signature")];
                let start = out.len();
                slh::read(input, entry.previous, out)?;
                entry.previous = Some(start);
            }
            Part::EcSignature => out.extend_from_slice(wire::take(input, part.len())?),
        }
    }
    out.extend(TX_TAIL);
    for _ in 0..2 {
        let amount = wire::var(input, u64::MAX)?;
        let key = dict.read(input, Domain::Recipient, None)?;
        let recipient = dict.entries[key].bytes;
        room(out, 12 + recipient.len() + 8, ceiling)?;
        out.extend(amount.to_le_bytes());
        out.extend((recipient.len() as u32).to_le_bytes());
        out.extend_from_slice(recipient);
    }
    out.extend([0; 8]);
    let len = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

fn decode_into_inner(input: &[u8], kind: Kind, out: &mut Vec<u8>, ceiling: usize) -> Result<()> {
    let magic = valid_kind(kind)?;
    if input.len() > MAX_BYTES + 3 {
        return Err(Error::Limit("QUANTA v1 encoded bytes"));
    }
    let mut encoded = input
        .strip_prefix(magic)
        .ok_or(Error::Unsupported("QUANTA v1 format"))?;
    let mode = wire::byte(&mut encoded)?;
    let start = out.len();
    match (kind, mode) {
        (_, 0) => {
            if encoded.len() > ceiling - start {
                return Err(Error::Limit("QUANTA literal bytes"));
            }
            if structured_size(encoded, kind)?.is_some() {
                return Err(Error::Format("QUANTA literal alias"));
            }
            room(out, encoded.len(), ceiling)?;
            out.extend_from_slice(encoded);
        }
        (Kind::Transactions, 1) => {
            let count = wire::var(&mut encoded, MAX_ROWS as u64)?;
            let mut dict = Dict::new();
            for _ in 0..count {
                decode_row(&mut encoded, &mut dict, out, ceiling)?;
            }
            if !encoded.is_empty() {
                return Err(Error::Format("trailing Q1 data"));
            }
        }
        (Kind::Block, 1) => {
            let (head, tail) = block_parts(encoded).ok_or(Error::Format("B1 first transaction"))?;
            room(out, head.len(), ceiling)?;
            out.extend_from_slice(head);
            decode_into_inner(tail, Kind::Transactions, out, ceiling)?;
        }
        _ => return Err(Error::Unsupported("QUANTA v1 mode")),
    }
    if mode == 1 && input.len() >= out.len() - start + 3 {
        return Err(Error::Format("ineffective QUANTA structured mode"));
    }
    Ok(())
}

pub fn decode(input: &[u8], kind: Kind, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    decode_into(input, kind, limit, &mut out)?;
    Ok(out)
}

/// Reuse an output allocation. On any failure the visible output is empty.
pub fn decode_into(input: &[u8], kind: Kind, limit: usize, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    let result = decode_into_inner(input, kind, out, limit.min(MAX_BYTES));
    if result.is_err() {
        out.clear();
    }
    result
}
