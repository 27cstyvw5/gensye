//! Lossless archival framing for exact native proof bytes. Authentication belongs to
//! the native verifier with the caller's trusted context, domain, and query.

use super::{Error, Result, numbers, wire};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    ops::Range,
};

pub const CHUNK_BYTES: usize = 1 << 20;
pub const CHUNK_RECORDS: usize = numbers::MAX_VALUES;
const MAGIC: &[u8; 8] = b"GSCPRF\x02\0";
const HISTORY_HEADER: usize = 174;
const MAX_COMPONENTS: usize = CHUNK_BYTES / 32;

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = input.split_at_checked(n).ok_or(Error::Truncated)?;
    *input = b;
    Ok(a)
}

fn bounded(value: u64, max: usize, field: &'static str) -> Result<usize> {
    if value > max as u64 {
        return Err(Error::Limit(field));
    }
    Ok(value as usize)
}

fn frames(mut raw: &[u8]) -> Result<Vec<&[u8]>> {
    let mut records = Vec::new();
    while !raw.is_empty() {
        if records.len() == CHUNK_RECORDS {
            return Err(Error::Limit("records per proof chunk"));
        }
        let len = u32::from_le_bytes(wire::read_array(&mut raw)?) as usize;
        records.push(take(&mut raw, len)?);
    }
    Ok(records)
}

fn residual(records: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    numbers::write_var(records.len() as u64, &mut out);
    let mut previous: &[u8] = &[];
    for &current in records {
        let prefix = previous
            .iter()
            .zip(current)
            .take_while(|(a, b)| a == b)
            .count();
        let limit = previous.len().min(current.len()) - prefix;
        let suffix = previous
            .iter()
            .rev()
            .zip(current.iter().rev())
            .take(limit)
            .take_while(|(a, b)| a == b)
            .count();
        let middle = &current[prefix..current.len() - suffix];
        for value in [prefix, suffix, middle.len()] {
            numbers::write_var(value as u64, &mut out);
        }
        out.extend(middle);
        previous = current;
    }
    out
}

fn read_residual(mut data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut previous: Range<usize> = 0..0;
    let n = bounded(numbers::read_var(&mut data)?, CHUNK_RECORDS, "A1 count")?;
    for _ in 0..n {
        let p = bounded(numbers::read_var(&mut data)?, previous.len(), "A1 prefix")?;
        let s = bounded(
            numbers::read_var(&mut data)?,
            previous.len() - p,
            "A1 suffix",
        )?;
        let m = bounded(
            numbers::read_var(&mut data)?,
            max_bytes - out.len(),
            "A1 literal",
        )?;
        let len = p + s + m;
        if 4 + len > max_bytes - out.len() {
            return Err(Error::Limit("A1 reconstructed size"));
        }
        let middle = take(&mut data, m)?;
        out.extend((len as u32).to_le_bytes());
        let start = out.len();
        out.extend_from_within(previous.start..previous.start + p);
        out.extend(middle);
        out.extend_from_within(previous.end - s..previous.end);
        previous = start..out.len();
    }
    wire::end(&mut data)?;
    Ok(out)
}

/// Encode an exact QUANTA A1 chunk, including its opaque raw fallback.
pub fn encode_a1(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() > CHUNK_BYTES {
        return Err(Error::Limit("A1 input bytes"));
    }
    let mut out = b"A1\0".to_vec();
    if let Ok(records) = frames(raw) {
        let candidate = residual(&records);
        if candidate.len() < raw.len() {
            out[2] = 1;
            out.extend(candidate);
            return Ok(out);
        }
    }
    out.extend(raw);
    Ok(out)
}

pub fn decode_a1(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > CHUNK_BYTES + 3 {
        return Err(Error::Limit("A1 encoded bytes"));
    }
    let mut input = data.strip_prefix(b"A1").ok_or(Error::Format("A1 magic"))?;
    let raw = match wire::read_array::<1>(&mut input)? {
        [0] => input.to_vec(),
        [1] => read_residual(input, CHUNK_BYTES)?,
        _ => return Err(Error::Format("A1 mode")),
    };
    if encode_a1(&raw)? != data {
        return Err(Error::Format("A1 representation"));
    }
    Ok(raw)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryShape {
    pub domain: u8,
    pub branches: usize,
}

fn be16(input: &mut &[u8]) -> Result<usize> {
    Ok(u16::from_be_bytes(wire::read_array(input)?) as usize)
}

fn history_parts(raw: &[u8], mut span: impl FnMut(Range<usize>)) -> Result<HistoryShape> {
    if raw.len() < HISTORY_HEADER || raw.len() > HISTORY_HEADER + 65536 || raw[..2] != [1, 1] {
        return Err(Error::Format("history envelope header"));
    }
    let mut input = &raw[HISTORY_HEADER..];
    if u32::from_be_bytes(wire::field(raw, 170)) as usize != input.len() {
        return Err(Error::Format("history membership length"));
    }
    let [version, domain, key_size] = wire::read_array(&mut input)?;
    let len = match (version, domain, key_size) {
        (1, 1, 36) => 36,
        (1, 2, 32) => 32,
        _ => return Err(Error::Format("history membership key")),
    };
    take(&mut input, len)?;
    let branches = be16(&mut input)?;
    if branches > len * 8 {
        return Err(Error::Limit("history branch count"));
    }
    span(1..170);
    let mut last_bits = None;
    for _ in 0..branches {
        let bits = be16(&mut input)?;
        if bits >= len * 8 || last_bits.is_some_and(|last| bits <= last) {
            return Err(Error::Format("history branch prefix bits"));
        }
        let prefix = take(&mut input, bits.div_ceil(8))?;
        if bits % 8 != 0 && prefix.last().unwrap() & (255 >> (bits % 8)) != 0 {
            return Err(Error::Format("history branch prefix padding"));
        }
        let start = raw.len() - input.len();
        take(&mut input, 64)?;
        span(start..start + 32);
        span(start + 32..start + 64);
        last_bits = Some(bits);
    }
    match wire::read_array::<1>(&mut input)? {
        [0] | [1] => {}
        [2] if wire::read_array::<1>(&mut input)?[0] == key_size => {
            take(&mut input, len)?;
        }
        _ => return Err(Error::Format("history terminal")),
    }
    wire::end(&mut input)?;
    Ok(HistoryShape { domain, branches })
}

/// Read envelope structure for the frozen history format. Use the native proof
/// decoder and verifier to establish proof semantics and authentication.
pub fn inspect_history_envelope(raw: &[u8]) -> Result<HistoryShape> {
    history_parts(raw, |_| {})
}

fn dictionary(records: &[&[u8]]) -> Option<Vec<u8>> {
    let mut counts = BTreeMap::<&[u8], (u32, u64)>::new();
    let mut shapes = Vec::with_capacity(records.len());
    let mut domain = None;
    for &record in records {
        let mut spans = Vec::new();
        let shape = history_parts(record, |range| spans.push(range)).ok()?;
        if domain
            .replace(shape.domain)
            .is_some_and(|prior| prior != shape.domain)
        {
            return None;
        }
        for span in &spans {
            counts.entry(&record[span.clone()]).or_default().0 += 1;
        }
        shapes.push(spans);
    }
    counts.retain(|_, (n, _)| *n >= 2);
    if counts.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    numbers::write_var(counts.len() as u64, &mut out);
    for (i, (component, (_, index))) in counts.iter_mut().enumerate() {
        *index = i as u64;
        numbers::write_var(component.len() as u64, &mut out);
        out.extend_from_slice(component);
    }
    numbers::write_var(records.len() as u64, &mut out);
    for (&record, spans) in records.iter().zip(shapes) {
        numbers::write_var(record.len() as u64, &mut out);
        let mut last = 0;
        for span in spans {
            if let Some((_, index)) = counts.get(&record[span.clone()]) {
                literal(&record[last..span.start], &mut out);
                numbers::write_var(2 * index + 1, &mut out);
                last = span.end;
            }
        }
        literal(&record[last..], &mut out);
    }
    Some(out)
}

fn literal(bytes: &[u8], out: &mut Vec<u8>) {
    if !bytes.is_empty() {
        numbers::write_var(2 * bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }
}

fn read_dictionary(mut input: &[u8], size: usize) -> Result<Vec<u8>> {
    let start = input;
    let n = bounded(
        numbers::read_var(&mut input)?,
        MAX_COMPONENTS,
        "proof dictionary entries",
    )?;
    if n == 0 || n > input.len() / 33 {
        return Err(Error::Format("proof dictionary length"));
    }
    let mut dict = Vec::with_capacity(n);
    for _ in 0..n {
        let len = numbers::read_var(&mut input)?;
        if !matches!(len, 32 | 169) {
            return Err(Error::Format("proof dictionary component length"));
        }
        let bytes = take(&mut input, len as usize)?;
        if dict.last().is_some_and(|old| *old >= bytes) {
            return Err(Error::Format("proof dictionary order"));
        }
        dict.push(bytes);
    }
    let n = bounded(
        numbers::read_var(&mut input)?,
        CHUNK_RECORDS,
        "proof dictionary records",
    )?;
    let mut raw = Vec::with_capacity(size);
    for _ in 0..n {
        let len = bounded(numbers::read_var(&mut input)?, size, "proof record size")?;
        if len + 4 > size - raw.len() {
            return Err(Error::Limit("proof output chunk"));
        }
        raw.extend((len as u32).to_le_bytes());
        let stop = raw.len() + len;
        while raw.len() < stop {
            let code = numbers::read_var(&mut input)?;
            let maximum = stop - raw.len();
            let piece = if code & 1 == 0 {
                let len = bounded(code / 2, maximum, "proof literal length")?;
                if len == 0 {
                    return Err(Error::Format("empty proof token"));
                }
                take(&mut input, len)?
            } else {
                let i = bounded(code / 2, dict.len() - 1, "proof dictionary reference")?;
                dict[i]
            };
            if piece.len() > maximum {
                return Err(Error::Limit("proof token output length"));
            }
            raw.extend(piece);
        }
    }
    wire::end(&mut input)?;
    if raw.len() != size || dictionary(&frames(&raw)?).as_deref() != Some(start) {
        return Err(Error::Format("proof dictionary representation"));
    }
    Ok(raw)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProofStats {
    pub records: u64,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    /// Number of chunks by format mode: raw, A1 residual, dictionary, LZ4.
    pub modes: [u64; 4],
}

fn chunk_digest(index: u64, h: &[u8], data: &[u8]) -> [u8; 32] {
    wire::digest(&[b"Gensye/proof/chunk/v2", &index.to_le_bytes(), h, data])
}

fn write_chunk(raw: &[u8], out: &mut impl Write, index: u64, stats: &mut ProofStats) -> Result<()> {
    let records = frames(raw)?;
    let mut mode = 0;
    let mut packed = Vec::new();
    for (i, candidate) in [
        (1, Some(residual(&records))),
        (2, dictionary(&records)),
        (3, Some(lz4_flex::block::compress(raw))),
    ] {
        if let Some(bytes) = candidate {
            let ceiling = if mode == 0 { raw.len() } else { packed.len() };
            if bytes.len() < ceiling {
                mode = i;
                packed = bytes;
            }
        }
    }
    let payload = if mode == 0 { raw } else { &packed };
    let mut header = [0; 9];
    header[0] = mode;
    header[1..5].copy_from_slice(&(raw.len() as u32).to_le_bytes());
    header[5..9].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out.write_all(&header)?;
    out.write_all(payload)?;
    out.write_all(&chunk_digest(index, &header, payload))?;
    stats.records = wire::add(stats.records, records.len() as u64)?;
    stats.raw_bytes = wire::add(stats.raw_bytes, raw.len() as u64)?;
    stats.archive_bytes = wire::add(stats.archive_bytes, 41 + payload.len() as u64)?;
    stats.modes[mode as usize] = wire::add(stats.modes[mode as usize], 1)?;
    Ok(())
}

/// Input is an exact stream of length-prefixed proof envelopes (u32 LE followed by bytes).
pub fn pack(mut source: impl Read, mut destination: impl Write) -> Result<ProofStats> {
    let mut stats = ProofStats {
        archive_bytes: 49,
        ..ProofStats::default()
    };
    destination.write_all(MAGIC)?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(CHUNK_BYTES)
        .map_err(|_| Error::Resource("proof chunk"))?;
    let mut rows = 0;
    let mut total = 0_u64;
    let mut records = 0;
    let mut index = 0;
    while let Some(prefix) = wire::record::<4>(&mut source)? {
        let len = u32::from_le_bytes(prefix) as usize;
        total = wire::add(total, len as u64 + 4)?;
        records += 1;
        if total > super::MAX_OBJECT_BYTES || records > super::MAX_ROWS {
            return Err(Error::Limit("proof archive decoded bytes or records"));
        }
        if len > CHUNK_BYTES - 4 {
            return Err(Error::Limit("proof envelope length"));
        }
        if buffer.len() + 4 + len > CHUNK_BYTES || rows == CHUNK_RECORDS {
            write_chunk(&buffer, &mut destination, index, &mut stats)?;
            index = wire::add(index, 1)?;
            buffer.clear();
            rows = 0;
        }
        buffer.extend(prefix);
        let start = buffer.len();
        buffer.resize(start + len, 0);
        source.read_exact(&mut buffer[start..])?;
        rows += 1;
    }
    if rows != 0 {
        write_chunk(&buffer, &mut destination, index, &mut stats)?;
        index = wire::add(index, 1)?;
    }
    let trailer = [255, 0, 0, 0, 0, 0, 0, 0, 0];
    destination.write_all(&trailer)?;
    destination.write_all(&chunk_digest(index, &trailer, &[]))?;
    destination.flush()?;
    Ok(stats)
}

/// Unpack to a private sink. Every chunk is checked before emission and success
/// also requires the final trailer. Keep output private until this call returns.
pub fn unpack(source: impl Read, mut destination: impl Write) -> Result<ProofStats> {
    let stats = visit_chunks(source, |raw| Ok(destination.write_all(raw)?))?;
    destination.flush()?;
    Ok(stats)
}

fn visit_chunks(
    mut source: impl Read,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<ProofStats> {
    if &wire::read_array::<8>(&mut source)? != MAGIC {
        return Err(Error::Format("proof archive version"));
    }
    let mut stats = ProofStats {
        archive_bytes: 49,
        ..ProofStats::default()
    };
    let mut index = 0;
    loop {
        let header = wire::read_array::<9>(&mut source)?;
        let mode = header[0];
        let raw_len = u32::from_le_bytes(wire::field(&header, 1)) as usize;
        let len = u32::from_le_bytes(wire::field(&header, 5)) as usize;
        if mode == 255 {
            if raw_len != 0
                || len != 0
                || wire::read_array::<32>(&mut source)? != chunk_digest(index, &header, &[])
            {
                return Err(Error::Integrity("proof trailer"));
            }
            wire::end(&mut source)?;
            return Ok(stats);
        }
        if !(4..=CHUNK_BYTES).contains(&raw_len)
            || mode > 3
            || len == 0
            || (mode == 0 && len != raw_len)
            || (mode != 0 && len >= raw_len)
        {
            return Err(Error::Format("proof chunk bounds"));
        }
        if wire::add(stats.raw_bytes, raw_len as u64)? > super::MAX_OBJECT_BYTES {
            return Err(Error::Limit("proof archive decoded bytes"));
        }
        let mut payload = wire::zeroed(len)?;
        source.read_exact(&mut payload)?;
        if wire::read_array::<32>(&mut source)? != chunk_digest(index, &header, &payload) {
            return Err(Error::Integrity("proof chunk"));
        }
        let raw = match mode {
            0 => payload,
            1 => {
                let raw = read_residual(&payload, raw_len)?;
                if residual(&frames(&raw)?) != payload {
                    return Err(Error::Format("proof residual"));
                }
                raw
            }
            2 => read_dictionary(&payload, raw_len)?,
            3 => {
                let mut raw = wire::zeroed(raw_len)?;
                if lz4_flex::block::decompress_into(&payload, &mut raw)
                    .map_err(|_| Error::Format("LZ4 block"))?
                    != raw_len
                {
                    return Err(Error::Format("LZ4 output length"));
                }
                raw
            }
            _ => unreachable!(),
        };
        if raw.len() != raw_len {
            return Err(Error::Format("proof chunk length"));
        }
        let n = frames(&raw)?.len() as u64;
        stats.records = wire::add(stats.records, n)?;
        if stats.records > super::MAX_ROWS {
            return Err(Error::Limit("proof archive records"));
        }
        visit(&raw)?;
        stats.raw_bytes = wire::add(stats.raw_bytes, raw_len as u64)?;
        stats.archive_bytes = wire::add(stats.archive_bytes, 41 + len as u64)?;
        stats.modes[mode as usize] = wire::add(stats.modes[mode as usize], 1)?;
        index = wire::add(index, 1)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_shares_native_commitments_and_branch_hashes() {
        let a = include_bytes!("../../tests/fixtures/archive/query-1.proof").as_slice();
        let b = include_bytes!("../../tests/fixtures/archive/query-2.proof").as_slice();
        let records = [a, b, a, b];
        let mut raw = Vec::new();
        for record in records {
            raw.extend((record.len() as u32).to_le_bytes());
            raw.extend(record);
        }
        let mut code = dictionary(&records).unwrap();
        assert!(code.len() < raw.len());
        assert_eq!(read_dictionary(&code, raw.len()).unwrap(), raw);
        code.push(1);
        assert!(read_dictionary(&code, raw.len()).is_err());
    }
}

/// Independent inputs to the existing native history-proof verification relation.
#[derive(Clone, Copy, Debug)]
pub struct Query {
    pub commitment: crate::authenticated_history::HistoryCommitment,
    pub domain: crate::membership::Domain,
    pub key: crate::membership::MembershipKey,
}

/// Decode and verify proof records in the caller's requested order. Each
/// emitted record independently passes the native verifier. A later record
/// or the archive trailer can still fail, so retain the return status for
/// completeness. The committed roots and query keys come from the caller.
pub fn visit_verified(
    source: impl Read,
    queries: impl IntoIterator<Item = Query>,
    mut visit: impl FnMut(
        crate::authenticated_history::HistoryProof,
        crate::membership::ProofOutcome,
        &[u8],
    ) -> Result<()>,
) -> Result<ProofStats> {
    let mut queries = queries.into_iter();
    let stats = visit_chunks(source, |chunk| {
        for raw in frames(chunk)? {
            let query = queries
                .next()
                .ok_or(Error::Integrity("unexpected historical proof"))?;
            let proof = crate::authenticated_history::HistoryProof::decode(raw)?;
            let outcome = proof.verify_for(&query.commitment, query.domain, query.key)?;
            visit(proof, outcome, raw)?;
        }
        Ok(())
    })?;
    if queries.next().is_some() {
        return Err(Error::Integrity("missing historical proof"));
    }
    Ok(stats)
}
