//! Bounded, versioned transaction pages. A stored page never spans transaction IDs.
// Page grammar ported from C08-A 83fefde. The native checkpoint is the redb owner.
use crate::{StoreError, authenticated_utxo::MAX_RECIPIENT_BYTES};

const MIN_VALUE_BYTES: usize = 22;
const MAX_VALUE_BYTES: usize = MIN_VALUE_BYTES + MAX_RECIPIENT_BYTES;
type Result<T> = std::result::Result<T, StoreError>;

fn value_prefix_len(bytes: &[u8]) -> Result<usize> {
    let header = bytes
        .get(..13)
        .ok_or(StoreError::Corrupt("RANK64 value header"))?;
    let recipient = u32::from_be_bytes(header[9..13].try_into().unwrap()) as usize;
    if header[0] != 1 || recipient > MAX_RECIPIENT_BYTES {
        return Err(StoreError::Corrupt(
            "RANK64 value version or recipient length",
        ));
    }
    let end = MIN_VALUE_BYTES + recipient;
    if bytes.len() < end || bytes[end - 9] > 1 {
        return Err(StoreError::Corrupt("RANK64 value length or coinbase flag"));
    }
    Ok(end)
}

fn validate_value(bytes: &[u8]) -> Result<()> {
    if value_prefix_len(bytes)? != bytes.len() {
        return Err(StoreError::Corrupt("RANK64 value trailing bytes"));
    }
    Ok(())
}

pub const SLOT_COUNT: usize = 64;
const DIRECTORY_BYTES: usize = (SLOT_COUNT + 1) * 4;
pub const MAX_RANK_BYTES: usize = 17 + DIRECTORY_BYTES + SLOT_COUNT * MAX_VALUE_BYTES;
pub const MAX_PAGE_BYTES: usize = 2 + SLOT_COUNT + DIRECTORY_BYTES + SLOT_COUNT * MAX_VALUE_BYTES;
const LIVE: u8 = 0x40;
const SPENT: u8 = 0x80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Format {
    Ordinary = 0x10,
    Literal = 0x11,
    Sparse = 0x12,
    Rank64 = 0x13,
}

impl Format {
    pub(crate) fn read(bytes: &[u8]) -> Result<Self> {
        match bytes.first() {
            Some(0x10) => Ok(Self::Ordinary),
            Some(0x11) => Ok(Self::Literal),
            Some(0x12) => Ok(Self::Sparse),
            Some(0x13) => Ok(Self::Rank64),
            _ => Err(StoreError::Corrupt("RANK64 representation version")),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    pub slot: u8,
    pub live: Option<&'a [u8]>,
    pub spent: bool,
}

impl Entry<'_> {
    fn flags(self) -> u8 {
        self.slot | (u8::from(self.live.is_some()) << 6) | (u8::from(self.spent) << 7)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Slot<'a> {
    pub live: Option<&'a [u8]>,
    pub spent: bool,
}

/// Validated borrowed bytes. The borrow prevents offsets from outliving their backing data.
#[derive(Debug)]
pub struct Page<'a> {
    layout: Layout,
    lane: &'a [u8],
}

#[derive(Debug)]
struct Layout {
    live: u64,
    spent: u64,
    offsets: [u32; SLOT_COUNT + 1],
}

impl<'a> Page<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_PAGE_BYTES {
            return Err(StoreError::Corrupt("RANK64 encoded page length"));
        }
        let format = Format::read(bytes)?;
        let mut offsets = [0; SLOT_COUNT + 1];
        let (live, spent, tail) = match format {
            Format::Ordinary => return Err(StoreError::Corrupt("RANK64 ordinary record as page")),
            Format::Rank64 => {
                if bytes.len() > MAX_RANK_BYTES {
                    return Err(StoreError::Corrupt("RANK64 rank page length"));
                }
                let masks = bytes
                    .get(1..17)
                    .ok_or(StoreError::Corrupt("RANK64 rank masks"))?;
                let live = u64::from_le_bytes(masks[..8].try_into().unwrap());
                let spent = u64::from_le_bytes(masks[8..].try_into().unwrap());
                (live, spent, &bytes[17..])
            }
            Format::Literal | Format::Sparse => {
                let count = usize::from(
                    *bytes
                        .get(1)
                        .ok_or(StoreError::Corrupt("RANK64 group length"))?,
                );
                if count > SLOT_COUNT {
                    return Err(StoreError::Corrupt("RANK64 group occupancy"));
                }
                let (flags, tail) = bytes[2..]
                    .split_at_checked(count)
                    .ok_or(StoreError::Corrupt("RANK64 slot directory"))?;
                let (live, spent) = decode_flags(flags)?;
                (live, spent, tail)
            }
        };
        let count = live.count_ones() as usize;
        let lane = if format == Format::Literal {
            let mut end = 0usize;
            for offset in &mut offsets[1..=count] {
                let len = value_prefix_len(&tail[end..])?;
                end = end
                    .checked_add(len)
                    .ok_or(StoreError::Corrupt("RANK64 literal offset overflow"))?;
                *offset = end as u32;
            }
            if end != tail.len() {
                return Err(StoreError::Corrupt("RANK64 literal lane trailing bytes"));
            }
            tail
        } else {
            let (directory, lane) = tail
                .split_at_checked(4 * (count + 1))
                .ok_or(StoreError::Corrupt("RANK64 offset directory length"))?;
            for (offset, bytes) in offsets.iter_mut().zip(directory.chunks_exact(4)) {
                *offset = u32::from_le_bytes(bytes.try_into().unwrap());
            }
            if offsets[0] != 0 || offsets[count] as usize != lane.len() {
                return Err(StoreError::Corrupt("RANK64 offset endpoints"));
            }
            for pair in offsets[..=count].windows(2) {
                let value = lane
                    .get(pair[0] as usize..pair[1] as usize)
                    .ok_or(StoreError::Corrupt("RANK64 offset order or boundary"))?;
                validate_value(value)?;
            }
            lane
        };
        Ok(Self {
            layout: Layout {
                live,
                spent,
                offsets,
            },
            lane,
        })
    }

    pub fn live_mask(&self) -> u64 {
        self.layout.live
    }
    pub fn spent_mask(&self) -> u64 {
        self.layout.spent
    }

    pub fn get(&self, slot: u8) -> Result<Slot<'a>> {
        take_slot(&self.layout, self.lane, slot)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u8, Slot<'a>)> + '_ {
        let mut occupied = self.live_mask() | self.spent_mask();
        std::iter::from_fn(move || {
            if occupied == 0 {
                return None;
            }
            let slot = occupied.trailing_zeros() as u8;
            occupied &= occupied - 1;
            Some((slot, self.get(slot).expect("validated slot")))
        })
    }
}

fn take_slot<'a>(layout: &Layout, lane: &'a [u8], slot: u8) -> Result<Slot<'a>> {
    let bit = bit(slot)?;
    let live = if layout.live & bit != 0 {
        let rank = (layout.live & (bit - 1)).count_ones() as usize;
        Some(&lane[layout.offsets[rank] as usize..layout.offsets[rank + 1] as usize])
    } else {
        None
    };
    Ok(Slot {
        live,
        spent: layout.spent & bit != 0,
    })
}

fn bit(slot: u8) -> Result<u64> {
    1u64.checked_shl(u32::from(slot))
        .ok_or(StoreError::Corrupt("RANK64 slot"))
}

fn decode_flags(flags: &[u8]) -> Result<(u64, u64)> {
    let (mut live, mut spent) = (0, 0);
    let mut previous = None;
    for &flag in flags {
        let slot = flag & 63;
        if flag < LIVE || previous.is_some_and(|p| p >= slot) {
            return Err(StoreError::Corrupt(
                "RANK64 unordered, duplicate or unoccupied slot",
            ));
        }
        let bit = bit(slot)?;
        previous = Some(slot);
        if flag & LIVE != 0 {
            live |= bit;
        }
        if flag & SPENT != 0 {
            spent |= bit;
        }
    }
    Ok((live, spent))
}

pub fn encode(format: Format, entries: &[Entry<'_>]) -> Result<Vec<u8>> {
    if format == Format::Ordinary || entries.len() > SLOT_COUNT {
        return Err(StoreError::Corrupt("RANK64 group format or occupancy"));
    }
    let mut flags = [0; SLOT_COUNT];
    for (flag, entry) in flags.iter_mut().zip(entries) {
        bit(entry.slot)?;
        *flag = entry.flags();
    }
    let flags = &flags[..entries.len()];
    let (live, spent) = decode_flags(flags)?;
    for value in entries.iter().filter_map(|entry| entry.live) {
        validate_value(value)?;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(encoded_size(format, entries))
        .map_err(super::allocation_error)?;
    out.push(format as u8);
    if format == Format::Rank64 {
        out.extend_from_slice(&live.to_le_bytes());
        out.extend_from_slice(&spent.to_le_bytes());
    } else {
        out.push(entries.len() as u8);
        out.extend_from_slice(flags);
    }
    if format != Format::Literal {
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut offset = 0u32;
        for value in entries.iter().filter_map(|entry| entry.live) {
            offset = offset
                .checked_add(value.len() as u32)
                .ok_or(StoreError::Corrupt("RANK64 value lane size"))?;
            out.extend_from_slice(&offset.to_le_bytes());
        }
    }
    for value in entries.iter().filter_map(|entry| entry.live) {
        out.extend_from_slice(value);
    }
    Ok(out)
}

pub(crate) fn encode_ordinary(entry: Entry<'_>, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&[Format::Ordinary as u8, entry.flags() & (LIVE | SPENT)]);
    if let Some(value) = entry.live {
        out.extend_from_slice(value);
    }
}

pub(crate) fn decode_ordinary(bytes: &[u8]) -> Result<Slot<'_>> {
    if bytes.first() != Some(&(Format::Ordinary as u8)) {
        return Err(StoreError::Corrupt("RANK64 ordinary record tag"));
    }
    match bytes.get(1) {
        Some(0x40 | 0xc0) => {
            let value = &bytes[2..];
            validate_value(value)?;
            Ok(Slot {
                live: Some(value),
                spent: bytes[1] & SPENT != 0,
            })
        }
        Some(&SPENT) if bytes.len() == 2 => Ok(Slot {
            live: None,
            spent: true,
        }),
        _ => Err(StoreError::Corrupt("RANK64 ordinary record flags")),
    }
}

fn encoded_size(format: Format, entries: &[Entry<'_>]) -> usize {
    let mut live = entries.iter().filter_map(|entry| entry.live);
    let (count, bytes) = live.by_ref().fold((0, 0), |(n, b), v| (n + 1, b + v.len()));
    bytes
        + match format {
            Format::Ordinary => 2 * entries.len(),
            Format::Literal => 2 + entries.len(),
            Format::Sparse => 2 + entries.len() + 4 * (count + 1),
            Format::Rank64 => 17 + 4 * (count + 1),
        }
}

// Limit grouping to small rewrite units. Compare bytes with a fixed redb
// directory estimate; use occupancy/size constraints for latency, in their
// own units. At least eight bytes of headroom favor the simpler layout.
const MAX_GROUPED_ROW_BYTES: usize = 16 * 1024;
const ENTRY_OVERHEAD: usize = 36 + 8;
const MIN_SAVING: usize = 8;

pub(super) fn select(entries: &[Entry<'_>], previous: Option<Format>) -> Format {
    let count = entries.len();
    if count <= 1 {
        return Format::Ordinary;
    }
    let ordinary_cost = encoded_size(Format::Ordinary, entries) + ENTRY_OVERHEAD * count;
    let preferred = if count <= 4 && encoded_size(Format::Literal, entries) <= 1_024 {
        Format::Literal
    } else if count <= 15 {
        Format::Sparse
    } else {
        Format::Rank64
    };
    let preferred_bytes = encoded_size(preferred, entries);
    if preferred_bytes > MAX_GROUPED_ROW_BYTES
        || preferred_bytes + ENTRY_OVERHEAD + MIN_SAVING >= ordinary_cost
    {
        return Format::Ordinary;
    }
    if let Some(previous @ (Format::Sparse | Format::Rank64)) = previous {
        let previous_bytes = encoded_size(previous, entries);
        if preferred != Format::Literal
            && previous_bytes <= MAX_GROUPED_ROW_BYTES
            && previous_bytes <= preferred_bytes + MIN_SAVING
        {
            return previous;
        }
    }
    preferred
}
