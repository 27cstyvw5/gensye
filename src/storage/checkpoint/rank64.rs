use std::collections::{BTreeMap, BTreeSet};

use redb::{ReadableTable, TableDefinition, TableError, WriteTransaction};

use crate::{Hash256, OutPoint, UtxoEntry, UtxoSet, authenticated_utxo, utxo::UtxoDelta};

use super::{AuthenticationState, ChainStore, DigestState, ImageBudget, StoreError, redb_error};

#[path = "rank64_page.rs"]
mod page;

type Key = [u8; 36];
pub(super) const OUTPUTS: TableDefinition<&Key, &[u8]> =
    TableDefinition::new("checkpoint_rank64_outputs_v1");
pub(super) const VERSION: u32 = 4;
const KEY_DOMAIN: u8 = 6;
const VALUE_DOMAIN: u8 = 7;
const PAGE_MASK: u32 = !63;

fn allocation_error(error: std::collections::TryReserveError) -> StoreError {
    StoreError::Database(format!("RANK64 checkpoint allocation: {error}"))
}

fn key(txid: Hash256, index: u32) -> Key {
    let mut bytes = [0; 36];
    bytes[..32].copy_from_slice(txid.as_bytes());
    bytes[32..].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn outpoint(key: &Key) -> OutPoint {
    OutPoint {
        txid: Hash256::from_bytes(key[..32].try_into().unwrap()),
        output_index: u32::from_be_bytes(key[32..].try_into().unwrap()),
    }
}

fn bind(digest: &mut DigestState, auth: &mut AuthenticationState, key: &Key, bytes: &[u8]) {
    digest.field(KEY_DOMAIN, key);
    digest.field(VALUE_DOMAIN, bytes);
    auth.field(KEY_DOMAIN, key);
    auth.field(VALUE_DOMAIN, bytes);
}

fn merge<'a, T: Copy + 'a>(
    first: impl Iterator<Item = T> + 'a,
    second: impl Iterator<Item = T> + 'a,
    point: impl Fn(T) -> &'a OutPoint + 'a,
) -> impl Iterator<Item = T> + 'a {
    let mut first = first.peekable();
    let mut second = second.peekable();
    std::iter::from_fn(move || match (first.peek(), second.peek()) {
        (Some(&left), Some(&right)) if point(left) <= point(right) => first.next(),
        (_, Some(_)) => second.next(),
        (_, None) => first.next(),
    })
}

fn visit_image(
    base: &UtxoSet,
    delta: &UtxoDelta,
    mut previous: impl FnMut(&Key) -> Result<Option<page::Format>, StoreError>,
    mut visit: impl FnMut(&Key, &[u8]) -> Result<(), StoreError>,
    shadow: bool,
) -> Result<(u64, u64), StoreError> {
    let mut live = merge(
        base.iter()
            .filter(|(point, _)| delta.removed_outpoints().binary_search(point).is_err()),
        delta
            .inserted_entries()
            .iter()
            .map(|(point, entry)| (point, entry)),
        |(point, _)| point,
    )
    .peekable();
    let mut spent = merge(
        base.spent_iter()
            .filter(|point| delta.unspent_outpoints().binary_search(point).is_err()),
        delta.spent_outpoints().iter(),
        |point| point,
    )
    .peekable();

    let mut group = Vec::new();
    group
        .try_reserve_exact(page::SLOT_COUNT)
        .map_err(allocation_error)?;
    let mut ordinary = Vec::new();
    ordinary
        .try_reserve_exact(24 + authenticated_utxo::MAX_RECIPIENT_BYTES)
        .map_err(allocation_error)?;
    let (mut live_count, mut spent_count) = (0, 0);
    let mut group_key = None;
    while let Some(point) = match (live.peek(), spent.peek()) {
        (Some(&(point, _)), Some(&seen)) => Some(point.min(seen)),
        (Some(&(point, _)), None) => Some(point),
        (None, Some(&point)) => Some(point),
        (None, None) => None,
    } {
        let anchor = point.output_index & PAGE_MASK;
        let page_key = key(point.txid, anchor);
        if let Some(old) = group_key
            && old != page_key
        {
            emit_group(
                &old,
                &group,
                &mut ordinary,
                &mut previous,
                &mut visit,
                shadow,
            )?;
            group.clear();
        }
        group_key = Some(page_key);
        let live_bytes = if live
            .peek()
            .is_some_and(|(candidate, _)| *candidate == point)
        {
            live_count += 1;
            let (_, entry) = live.next().expect("peeked live entry");
            Some(authenticated_utxo::encode_value(entry).map_err(redb_error)?)
        } else {
            None
        };
        let is_spent = spent.peek().is_some_and(|candidate| *candidate == point);
        if is_spent {
            spent_count += 1;
            spent.next();
        }
        let slot = (point.output_index & 63) as u8;
        if group
            .last()
            .is_some_and(|(previous, _, _)| *previous >= slot)
        {
            return Err(StoreError::Corrupt("RANK64 duplicate checkpoint outpoint"));
        }
        group.push((slot, live_bytes, is_spent));
    }
    if let Some(last) = group_key {
        emit_group(
            &last,
            &group,
            &mut ordinary,
            &mut previous,
            &mut visit,
            shadow,
        )?;
    }
    Ok((live_count, spent_count))
}

fn emit_group(
    anchor: &Key,
    group: &[(u8, Option<Vec<u8>>, bool)],
    ordinary: &mut Vec<u8>,
    previous: &mut impl FnMut(&Key) -> Result<Option<page::Format>, StoreError>,
    visit: &mut impl FnMut(&Key, &[u8]) -> Result<(), StoreError>,
    shadow: bool,
) -> Result<(), StoreError> {
    let mut entries = [page::Entry {
        slot: 0,
        live: None,
        spent: false,
    }; page::SLOT_COUNT];
    for (entry, (slot, live, spent)) in entries.iter_mut().zip(group) {
        *entry = page::Entry {
            slot: *slot,
            live: live.as_deref(),
            spent: *spent,
        };
    }
    let entries = &entries[..group.len()];
    let format = page::select(entries, previous(anchor)?);
    if format == page::Format::Ordinary {
        let point = outpoint(anchor);
        for &entry in entries {
            page::encode_ordinary(entry, ordinary);
            if shadow {
                compare(entry, page::decode_ordinary(ordinary)?)?;
            }
            visit(
                &key(point.txid, point.output_index | u32::from(entry.slot)),
                ordinary,
            )?;
        }
    } else {
        let bytes = page::encode(format, entries)?;
        if shadow {
            let page = page::Page::decode(&bytes)?;
            let mut decoded = page.iter();
            for &entry in entries {
                let (slot, value) = decoded
                    .next()
                    .ok_or(StoreError::Corrupt("RANK64 shadow missing slot"))?;
                if entry.slot != slot {
                    return Err(StoreError::Corrupt("RANK64 shadow slot mismatch"));
                }
                compare(entry, value)?;
            }
            if decoded.next().is_some() {
                return Err(StoreError::Corrupt("RANK64 shadow unexpected slot"));
            }
        }
        visit(anchor, &bytes)?;
    }
    Ok(())
}

fn compare(entry: page::Entry<'_>, decoded: page::Slot<'_>) -> Result<(), StoreError> {
    if entry.live != decoded.live || entry.spent != decoded.spent {
        return Err(StoreError::Corrupt("RANK64 shadow output changed"));
    }
    Ok(())
}

pub(super) fn verify_shadow(base: &UtxoSet, delta: &UtxoDelta) -> Result<(), StoreError> {
    visit_image(base, delta, |_| Ok(None), |_, _| Ok(()), true)?;
    Ok(())
}

pub(super) fn write_image(
    store: &ChainStore,
    write: &WriteTransaction,
    base: &UtxoSet,
    delta: &UtxoDelta,
    digest: &mut DigestState,
    auth: &mut AuthenticationState,
    budget: &mut ImageBudget,
) -> Result<(u64, u64), StoreError> {
    // The caller already owns the redb writer. This snapshot is its exact
    // predecessor. Retain equal rows and perform each physical edit once.
    let read = store.db.begin_read().map_err(redb_error)?;
    let previous = match read.open_table(OUTPUTS) {
        Ok(table) => Some(table),
        Err(TableError::TableDoesNotExist(_)) => None,
        Err(error) => return Err(redb_error(error)),
    };
    let mut old = previous
        .as_ref()
        .map(ReadableTable::iter)
        .transpose()
        .map_err(redb_error)?
        .into_iter()
        .flatten();
    let mut next = old.next().transpose().map_err(redb_error)?;
    let mut table = write.open_table(OUTPUTS).map_err(redb_error)?;

    let counts = visit_image(
        base,
        delta,
        |anchor| match &previous {
            Some(table) => Ok(table
                .get(anchor)
                .map_err(redb_error)?
                .and_then(|value| page::Format::read(value.value()).ok())),
            None => Ok(None),
        },
        |key, bytes| {
            budget.physical(key.len() + bytes.len())?;
            bind(digest, auth, key, bytes);
            while let Some((old_key, _)) = &next {
                if old_key.value() >= key {
                    break;
                }
                table.remove(old_key.value()).map_err(redb_error)?;
                next = old.next().transpose().map_err(redb_error)?;
            }
            let mut changed = true;
            if let Some((old_key, old_bytes)) = &next
                && old_key.value() == key
            {
                changed = old_bytes.value() != bytes;
                next = old.next().transpose().map_err(redb_error)?;
            }
            if changed {
                table.insert(key, bytes).map_err(redb_error)?;
            }
            Ok(())
        },
        false,
    )?;
    while let Some((old_key, _)) = next {
        table.remove(old_key.value()).map_err(redb_error)?;
        next = old.next().transpose().map_err(redb_error)?;
    }
    Ok(counts)
}

pub(super) fn read_image(
    read: &redb::ReadTransaction,
    digest: &mut DigestState,
    auth: &mut AuthenticationState,
    budget: &mut ImageBudget,
    expected_live: u64,
    expected_spent: u64,
) -> Result<(BTreeMap<OutPoint, UtxoEntry>, BTreeSet<OutPoint>), StoreError> {
    let table = read.open_table(OUTPUTS).map_err(redb_error)?;
    let mut live = BTreeMap::new();
    let mut spent = BTreeSet::new();
    let mut grouped_anchor = None;
    for row in table.iter().map_err(redb_error)? {
        let (key, value) = row.map_err(redb_error)?;
        let key = key.value();
        let value = value.value();
        budget.physical(key.len() + value.len())?;
        bind(digest, auth, key, value);
        let point = outpoint(key);
        let anchor = (point.txid, point.output_index & PAGE_MASK);
        if grouped_anchor == Some(anchor) {
            return Err(StoreError::Corrupt(
                "RANK64 mixed ordinary and grouped rows",
            ));
        }
        let mut add = |index, slot: page::Slot<'_>| {
            let point = OutPoint {
                txid: point.txid,
                output_index: index,
            };
            if let Some(bytes) = slot.live {
                budget.logical(36 + bytes.len())?;
                if live.len() as u64 >= expected_live
                    || live
                        .insert(
                            point.clone(),
                            authenticated_utxo::decode_value(bytes).map_err(redb_error)?,
                        )
                        .is_some()
                {
                    return Err(StoreError::Corrupt(
                        "RANK64 duplicate or excess live output",
                    ));
                }
            }
            if slot.spent {
                budget.logical(36)?;
                if spent.len() as u64 >= expected_spent || !spent.insert(point) {
                    return Err(StoreError::Corrupt(
                        "RANK64 duplicate or excess spent output",
                    ));
                }
            }
            Ok(())
        };
        if page::Format::read(value)? == page::Format::Ordinary {
            add(point.output_index, page::decode_ordinary(value)?)?;
        } else {
            if point.output_index != anchor.1 {
                return Err(StoreError::Corrupt("RANK64 invalid page anchor"));
            }
            let page = page::Page::decode(value)?;
            if page.live_mask() | page.spent_mask() == 0 {
                return Err(StoreError::Corrupt("RANK64 empty stored page"));
            }
            grouped_anchor = Some(anchor);
            for (slot, value) in page.iter() {
                add(point.output_index | u32::from(slot), value)?;
            }
        }
    }
    if live.len() as u64 != expected_live || spent.len() as u64 != expected_spent {
        return Err(StoreError::Corrupt("RANK64 checkpoint count mismatch"));
    }
    Ok((live, spent))
}
#[cfg(test)]
#[path = "rank64_tests.rs"]
mod tests;
