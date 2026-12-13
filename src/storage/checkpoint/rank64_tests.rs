use std::{
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use redb::{ReadOnlyTable, ReadableTableMetadata};

use crate::{Amount, Blockchain, DevnetPolicy, NetworkParams, TxOutput};

use super::*;
use crate::storage::{
    CheckpointStorage,
    checkpoint::{CheckpointClaim, JOURNAL_TABLE, SPENT_TABLE, UTXO_TABLE},
};

fn scratch(tag: &str) -> PathBuf {
    let root =
        std::env::var_os("GENSYE_RANK64_TESTDATA").map_or_else(std::env::temp_dir, PathBuf::from);
    root.join(format!(
        "rank64-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn entry(size: usize, height: u64) -> UtxoEntry {
    UtxoEntry {
        output: TxOutput {
            value: Amount::from_base_units(123_456),
            recipient: vec![7; size],
        },
        is_coinbase: height % 2 == 0,
        block_height: height,
    }
}

#[test]
fn grammar_bounds_and_layout_band() {
    let value = authenticated_utxo::encode_value(&entry(4_096, u64::MAX)).unwrap();
    assert_eq!(
        authenticated_utxo::decode_value(&value).unwrap(),
        entry(4_096, u64::MAX)
    );
    let entries: Vec<_> = (0..64)
        .map(|slot| page::Entry {
            slot,
            live: Some(&value),
            spent: slot % 2 == 0,
        })
        .collect();
    let dense = page::encode(page::Format::Rank64, &entries).unwrap();
    assert_eq!(dense.len(), 263_829);
    assert_eq!(dense.len(), page::MAX_RANK_BYTES);
    assert_eq!(
        page::encode(page::Format::Sparse, &entries).unwrap().len(),
        page::MAX_PAGE_BYTES
    );
    let parsed = page::Page::decode(&dense).unwrap();
    for slot in [0, 1, 62, 63] {
        compare(entries[usize::from(slot)], parsed.get(slot).unwrap()).unwrap();
    }
    assert!(parsed.get(64).is_err());
    for mut damaged in [
        dense[..16].to_vec(),
        dense[..dense.len() - 1].to_vec(),
        vec![0xff; page::MAX_PAGE_BYTES + 1],
        vec![0x14],
    ] {
        assert!(page::Page::decode(&damaged).is_err());
        damaged.clear();
    }
    let mut malformed = dense.clone();
    malformed[1] ^= 1; // wrong live cardinality/directory
    assert!(page::Page::decode(&malformed).is_err());
    malformed = dense;
    malformed[21..25].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(page::Page::decode(&malformed).is_err());
    let empty = page::encode(page::Format::Rank64, &[]).unwrap();
    assert_eq!(page::Page::decode(&empty).unwrap().iter().count(), 0);
    assert!(page::encode(page::Format::Sparse, &[entries[0], entries[0]]).is_err());

    let narrow_value = authenticated_utxo::encode_value(&entry(32, 7)).unwrap();
    let mut entries: Vec<_> = (0..64)
        .map(|slot| page::Entry {
            slot,
            live: Some(&narrow_value),
            spent: false,
        })
        .collect();
    for (count, wanted) in [
        (0, page::Format::Ordinary),
        (1, page::Format::Ordinary),
        (3, page::Format::Literal),
        (8, page::Format::Sparse),
        (64, page::Format::Rank64),
        (8, page::Format::Sparse),
        (1, page::Format::Ordinary),
    ] {
        assert_eq!(page::select(&entries[..count], None), wanted);
    }
    assert_eq!(
        page::select(&entries[..16], Some(page::Format::Sparse)),
        page::Format::Sparse
    );
    assert_eq!(
        page::select(&entries[..24], Some(page::Format::Sparse)),
        page::Format::Rank64
    );
    for entry in &mut entries {
        entry.live = Some(&value);
    }
    assert_eq!(page::select(&entries, None), page::Format::Ordinary);
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
#[ignore = "requires original frozen C08-A cross-language corpus"]
fn frozen_python_pages() {
    let path = std::env::var_os("GENSYE_RANK64_REFERENCE").expect("frozen C08-A corpus path");
    let mut reader = BufReader::new(std::fs::File::open(path).unwrap());
    let mut line = String::new();
    let mut counts = [0_usize; 3];
    const MAX_LINE: u64 = 2 * 1024 * 1024;
    loop {
        line.clear();
        let read = (&mut reader).take(MAX_LINE).read_line(&mut line).unwrap();
        if read == 0 {
            break;
        }
        assert!(read < MAX_LINE as usize && line.ends_with('\n'));
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("case") => counts[0] += 1,
            Some("page") => {
                let index: u32 = fields.next().unwrap().parse().unwrap();
                let bytes = decode_hex(fields.next().unwrap());
                let mut expected = [const { None }; 64];
                for field in fields {
                    let mut parts = field.split(':');
                    let point: u32 = parts.next().unwrap().parse().unwrap();
                    assert_eq!(point >> 6, index);
                    let spent = parts.next().unwrap();
                    assert!(matches!(spent, "0" | "1"));
                    let live = parts.next().unwrap();
                    let row = (
                        if live == "-" {
                            None
                        } else {
                            Some(decode_hex(live))
                        },
                        spent == "1",
                    );
                    assert!(expected[(point & 63) as usize].replace(row).is_none());
                }
                let rows: Vec<_> = expected
                    .iter()
                    .enumerate()
                    .filter_map(|(slot, row)| {
                        row.as_ref().map(|(live, spent)| page::Entry {
                            slot: slot as u8,
                            live: live.as_deref(),
                            spent: *spent,
                        })
                    })
                    .collect();
                for format in [
                    page::Format::Rank64,
                    page::Format::Sparse,
                    page::Format::Literal,
                ] {
                    let encoded = page::encode(format, &rows).unwrap();
                    if format == page::Format::Rank64 {
                        assert_eq!(&encoded[1..], bytes);
                    }
                    let decoded = page::Page::decode(&encoded).unwrap();
                    for (slot, row) in expected.iter().enumerate() {
                        let actual = decoded.get(slot as u8).unwrap();
                        let (live, spent) = row
                            .as_ref()
                            .map_or((None, false), |(live, spent)| (live.as_deref(), *spent));
                        assert_eq!((actual.live, actual.spent), (live, spent));
                    }
                }
                counts[1] += 1;
            }
            Some("bad") => {
                let mut raw = vec![page::Format::Rank64 as u8];
                raw.extend(decode_hex(fields.next().unwrap()));
                assert!(page::Page::decode(&raw).is_err());
                counts[2] += 1;
            }
            _ => panic!("unexpected frozen vector"),
        }
    }
    assert_eq!(counts, [1_006, 48_310, 4]);
}

fn table_bytes(table: &ReadOnlyTable<u64, &[u8]>) -> Vec<Vec<u8>> {
    table
        .iter()
        .unwrap()
        .map(|row| row.unwrap().1.value().to_vec())
        .collect()
}

fn open(path: &Path, storage: CheckpointStorage) -> (ChainStore, Blockchain) {
    let params = NetworkParams::devnet();
    let policy = DevnetPolicy::for_network(&params);
    let (db, chain, _) =
        ChainStore::open_with_checkpoint_storage(path, params, policy, storage).unwrap();
    (db, chain)
}

fn assert_state(actual: &UtxoSet, expected: &UtxoSet) {
    assert_eq!(actual, expected);
    assert_eq!(actual.utxo_root(), expected.utxo_root());
    assert_eq!(actual.spent_root(), expected.spent_root());
    assert_eq!(actual.seen_root(), expected.seen_root());
}

fn synthetic_state(dense: usize, groups: u32, height: u64) -> UtxoSet {
    // Split into dense, sparse and singleton workloads with full-width IDs.
    let mut live = BTreeMap::new();
    let mut spent = BTreeSet::new();
    let mut seen = BTreeSet::from([Hash256([9; 32])]);
    for id in 0..groups {
        let mut txid = [0xa5; 32];
        txid[28..].copy_from_slice(&id.to_be_bytes());
        let txid = Hash256(txid);
        seen.insert(txid);
        let outputs = match id % 4 {
            0 | 1 => dense,
            2 => 8,
            _ => 2,
        };
        for offset in 0..outputs as u32 {
            let mut index = offset;
            if id % 4 == 3 {
                index = if offset == 0 { 64 } else { u32::MAX };
            }
            let point = OutPoint {
                txid,
                output_index: index,
            };
            if offset % 5 == 4 {
                spent.insert(point);
            } else {
                live.insert(point, entry(36, height));
            }
        }
    }
    UtxoSet::from_parts(live, spent, seen, Amount::from_base_units(900_000_000_000))
}

fn publish(db: &ChainStore, chain: &Blockchain, state: &UtxoSet) -> Result<(), StoreError> {
    db.publish_checkpoint(
        CheckpointClaim {
            height: chain.height(),
            block_hash: chain.tip().hash(),
            cumulative_work: chain.cumulative_work(),
            issued_subsidy: state.issued_subsidy(),
        },
        state,
        &UtxoDelta::default(),
        chain.journal(),
    )
}

#[test]
fn native_rebuild_compatibility_and_interrupted_publication() {
    let path = scratch("atomic");
    let (db, chain) = open(&path, CheckpointStorage::Ordinary);
    db.write_checkpoint_for_chain(&chain).unwrap();
    let ordinary_journal = {
        let read = db.db.begin_read().unwrap();
        table_bytes(&read.open_table(JOURNAL_TABLE).unwrap())
    };
    drop(db);
    let (db, restored) = open(&path, CheckpointStorage::Rank64);
    assert_state(restored.utxos(), chain.utxos());
    db.fail_next_checkpoint();
    assert!(db.write_checkpoint_for_chain(&chain).is_err());
    assert_eq!(db.read_checkpoint().unwrap().unwrap().meta.version, 3);
    let pinned = db.db.begin_read().unwrap();
    db.write_checkpoint_for_chain(&chain).unwrap();
    assert!(pinned.open_table(UTXO_TABLE).is_ok());
    assert!(pinned.open_table(OUTPUTS).is_err());
    drop(pinned);

    let read = db.db.begin_read().unwrap();
    assert!(read.open_table(UTXO_TABLE).is_err() && read.open_table(SPENT_TABLE).is_err());
    assert_eq!(
        table_bytes(&read.open_table(JOURNAL_TABLE).unwrap()),
        ordinary_journal
    );
    drop(read);
    let checkpoint = db.read_checkpoint().unwrap().unwrap();
    assert_eq!(checkpoint.meta.version, VERSION);
    assert_state(&checkpoint.utxos, chain.utxos());
    drop(db);

    let (db, restored) = open(&path, CheckpointStorage::Ordinary);
    assert_eq!(restored.tip(), chain.tip());
    assert_state(restored.utxos(), chain.utxos());
    db.write_checkpoint_for_chain(&restored).unwrap();
    assert_eq!(db.read_checkpoint().unwrap().unwrap().meta.version, 3);
    drop(db);

    let params = NetworkParams::devnet();
    let report = ChainStore::rebuild_rank64_checkpoint(
        &path,
        params.clone(),
        DevnetPolicy::for_network(&params),
    )
    .unwrap();
    assert_eq!(report.best_hash, chain.tip().hash());
    let (db, restored) = open(&path, CheckpointStorage::Rank64);
    assert_eq!(db.read_checkpoint().unwrap().unwrap().meta.version, VERSION);
    assert_state(restored.utxos(), chain.utxos());
}

#[test]
fn physical_group_changes_and_malformed_fallback() {
    let path = scratch("layout");
    let (db, chain) = open(&path, CheckpointStorage::Rank64);
    let anchor = key(
        Hash256::from_bytes({
            let mut id = [0xa5; 32];
            id[28..].fill(0);
            id
        }),
        0,
    );
    for (count, layout) in [
        (1, 0x10),
        (8, 0x12),
        (64, 0x13),
        (1, 0x10),
        (3, 0x11),
        (64, 0x13),
    ] {
        let state = synthetic_state(count, 4, 0);
        publish(&db, &chain, &state).unwrap();
        let checkpoint = db.read_checkpoint().unwrap().unwrap();
        assert_state(&checkpoint.utxos, &state);
        let read = db.db.begin_read().unwrap();
        assert_eq!(
            read.open_table(OUTPUTS)
                .unwrap()
                .get(&anchor)
                .unwrap()
                .unwrap()
                .value()[0],
            layout
        );
    }
    let write = db.db.begin_write().unwrap();
    write
        .open_table(OUTPUTS)
        .unwrap()
        .insert(&anchor, &[0x13][..])
        .unwrap();
    write.commit().unwrap();
    assert!(db.read_checkpoint().is_err());
    drop(db);
    let (db, restored) = open(&path, CheckpointStorage::Rank64);
    assert_state(restored.utxos(), chain.utxos());
    // Validated history can replace malformed previous rows.
    db.write_checkpoint_for_chain(&restored).unwrap();
    assert_state(&db.read_checkpoint().unwrap().unwrap().utxos, chain.utxos());
}

#[test]
#[ignore = "targeted native redb size and checkpoint publication measurement"]
fn native_storage_measurement() {
    let root = scratch("measurement");
    let original = synthetic_state(64, 256, 0);
    let edited = synthetic_state(64, 256, 0);
    let mut entries: BTreeMap<_, _> = edited.iter().map(|(p, e)| (p.clone(), e.clone())).collect();
    for (_, value) in entries.iter_mut().take(32) {
        value.output.value = Amount::from_base_units(123_457);
    }
    let edited = UtxoSet::from_parts(
        entries,
        edited.spent_iter().cloned().collect(),
        edited.seen_iter().copied().collect(),
        edited.issued_subsidy(),
    );
    for (name, storage) in [
        ("ordinary", CheckpointStorage::Ordinary),
        ("rank64", CheckpointStorage::Rank64),
    ] {
        let dir = root.join(name);
        let (db, chain) = open(&dir, storage);
        for (phase, state) in [
            ("fresh", &original),
            ("replace_32", &edited),
            ("rollback", &original),
        ] {
            let start = Instant::now();
            publish(&db, &chain, state).unwrap();
            let write_ns = start.elapsed().as_nanos();
            let start = Instant::now();
            let checkpoint = db.read_checkpoint().unwrap().unwrap();
            let read_ns = start.elapsed().as_nanos();
            assert_eq!(&checkpoint.utxos, state);
            let read = db.db.begin_read().unwrap();
            let sum = |definition| {
                let table = read.open_table(definition).unwrap();
                let table_stats = table.stats().unwrap();
                (
                    table_stats.stored_bytes(),
                    table_stats.metadata_bytes(),
                    table_stats.fragmented_bytes(),
                )
            };
            let (bytes, meta, free_in_nodes) = if storage == CheckpointStorage::Rank64 {
                let stats = read.open_table(OUTPUTS).unwrap().stats().unwrap();
                (
                    stats.stored_bytes(),
                    stats.metadata_bytes(),
                    stats.fragmented_bytes(),
                )
            } else {
                let utxo = sum(UTXO_TABLE);
                let spent = sum(SPENT_TABLE);
                (utxo.0 + spent.0, utxo.1 + spent.1, utxo.2 + spent.2)
            };
            let stats = db.db.begin_write().unwrap().stats().unwrap();
            let file = std::fs::metadata(dir.join("gensye.redb")).unwrap().len();
            println!(
                "measurement,{name},{phase},{write_ns},{read_ns},{bytes},{meta},{free_in_nodes},{file},{},{},{}",
                stats.stored_bytes(),
                stats.allocated_pages(),
                stats.page_size()
            );
        }
    }
    println!("measurement-directory,{}", root.display());
}
