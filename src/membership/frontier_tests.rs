use super::*;
use crate::membership::{MembershipTree, ProofOutcome};
use std::collections::BTreeMap;

const DOMAINS: [Domain; 3] = [
    Domain::LiveUtxo,
    Domain::SpentOutPoint,
    Domain::SeenTransactionId,
];

type Records = BTreeMap<MembershipKey, Option<Hash256>>;

fn make_key(domain: Domain, number: u64, clustered: bool) -> MembershipKey {
    let mut bytes = [0; super::super::MAX_KEY_BYTES];
    let end = domain.key_bytes();
    if clustered {
        bytes[end - 8..end].copy_from_slice(&number.to_be_bytes());
    } else {
        bytes[..8].copy_from_slice(&number.to_be_bytes());
    }
    MembershipKey::from_parts(domain, &bytes[..end]).unwrap()
}

fn value(domain: Domain, index: u8) -> Option<Hash256> {
    (domain == Domain::LiveUtxo).then(|| Hash256::from_bytes([index; 32]))
}

fn put(key: MembershipKey, index: u8) -> MembershipChange {
    value(key.domain(), index).map_or(MembershipChange::Insert(key), |value| {
        MembershipChange::Put(key, value)
    })
}

// Build every canonical node from a complete sorted logical state using
// independent bitwise splitting. It consumes no old nodes or update code.
fn reconstruct(
    domain: Domain,
    entries: &[(MembershipKey, Option<Hash256>)],
    nodes: &mut BTreeMap<Hash256, Node>,
) -> Option<Hash256> {
    let node = match entries {
        [] => return None,
        [(key, value)] => Node::new_committed_leaf(domain, *key, *value).unwrap(),
        [(first, _), .., (last, _)] => {
            let bit = (0..domain.key_bits())
                .find(|bit| first.bit(*bit) != last.bit(*bit))
                .unwrap();
            let boundary = entries
                .iter()
                .position(|(key, _)| key.bit(bit) == Some(true))
                .unwrap();
            let left = reconstruct(domain, &entries[..boundary], nodes).unwrap();
            let right = reconstruct(domain, &entries[boundary..], nodes).unwrap();
            Node::new_branch(
                domain,
                BitPrefix::from_key_prefix(first, bit).unwrap(),
                left,
                right,
            )
            .unwrap()
        }
    };
    let hash = node.hash();
    assert!(nodes.insert(hash, node).is_none());
    Some(hash)
}

fn full(domain: Domain, entries: &Records) -> (Hash256, BTreeMap<Hash256, Node>) {
    let mut nodes = BTreeMap::new();
    let entries: Vec<_> = entries.iter().map(|(key, value)| (*key, *value)).collect();
    let root = reconstruct(domain, &entries, &mut nodes).unwrap_or_else(|| empty_root_hash(domain));
    (root, nodes)
}

fn compare(domain: Domain, base: &Records, changes: &[MembershipChange]) -> DeltaUpdate {
    let (root, old_nodes) = full(domain, base);
    let load = |hash| {
        old_nodes
            .get(&hash)
            .cloned()
            .map(Arc::new)
            .ok_or(MembershipError::MissingNode { hash })
    };
    let sequential = apply_membership_delta(domain, root, base.len(), changes, load).unwrap();
    let sorted = distinct_changes(domain, changes).unwrap();
    let batch = apply_distinct(domain, root, base.len(), &sorted, load).unwrap();
    let mut records = base.clone();
    for change in changes {
        match *change {
            MembershipChange::Insert(key) => {
                records.insert(key, None);
            }
            MembershipChange::Put(key, value) => {
                records.insert(key, Some(value));
            }
            MembershipChange::Remove(key) => {
                records.remove(&key);
            }
        }
    }
    let (expected, canonical) = full(domain, &records);
    assert_eq!(sequential.root, expected);
    assert_eq!(batch.root, expected);
    assert_eq!(batch.key_count, records.len());
    assert_eq!(batch.inserted_keys, sequential.inserted_keys);
    assert_eq!(batch.removed_keys, sequential.removed_keys);
    assert_eq!(batch.node_count_delta, sequential.node_count_delta);
    assert_eq!(
        batch.node_count_delta,
        canonical.len() as isize - old_nodes.len() as isize
    );

    for update in [&sequential, &batch] {
        let tree = MembershipTree::load(
            domain,
            Some(update.root),
            old_nodes
                .values()
                .cloned()
                .chain(update.new_nodes.iter().cloned()),
        )
        .unwrap();
        let canonical_nodes: Vec<_> = canonical.values().map(Node::encode).collect();
        let mut tree = tree;
        tree.collect_unreachable(&[expected]).unwrap();
        assert_eq!(tree.export_nodes(), canonical_nodes);
        for key in changes.iter().map(key).chain(records.keys().take(6)) {
            let proof = tree.proof(*key).unwrap();
            assert_eq!(
                matches!(proof.verify(expected).unwrap(), ProofOutcome::Included),
                records.contains_key(key),
            );
            assert_eq!(
                proof.included_value_hash(),
                records.get(key).copied().flatten()
            );
        }
    }
    batch
}

#[test]
fn all_domain_boundaries_and_full_canonical_encodings() {
    for domain in DOMAINS {
        let mut entries = Records::new();
        let left = make_key(domain, 0, true);
        let last_bit = make_key(domain, 1, true);
        let outside = make_key(domain, 1 << 63, false);
        compare(domain, &entries, &[]);
        compare(domain, &entries, &[MembershipChange::Remove(left)]);
        compare(domain, &entries, &[put(left, 1)]);
        entries.insert(left, value(domain, 1));
        let same = compare(domain, &entries, &[put(left, 1)]);
        assert!(same.new_nodes.is_empty());
        compare(domain, &entries, &[MembershipChange::Remove(left)]);
        compare(domain, &entries, &[put(last_bit, 2), put(outside, 3)]);
        entries.insert(last_bit, value(domain, 2));
        entries.insert(outside, value(domain, 3));
        compare(
            domain,
            &entries,
            &[MembershipChange::Remove(left), put(outside, 4)],
        );
        compare(
            domain,
            &entries,
            &[
                MembershipChange::Remove(left),
                MembershipChange::Remove(last_bit),
            ],
        );
        compare(
            domain,
            &entries,
            &[
                MembershipChange::Remove(left),
                MembershipChange::Remove(last_bit),
                MembershipChange::Remove(outside),
            ],
        );
    }

    for domain in [Domain::LiveUtxo, Domain::SpentOutPoint] {
        let outpoint = |output_index| crate::OutPoint {
            txid: Hash256::ZERO,
            output_index,
        };
        let make = |index| match domain {
            Domain::LiveUtxo => MembershipKey::live_utxo(&outpoint(index)),
            _ => MembershipKey::spent_outpoint(&outpoint(index)),
        };
        let one = make(1);
        let two_fifty_six = make(256);
        assert!(two_fifty_six < one);
        compare(
            domain,
            &Records::new(),
            &[put(one, 3), put(two_fifty_six, 4), put(make(u32::MAX), 5)],
        );
    }
}

#[test]
fn mixed_sparse_and_clustered_batches_match_full_reconstruction() {
    let mut random = 0xc03f_827_u64;
    let mut next = || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    for domain in DOMAINS {
        for clustered in [false, true] {
            for case in 0..32_u8 {
                let base: Records = (0..64)
                    .map(|i| (make_key(domain, next(), clustered), value(domain, i)))
                    .collect();
                let mut changes = BTreeMap::new();
                for (i, key) in base.keys().enumerate().step_by(3) {
                    if i % 2 == 0 {
                        changes.insert(*key, MembershipChange::Remove(*key));
                    } else {
                        changes.insert(*key, put(*key, case));
                    }
                }
                for i in 0..24 {
                    let key = make_key(domain, next(), clustered);
                    changes.entry(key).or_insert_with(|| {
                        if i % 5 == 0 {
                            MembershipChange::Remove(key)
                        } else {
                            put(key, i)
                        }
                    });
                }
                compare(
                    domain,
                    &base,
                    &changes.into_values().rev().collect::<Vec<_>>(),
                );
            }
        }
    }
}

#[test]
fn ordered_repeats_and_bad_declarations_keep_the_original_editor() {
    let domain = Domain::LiveUtxo;
    let key = make_key(domain, 0, true);
    let other = make_key(Domain::SeenTransactionId, 0, true);
    let load = |hash| Err::<Arc<Node>, _>(MembershipError::MissingNode { hash });
    let duplicate = [
        put(key, 1),
        put(key, 2),
        MembershipChange::Remove(key),
        MembershipChange::Remove(key),
        put(key, 3),
        put(key, 4),
        MembershipChange::Remove(key),
        put(key, 5),
    ];
    assert!(distinct_changes(domain, &duplicate).is_none());
    let base = empty_root_hash(domain);
    assert_eq!(
        apply_state_delta(domain, base, 0, &duplicate, load),
        apply_membership_delta(domain, base, 0, &duplicate, load)
    );
    let invalid = [
        MembershipChange::Insert(key),
        MembershipChange::Remove(other),
    ];
    assert!(distinct_changes(domain, &invalid).is_none());
    assert_eq!(
        apply_state_delta(domain, base, 0, &invalid, load),
        apply_membership_delta(domain, base, 0, &invalid, load)
    );
}

#[test]
fn touched_node_integrity_errors_do_not_become_absence() {
    let domain = Domain::SeenTransactionId;
    let left = make_key(domain, 0, false);
    let right = make_key(domain, 1 << 63, false);
    let valid = Node::new_committed_leaf(domain, left, None).unwrap();
    let misplaced = Node::new_committed_leaf(domain, right, None).unwrap();
    let prefix = BitPrefix::from_key_prefix(&left, 0).unwrap();
    let invalid_root = Node::new_branch(domain, prefix, misplaced.hash(), valid.hash()).unwrap();
    let edit = [MembershipChange::Remove(left)];
    let load = |hash| {
        [&invalid_root, &misplaced, &valid]
            .into_iter()
            .find(|node| node.hash() == hash)
            .map(|node| Arc::new(node.clone()))
            .ok_or(MembershipError::MissingNode { hash })
    };
    assert_eq!(
        apply_distinct(domain, invalid_root.hash(), 2, &edit, load),
        Err(MembershipError::InvalidChildPath)
    );
    let missing = |hash| {
        if hash == invalid_root.hash() {
            Ok(Arc::new(invalid_root.clone()))
        } else {
            Err(MembershipError::MissingNode { hash })
        }
    };
    assert_eq!(
        apply_distinct(domain, invalid_root.hash(), 2, &edit, missing),
        Err(MembershipError::MissingNode {
            hash: misplaced.hash()
        })
    );
    let wrong = |_| Ok(Arc::new(valid.clone()));
    assert_eq!(
        apply_distinct(domain, invalid_root.hash(), 2, &edit, wrong),
        Err(MembershipError::NodeHashMismatch {
            requested: invalid_root.hash(),
            actual: valid.hash()
        })
    );
    assert!(matches!(
        apply_distinct(domain, empty_root_hash(domain), 1, &edit, load),
        Err(MembershipError::KeyCountMismatch { .. })
    ));
}
