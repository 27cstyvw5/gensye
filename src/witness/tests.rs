use super::*;
use crate::{Amount, Hash256, OutPoint, authenticated_utxo::IndexContext};

const FROZEN: &[u8] = include_bytes!("../../tests/fixtures/witness/frontier-v1.bin");

fn key(id: u8, index: u32, domain: Domain) -> Key {
    let point = OutPoint {
        txid: Hash256::from_bytes([id; 32]),
        output_index: index,
    };
    match domain {
        Domain::SpentOutPoint => Key::spent_outpoint(&point),
        Domain::SeenTransactionId => Key::seen_transaction(point.txid),
        Domain::LiveUtxo => Key::live_utxo(&point),
    }
}

fn queries() -> Vec<Key> {
    use Domain::*;
    vec![
        key(0x20, 0xf0abcdef, SpentOutPoint),
        key(0x20, 0x00abcdef, SpentOutPoint),
        key(0xe0, 1, SpentOutPoint),
        key(0x20, 0, SeenTransactionId),
        key(0x21, 0, SeenTransactionId),
        key(0x25, 0, SeenTransactionId),
        key(0x20, 0xf0abcdef, LiveUtxo),
        key(0x20, 0x00abcdef, LiveUtxo),
        key(0x50, 17, LiveUtxo),
    ]
}

fn boundary() -> Boundary {
    // Roots from the independent frozen Python model, checked against C09-A.
    Boundary {
        context: IndexContext {
            network: Hash256::from_bytes([1; 32]),
            consensus_profile: Hash256::from_bytes([2; 32]),
        },
        parent_hash: Hash256::from_bytes([3; 32]),
        parent_height: 0x100000456,
        utxo_root: Hash256::from_hex(
            "e7552db0402a458610c15f0b711014393a50801c4d7060fddfe9bbd37bbcf70a",
        )
        .unwrap(),
        spent_root: Hash256::from_hex(
            "ca847fbb5073366a3e5ed31150eba477b6ea4be7f9cc1f90eb030985e3d9857b",
        )
        .unwrap(),
        seen_root: Hash256::from_hex(
            "c85d0ebfdd24539478b775b9f8c25537d996405308d50359f2d1b4adae0fdfa1",
        )
        .unwrap(),
        issued_subsidy: Amount::from_base_units(1550000),
    }
}

fn encoded(witness: &Witness) -> Vec<u8> {
    let mut bytes = Vec::new();
    assert_eq!(
        encode(witness, &mut bytes, Limits::default()).unwrap(),
        bytes.len()
    );
    bytes
}

#[test]
fn frozen_v1_matches_python_and_preserves_full_native_values() {
    let limits = Limits::default();
    let proof = decode(FROZEN, limits).unwrap();
    assert_eq!(encoded(&proof), FROZEN);
    assert_eq!(proof.boundary(), boundary());
    let reads = queries();
    let verified = proof
        .verify(
            TrustedBoundary::reference_vector(boundary()),
            &reads,
            limits,
        )
        .unwrap();
    assert_eq!(verified.stats().exposed_nodes, 7);
    assert_eq!(verified.stats().positive_queries, 4);
    assert_eq!(verified.stats().negative_queries, 5);
    assert!(matches!(verified.read(reads[0]), Ok(Some(Fact::Member))));
    assert!(matches!(verified.read(reads[3]), Ok(Some(Fact::Member))));
    assert!(matches!(verified.read(reads[1]), Ok(None)));
    assert!(matches!(verified.read(reads[7]), Ok(None)));
    let Some(Fact::Live(entry)) = verified.read(reads[6]).unwrap() else {
        panic!("independent prior value missing")
    };
    assert_eq!(entry.output.value, Amount::from_base_units(150001));
    assert_eq!(entry.output.recipient, b"\0\x80native-exact");
    assert!(entry.is_coinbase);
    assert_eq!(entry.block_height, 0x100000123);
    let omitted = key(0x70, 0x01020304, Domain::LiveUtxo);
    assert!(matches!(verified.read(omitted), Err(Error::Insufficient(key)) if key == omitted));
}

#[test]
fn commitments_and_missing_facts_fail_closed() {
    let limits = Limits::default();
    let trust = TrustedBoundary::reference_vector(boundary());
    let reads = queries();
    let proof = decode(FROZEN, limits).unwrap();
    for mutate in [
        (|b: &mut Boundary| b.context.network = Hash256::ZERO) as fn(&mut Boundary),
        |b| b.context.consensus_profile = Hash256::ZERO,
        |b| b.parent_hash = Hash256::ZERO,
        |b| b.parent_height -= 1,
        |b| b.issued_subsidy = Amount::ZERO,
    ] {
        let mut wrong = proof.clone();
        mutate(&mut wrong.boundary);
        assert!(matches!(
            wrong.verify(trust, &reads, limits),
            Err(Error::WrongBoundary)
        ));
    }
    let mut wrong = proof.clone();
    wrong.boundary.utxo_root = Hash256::ZERO;
    assert!(matches!(
        wrong.verify(
            TrustedBoundary::reference_vector(wrong.boundary),
            &reads,
            limits
        ),
        Err(Error::WrongRoot(Domain::LiveUtxo))
    ));
    let mut wrong = proof.clone();
    wrong.frontiers[2].atoms.swap(0, 1);
    assert!(decode(&encoded(&wrong), limits).is_err());
    let mut wrong = proof.clone();
    wrong.frontiers[2].atoms[0] = proof.frontiers[0].atoms[0].clone();
    assert!(matches!(
        wrong.verify(trust, &reads, limits),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        decode(&encoded(&wrong), limits),
        Err(Error::Node(_))
    ));
    let mut missing = proof.clone();
    missing.frontiers[2].atoms[0].value = None;
    let missing = decode(&encoded(&missing), limits).unwrap();
    assert!(
        matches!(missing.verify(trust, &reads, limits), Err(Error::Insufficient(key)) if key == reads[6])
    );
    let mut missing = proof.clone();
    missing.frontiers[2].atoms.clear();
    assert!(matches!(
        missing.verify(trust, &reads, limits),
        Err(Error::MissingDomain(Domain::LiveUtxo))
    ));
    let mut altered = proof.clone();
    altered.frontiers[2].atoms[0]
        .value
        .as_mut()
        .unwrap()
        .block_height += 1;
    assert!(matches!(
        altered.verify(trust, &reads, limits),
        Err(Error::Invalid("prior live value commitment"))
    ));
    let opaque = key(0x70, 0x01020304, Domain::LiveUtxo);
    let mut more = reads;
    more.push(opaque);
    assert!(
        matches!(proof.verify(trust, &more, limits), Err(Error::Insufficient(key)) if key == opaque)
    );
    let mut still_opaque = proof;
    still_opaque.frontiers[2].keys.push(opaque);
    still_opaque.frontiers[2].keys.sort_unstable();
    assert!(
        matches!(still_opaque.verify(trust, &more, limits), Err(Error::Insufficient(key)) if key == opaque)
    );
}

#[test]
fn canonical_decoder_rejects_bad_prefixes_duplicates_lengths_and_limits() {
    let limits = Limits::default();
    for end in 0..FROZEN.len() {
        assert!(decode(&FROZEN[..end], limits).is_err(), "offset {end}");
    }
    let mut bad = FROZEN.to_vec();
    bad.push(0);
    assert!(matches!(
        decode(&bad, limits),
        Err(Error::Invalid("trailing bytes"))
    ));
    bad = FROZEN.to_vec();
    bad[6] = 2;
    assert!(matches!(
        decode(&bad, limits),
        Err(Error::UnsupportedVersion)
    ));
    bad = FROZEN.to_vec();
    bad[217..221].fill(255);
    assert!(matches!(decode(&bad, limits), Err(Error::Limit(_))));
    bad = FROZEN.to_vec();
    bad[221..225].fill(255);
    assert!(matches!(decode(&bad, limits), Err(Error::Limit(_))));
    bad = FROZEN.to_vec();
    bad[225] = 1;
    assert!(matches!(decode(&bad, limits), Err(Error::Invalid(_))));
    let mut proof = decode(FROZEN, limits).unwrap();
    let atom = proof.frontiers[0].atoms[0].clone();
    proof.frontiers[0].atoms.insert(0, atom);
    assert!(matches!(
        decode(&encoded(&proof), limits),
        Err(Error::Invalid(_))
    ));
    let proof = decode(FROZEN, limits).unwrap();
    let mut repeated_query = proof.clone();
    let key = repeated_query.frontiers[0].keys[0];
    repeated_query.frontiers[0].keys.insert(0, key);
    assert!(matches!(
        decode(&encoded(&repeated_query), limits),
        Err(Error::Invalid("query shared prefix length"))
    ));
    let branch = proof.frontiers[2]
        .atoms
        .iter()
        .find(|atom| !atom.node.is_leaf())
        .unwrap()
        .node
        .encode();
    let branch_at = FROZEN
        .windows(branch.len())
        .position(|part| part == branch)
        .unwrap();
    bad = FROZEN.to_vec();
    bad[branch_at + 2..branch_at + 4].fill(255);
    assert!(matches!(
        decode(&bad, limits),
        Err(Error::Node(
            crate::membership::MembershipError::InvalidPrefixLength { .. }
        ))
    ));
    let node = proof.frontiers[2].atoms[0].node.encode();
    let offset = FROZEN
        .windows(node.len())
        .position(|part| part == node)
        .unwrap();
    bad = FROZEN.to_vec();
    bad[offset - 1] = 0;
    assert!(matches!(decode(&bad, limits), Err(Error::Invalid(_))));
    bad = FROZEN.to_vec();
    bad[offset + node.len()..][..2].fill(255);
    assert!(matches!(decode(&bad, limits), Err(Error::Limit(_))));
    assert!(
        decode(
            FROZEN,
            Limits {
                max_bytes: FROZEN.len() - 1,
                ..limits
            }
        )
        .is_err()
    );
    assert!(
        decode(
            FROZEN,
            Limits {
                max_queries: 8,
                ..limits
            }
        )
        .is_err()
    );
    assert!(
        decode(
            FROZEN,
            Limits {
                max_atoms: 6,
                ..limits
            }
        )
        .is_err()
    );
    assert!(
        decode(
            FROZEN,
            Limits {
                max_bytes: usize::MAX,
                ..limits
            }
        )
        .is_err()
    );
    let work = reserve_work().unwrap();
    assert!(matches!(decode(FROZEN, limits), Err(Error::Resource(_))));
    drop(work);
    assert!(decode(FROZEN, limits).is_ok());
}

#[test]
fn interval_walk_matches_individual_reads_in_each_domain() {
    let limits = Limits::default();
    let proof = decode(FROZEN, limits).unwrap();
    let mut reads = queries();
    reads.reverse();
    reads.push(reads[0]);
    let verified = proof
        .verify(TrustedBoundary::reference_vector(boundary()), &reads, limits)
        .unwrap();

    reads.sort_unstable();
    reads.dedup();
    let positives = reads
        .iter()
        .filter(|&&key| verified.read(key).unwrap().is_some())
        .count();
    assert_eq!(verified.stats().positive_queries, positives);
    assert_eq!(verified.stats().negative_queries, reads.len() - positives);
}
