use super::*;
use crate::post_quantum::{PqKeyPair, verify_transaction_signature};

const MAGIC: [u8; 4] = *b"TEST";

// The C01 byte grammar and whole-message oracle are independent of the
// production prefix writer and its SHA-256 context.
fn original_preimage(
    tx: &Transaction,
    previous: &[TxOutput],
    magic: [u8; 4],
    index: usize,
) -> Vec<u8> {
    fn append_output(bytes: &mut Vec<u8>, output: &TxOutput) {
        bytes.extend(output.value.as_base_units().to_le_bytes());
        bytes.extend(u32::try_from(output.recipient.len()).unwrap().to_le_bytes());
        bytes.extend(&output.recipient);
    }

    let mut bytes = b"GENSYE-SIGHASH-ALL-V1".to_vec();
    bytes.extend(magic);
    bytes.extend(tx.version.to_le_bytes());
    bytes.extend(u32::try_from(tx.inputs.len()).unwrap().to_le_bytes());
    for (input, output) in tx.inputs.iter().zip(previous) {
        let point = input.previous_output.as_ref().unwrap();
        bytes.extend(point.txid.as_bytes());
        bytes.extend(point.output_index.to_le_bytes());
        append_output(&mut bytes, output);
        bytes.extend(input.sequence.to_le_bytes());
    }
    bytes.extend(u32::try_from(tx.outputs.len()).unwrap().to_le_bytes());
    for output in &tx.outputs {
        append_output(&mut bytes, output);
    }
    bytes.extend(tx.lock_time.to_le_bytes());
    bytes.extend(u32::try_from(index).unwrap().to_le_bytes());
    bytes.extend(1_u32.to_le_bytes());
    bytes
}

fn fixture(inputs: usize, outputs: usize, seed: u64) -> (Transaction, Vec<TxOutput>) {
    let mut state = seed;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let version = next() as u32;
    let lock_time = next();
    let inputs: Vec<_> = (0..inputs)
        .map(|index| TxInput {
            previous_output: Some(OutPoint {
                txid: Hash256::from_bytes(core::array::from_fn(|_| next() as u8)),
                output_index: index as u32,
            }),
            sequence: next() as u32,
            unlocking_data: Vec::new(),
        })
        .collect();
    let mut make_output = |index: usize| {
        // Include recipient widths used by the Classical, PQ and hybrid
        // formats. These are byte-level fixtures.
        let width = [20, 36, 56, 68][index % 4];
        TxOutput {
            value: Amount::from_base_units(next()),
            recipient: (0..width).map(|_| next() as u8).collect(),
        }
    };
    let previous = (0..inputs.len()).map(&mut make_output).collect();
    let outputs = (0..outputs).map(make_output).collect();
    (
        Transaction {
            version,
            inputs,
            outputs,
            lock_time,
        },
        previous,
    )
}

fn compare(
    tx: &Transaction,
    previous: &[TxOutput],
    magic: [u8; 4],
    indices: impl Iterator<Item = usize>,
) {
    let borrowed: Vec<_> = previous.iter().collect();
    let mut digests = tx.signing_digests(&borrowed, magic);
    for index in indices {
        let expected = original_preimage(tx, previous, magic, index);
        assert_eq!(
            tx.signing_preimage(index, previous, magic).unwrap(),
            expected
        );
        assert_eq!(digests.digest(index).unwrap(), double_sha256(&expected));
    }
}

#[test]
fn shared_prefix_matches_all_sha256_remainders_and_varied_transactions() {
    let mut covered = [false; 64];
    for width in 0..64 {
        let (mut tx, previous) = fixture(4, 3, 1847);
        tx.outputs[0].recipient.resize(width, 0x95);
        let prefix_len = original_preimage(&tx, &previous, MAGIC, 0).len() - 8;
        covered[prefix_len % 64] = true;
        compare(&tx, &previous, MAGIC, [3, 0, 1, 0, 2].into_iter());
    }
    assert!(covered.into_iter().all(|seen| seen));
    for seed in 1..=144_u64 {
        let counts = [1, 2, 4, 8, 16, 18];
        let count = counts[seed as usize % counts.len()];
        let (tx, previous) = fixture(count, (seed as usize % 5) + 1, seed);
        compare(
            &tx,
            &previous,
            (seed as u32).to_le_bytes(),
            (0..count).rev(),
        );
    }

    let (mut tx, previous) = fixture(1024, 1024, 66);
    // Exactly the current wire envelope. These arbitrary witnesses and
    // recipient bytes exercise serialization, independent of consensus.
    for output in &mut tx.outputs {
        output.recipient.resize(20, 0x3e);
    }
    let extra = 100_000 - tx.consensus_encode().len();
    tx.inputs[0].unlocking_data.resize(extra, 0x44);
    assert_eq!(tx.consensus_encode().len(), 100_000);
    compare(
        &tx,
        &previous,
        MAGIC,
        [0, 255, 256, 511, 512, 1023].into_iter(),
    );
}

#[test]
fn signing_errors_keep_c01_precedence() {
    let (mut tx, previous) = fixture(2, 1, 50);
    tx.inputs[1].previous_output = None;
    for (index, previous, error) in [
        (2, &previous[..0], SigningError::InputIndexOutOfRange),
        (
            usize::MAX,
            &previous[..],
            SigningError::InputIndexOutOfRange,
        ),
        (0, &previous[..1], SigningError::PreviousOutputCountMismatch),
        (1, &previous[..0], SigningError::PreviousOutputCountMismatch),
        (0, &previous[..], SigningError::CoinbaseInput),
        (1, &previous[..], SigningError::CoinbaseInput),
    ] {
        assert_eq!(tx.signing_digest(index, previous, MAGIC), Err(error));
        assert_eq!(
            tx.signing_digests(previous, MAGIC).digest(index),
            Err(error)
        );
    }
    let (empty, previous) = fixture(0, 0, 51);
    assert_eq!(
        empty.signing_digests(&previous, MAGIC).digest(0),
        Err(SigningError::InputIndexOutOfRange),
    );
}

#[test]
fn each_signing_field_binds_the_original_provider_signature() {
    let (tx, previous) = fixture(2, 2, 1550);
    let key = PqKeyPair::generate().unwrap();
    let original = double_sha256(&original_preimage(&tx, &previous, MAGIC, 0));
    let signature = key.sign_transaction_digest(MAGIC, 0, original).unwrap();
    let verify = |digest| {
        verify_transaction_signature(
            key.algorithm(),
            &key.public_key_bytes(),
            &signature,
            MAGIC,
            0,
            digest,
        )
    };
    assert!(verify(tx.signing_digests(&previous, MAGIC).digest(0).unwrap()).is_ok());

    type Mutation = fn(&mut Transaction, &mut [TxOutput], &mut [u8; 4], &mut usize);
    let mutations: [Mutation; 13] = [
        |tx, _, _, _| tx.version ^= 1,
        |tx, _, _, _| tx.lock_time ^= 1,
        |tx, _, _, _| tx.inputs[0].sequence ^= 1,
        |tx, _, _, _| tx.inputs[0].previous_output.as_mut().unwrap().txid.0[0] ^= 1,
        |tx, _, _, _| tx.inputs[0].previous_output.as_mut().unwrap().output_index ^= 1,
        |_, previous, _, _| previous[1].value = Amount::ZERO,
        |_, previous, _, _| previous[1].recipient[0] ^= 1,
        |tx, previous, _, _| {
            tx.inputs.swap(0, 1);
            previous.swap(0, 1);
        },
        |tx, _, _, _| tx.outputs.swap(0, 1),
        |tx, _, _, _| tx.outputs[0].value = Amount::ZERO,
        |tx, _, _, _| tx.outputs[0].recipient.push(0x44),
        |_, _, network, _| network[0] ^= 1,
        |_, _, _, index| *index = 1,
    ];
    for mutate in mutations {
        let (mut changed, mut sources, mut magic, mut index) =
            (tx.clone(), previous.clone(), MAGIC, 0);
        mutate(&mut changed, &mut sources, &mut magic, &mut index);
        let digest = changed
            .signing_digests(&sources, magic)
            .digest(index)
            .unwrap();
        assert_eq!(
            digest,
            double_sha256(&original_preimage(&changed, &sources, magic, index))
        );
        assert_ne!(digest, original);
        assert!(verify(digest).is_err());
    }
    let mut unsigned = tx.clone();
    unsigned.inputs[0].unlocking_data = vec![1, 2, 3];
    assert_eq!(
        unsigned
            .signing_digests(&previous, MAGIC)
            .digest(0)
            .unwrap(),
        original
    );
}
