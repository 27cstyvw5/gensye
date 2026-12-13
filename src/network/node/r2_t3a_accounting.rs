// Test-only T1 normalization extension. No node/consensus runtime hooks.
use super::*;
type View = BTreeMap<crate::OutPoint, (u64, Vec<u8>, bool, u64)>;
pub(super) fn view(u: &crate::UtxoSet) -> View {
    u.iter()
        .map(|(o, e)| {
            (
                o.clone(),
                (
                    e.output.value.as_base_units(),
                    e.output.recipient.clone(),
                    e.is_coinbase,
                    e.block_height,
                ),
            )
        })
        .collect()
}
pub(super) fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
pub(super) fn entries(v: &View) -> String {
    v.iter()
        .map(|(o, e)| format!("{}:{}:{}", o.txid.to_hex(), o.output_index, e.0))
        .collect::<Vec<_>>()
        .join(",")
}
fn sum(v: &View) -> u128 {
    v.values()
        .try_fold(0u128, |a, e| a.checked_add(u128::from(e.0)))
        .unwrap()
}
pub(super) fn commitment(v: &View) -> String {
    r2_template_accounting::utxo_commitment(v)
}
#[derive(Clone)]
pub(super) struct Effect {
    branch: String,
    block: Block,
    index: usize,
    consumed: View,
    created: View,
    fee: i128,
    issuance: u64,
}
fn row(
    name: &str,
    e: &Effect,
    removed: &View,
    added: &View,
    state: &View,
    reverse: bool,
) -> String {
    let tx = &e.block.transactions[e.index];
    let inputs = tx
        .inputs
        .iter()
        .map(|i| match &i.previous_output {
            Some(o) => format!(
                "{}:{}:{}",
                o.txid.to_hex(),
                o.output_index,
                e.consumed.get(o).unwrap().0
            ),
            None => "coinbase".into(),
        })
        .collect::<Vec<_>>()
        .join(",");
    let outputs = tx
        .outputs
        .iter()
        .map(|o| o.value.as_base_units().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let sign = if reverse { -1i128 } else { 1 };
    let fee = sign * e.fee;
    let issuance = sign * i128::from(e.issuance);
    assert_eq!(
        i128::try_from(sum(removed)).unwrap() + issuance,
        i128::try_from(sum(added)).unwrap() + fee
    );
    format!(
        "{name}|{}|{}|ok|{inputs}|{outputs}|{}|{}|{}|{}|{fee}|{issuance}|{}|{}|{}|{}|{}|{}|{}\n",
        e.index,
        tx.txid().to_hex(),
        entries(removed),
        entries(added),
        sum(removed),
        sum(added),
        u8::from(!removed.is_empty() || !added.is_empty()),
        commitment(state),
        e.branch,
        e.block.hash().to_hex(),
        e.block.header.height,
        hex(&tx.consensus_encode()),
        if reverse { "disconnect" } else { "connect" }
    )
}
pub(super) fn history(
    branch: &str,
    blocks: &[Block],
    mut u: crate::UtxoSet,
    p: &NetworkParams,
    out: &mut String,
) -> Vec<Vec<Effect>> {
    let mut result = Vec::new();
    for block in blocks {
        let h = &block.header;
        println!(
            "R2T3A_SEM_HEADER|{branch}|{}|{}|{}|{}|{}|{}",
            h.version,
            h.height,
            h.previous_block_hash.to_hex(),
            h.timestamp,
            h.target.to_hex(),
            h.nonce
        );
        println!(
            "R2T3A_{}HEADER|{branch}|{}|{}|{}",
            if branch == "P" { "PREFIX_" } else { "" },
            h.height,
            block.hash().to_hex(),
            hex(&h.consensus_encode())
        );
        for (i, tx) in block.transactions.iter().enumerate() {
            let ins = tx
                .inputs
                .iter()
                .map(|i| {
                    let (id, index) = i
                        .previous_output
                        .as_ref()
                        .map(|o| (o.txid.to_hex(), o.output_index))
                        .unwrap_or(("-".into(), 0));
                    format!("{id}:{index}:{}:{}", hex(&i.unlocking_data), i.sequence)
                })
                .collect::<Vec<_>>()
                .join(",");
            let outs = tx
                .outputs
                .iter()
                .map(|o| format!("{}:{}", o.value.as_base_units(), hex(&o.recipient)))
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "R2T3A_SEM_TX|{branch}|{}|{i}|{}|{}|{ins}|{outs}",
                h.height, tx.version, tx.lock_time
            );
            println!(
                "R2T3A_{}TX|{branch}|{}|{i}|{}|{}",
                if branch == "P" { "PREFIX_" } else { "" },
                h.height,
                tx.txid().to_hex(),
                hex(&tx.consensus_encode())
            );
        }
        let (final_u, total_fee) = u.transitioned_for_block(block, p).unwrap();
        let issued_delta = final_u
            .issued_subsidy()
            .as_base_units()
            .checked_sub(u.issued_subsidy().as_base_units())
            .unwrap();
        let mut effects = Vec::new();
        // Production applies normal transactions first, then the coinbase.
        for index in (1..block.transactions.len()).chain(std::iter::once(0)) {
            let before = view(&u);
            let fee = if index == 0 {
                u = final_u.clone();
                -i128::from(total_fee.as_base_units())
            } else {
                i128::from(
                    u.apply_transaction(&block.transactions[index], h.height, p)
                        .unwrap()
                        .as_base_units(),
                )
            };
            let after = view(&u);
            let consumed = before
                .iter()
                .filter(|(o, _)| !after.contains_key(*o))
                .map(|(o, e)| (o.clone(), e.clone()))
                .collect();
            let created = after
                .iter()
                .filter(|(o, _)| !before.contains_key(*o))
                .map(|(o, e)| (o.clone(), e.clone()))
                .collect();
            let issuance = if index == 0 {
                let expected = block.transactions[0]
                    .total_output_value()
                    .unwrap()
                    .as_base_units()
                    .checked_sub(total_fee.as_base_units())
                    .unwrap();
                assert_eq!(issued_delta, expected);
                issued_delta
            } else {
                0
            };
            let e = Effect {
                branch: branch.into(),
                block: block.clone(),
                index,
                consumed,
                created,
                fee,
                issuance,
            };
            out.push_str(&row("history", &e, &e.consumed, &e.created, &after, false));
            effects.push(e);
        }
        assert_eq!(u, final_u);
        assert_eq!(
            sum(&view(&u)),
            u128::from(u.issued_subsidy().as_base_units())
        );
        result.push(effects);
    }
    result
}
fn apply(e: &Effect, state: &mut View, reverse: bool, name: &str, out: &mut String) {
    let (removed, added) = if reverse {
        (&e.created, &e.consumed)
    } else {
        (&e.consumed, &e.created)
    };
    for (o, v) in removed {
        assert_eq!(state.remove(o).as_ref(), Some(v));
    }
    for (o, v) in added {
        assert!(state.insert(o.clone(), v.clone()).is_none());
    }
    out.push_str(&row(name, e, removed, added, state, reverse));
}
pub(super) fn event(
    name: &str,
    previous: &Blockchain,
    candidate: &Blockchain,
    actual: &Blockchain,
    disconnected: &[Vec<Effect>],
    connected: &[Vec<Effect>],
    out: &mut String,
) {
    let mut state = view(previous.utxos());
    let mut restored = View::new();
    let mut removed = View::new();
    let mut consumed = View::new();
    let mut created = View::new();
    for block in disconnected {
        for e in block.iter().rev() {
            apply(e, &mut state, true, name, out);
            restored.extend(e.consumed.clone());
            removed.extend(e.created.clone());
        }
    }
    for block in connected {
        for e in block {
            apply(e, &mut state, false, name, out);
            consumed.extend(e.consumed.clone());
            created.extend(e.created.clone());
        }
    }
    assert_eq!(
        state,
        view(actual.utxos()),
        "{name}: derived effects vs actual node"
    );
    assert_eq!(
        sum(&state),
        u128::from(actual.utxos().issued_subsidy().as_base_units())
    );
    let ancestor = previous
        .blocks()
        .iter()
        .zip(candidate.blocks())
        .take_while(|(a, b)| a.hash() == b.hash())
        .last()
        .unwrap()
        .0
        .hash();
    let decision = if candidate.cumulative_work() < previous.cumulative_work() {
        "lower-keep"
    } else if candidate.cumulative_work() == previous.cumulative_work() {
        "equal-keep"
    } else if disconnected.is_empty() {
        "extend"
    } else {
        "greater-adopt"
    };
    let ids = |bs: &[Vec<Effect>]| {
        bs.iter()
            .map(|b| b[0].block.hash().to_hex())
            .collect::<Vec<_>>()
            .join(",")
    };
    out.push_str(&format!(
        "event|{name}|{}|{}|{}|{}|{}|{decision}|{}|{}|{}|{}|{}|{}|{}|{}\n",
        ancestor.to_hex(),
        previous.tip().hash().to_hex(),
        candidate.tip().hash().to_hex(),
        previous.cumulative_work(),
        candidate.cumulative_work(),
        ids(disconnected),
        ids(connected),
        entries(&restored),
        entries(&removed),
        entries(&consumed),
        entries(&created),
        actual.tip().hash().to_hex(),
        commitment(&state)
    ));
}
pub(super) fn status(
    branch: &str,
    blocks: &[Block],
    canonical: &Blockchain,
    mempool: &Mempool,
    out: &mut String,
) {
    for b in blocks {
        for (i, tx) in b.transactions.iter().enumerate() {
            let confirmed = canonical.blocks().iter().any(|c| c.hash() == b.hash());
            let reconsideration = if confirmed {
                "confirmed"
            } else if tx.is_coinbase() {
                "coinbase-ineligible"
            } else if mempool.contains(&tx.txid()) {
                assert!(
                    canonical
                        .utxos()
                        .transaction_fee(tx, canonical.height() + 1, canonical.params())
                        .is_ok()
                );
                "reconsidered-accepted"
            } else {
                assert!(matches!(
                    canonical.utxos().transaction_fee(
                        tx,
                        canonical.height() + 1,
                        canonical.params()
                    ),
                    Err(crate::TransactionError::AlreadySpent(_))
                ));
                "reconsidered-conflict"
            };
            out.push_str(&format!(
                "status|{branch}|{}|{i}|{}|historically-valid|{}|{reconsideration}\n",
                b.hash().to_hex(),
                tx.txid().to_hex(),
                u8::from(confirmed)
            ));
        }
    }
}
