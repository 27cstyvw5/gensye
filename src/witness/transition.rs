use super::{
    Boundary, Error, Key, Limits, Result, Roots, TrustedBoundary, Verified, Witness,
    anchor::{DOMAINS, context, index},
    interval::{self, Span},
    reserve, reserve_work,
};
use crate::{
    Amount, Block, Blockchain, Hash256, NetworkParams, OutPoint, UtxoSet,
    consensus::validate_successor_with_history,
    membership::{MembershipChange, Node},
    network::objects::encoded_block_len_checked,
    params::DEVNET_BLOCK_SIZE_LIMIT,
    utxo::UtxoDelta,
};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct TransitionTimings {
    pub proof: Duration,
    pub native_state_rules: Duration,
    pub authorization: Duration,
    pub successor_roots: Duration,
}

/// Detached result for an exact parent and candidate block.
#[derive(Debug)]
pub struct Transition {
    parent: Boundary,
    block: Hash256,
    delta: UtxoDelta,
    pub fees: Amount,
    pub roots: Roots,
    pub timings: TransitionTimings,
}

impl Transition {
    pub fn issued_subsidy(&self) -> Amount {
        self.delta.issued_subsidy()
    }
}

fn push(keys: &mut Vec<Key>, key: Key, limits: Limits) -> Result<()> {
    if keys.len() >= limits.max_queries {
        return Err(Error::Limit("block state reads"));
    }
    if keys.len() == keys.capacity() {
        reserve(keys, 1)?;
    }
    keys.push(key);
    Ok(())
}

fn output_queries(keys: &mut Vec<Key>, point: &OutPoint, limits: Limits) -> Result<()> {
    push(keys, Key::live_utxo(point), limits)?;
    push(keys, Key::spent_outpoint(point), limits)
}

fn check_block_size(block: &Block) -> Result<()> {
    if encoded_block_len_checked(block).is_none_or(|bytes| bytes > DEVNET_BLOCK_SIZE_LIMIT) {
        return Err(Error::Limit("local canonical block bytes"));
    }
    Ok(())
}

/// Derive the complete prior key set. Output keys prove collision status
/// before creation. A later same-block spend reads the newly created value
/// from the native chronological overlay.
pub fn required_queries(block: &Block, limits: Limits) -> Result<Vec<Key>> {
    let limits = limits.checked()?;
    check_block_size(block)?;
    collect_queries(block, limits)
}

fn collect_queries(block: &Block, limits: Limits) -> Result<Vec<Key>> {
    let mut keys = Vec::new();
    for (index, transaction) in block.transactions.iter().enumerate() {
        let txid = transaction.txid();
        push(&mut keys, Key::seen_transaction(txid), limits)?;
        for (index, output) in transaction.outputs.iter().enumerate() {
            if output.value != Amount::ZERO {
                let output_index =
                    u32::try_from(index).map_err(|_| Error::Limit("output index"))?;
                output_queries(&mut keys, &OutPoint { txid, output_index }, limits)?;
            }
        }
        if index > 0 {
            for point in transaction
                .inputs
                .iter()
                .filter_map(|input| input.previous_output.as_ref())
            {
                output_queries(&mut keys, point, limits)?;
            }
        }
    }
    keys.sort_unstable();
    keys.dedup();
    Ok(keys)
}

/// Run contextual native validation with independently qualified history
/// ending at the anchored parent. Execute the state rules using proof facts.
pub fn evaluate(
    anchor: TrustedBoundary,
    history: &[Block],
    params: &NetworkParams,
    block: &Block,
    witness: &Witness,
    limits: Limits,
) -> Result<Transition> {
    let _work = reserve_work()?;
    let limits = limits.checked()?;
    let parent = anchor.boundary();
    if !anchor.matches_validation_profile(params)
        || witness.boundary() != parent
        || parent.parent_height.checked_add(1) != Some(block.header.height)
        || parent.parent_hash != block.header.previous_block_hash
        || parent.context != context(params, block.header.height)
    {
        return Err(Error::WrongBoundary);
    }
    check_block_size(block)?;
    validate_successor_with_history(block, history, params)?;
    let queries = collect_queries(block, limits)?;
    // Each distinct write also requires a prior-state query. Bound possible
    // overlay growth before the native rules allocate or verify signatures.
    if queries.len() > limits.max_changes {
        return Err(Error::Limit("overlay changes"));
    }
    let started = Instant::now();
    let verified = witness.verify_inner(anchor, &queries, limits)?;
    let proof = started.elapsed();
    let execution = UtxoSet::apply_verified_block(&verified, block, params, limits.max_changes)?;
    let started = Instant::now();
    let roots = successor_roots(&verified, execution.changes)?;
    Ok(Transition {
        parent,
        block: block.hash(),
        delta: execution.delta,
        fees: execution.fees,
        roots,
        timings: TransitionTimings {
            proof,
            native_state_rules: execution.native_time,
            authorization: execution.authorization_time,
            successor_roots: started.elapsed(),
        },
    })
}

/// Compare the detached result with a fresh native full-state transition.
pub fn matches_full_state(chain: &Blockchain, block: &Block, result: &Transition) -> Result<bool> {
    let _work = reserve_work()?;
    let parent = result.parent;
    if result.block != block.hash()
        || parent.parent_hash != chain.tip().hash()
        || parent.parent_height != chain.height()
        || parent.context != context(chain.params(), block.header.height)
    {
        return Err(Error::WrongBoundary);
    }
    validate_successor_with_history(block, chain.blocks(), chain.params())?;
    let (delta, fees, projected) =
        chain
            .utxos()
            .project_full_witness_comparison(block, chain.params(), parent)?;
    Ok(delta == result.delta && fees == result.fees && Roots::of(projected) == result.roots)
}

fn change_key(change: &MembershipChange) -> Key {
    match *change {
        MembershipChange::Insert(key)
        | MembershipChange::Remove(key)
        | MembershipChange::Put(key, _) => key,
    }
}

fn stage(spans: &mut Vec<Span>, change: MembershipChange) -> Result<()> {
    let (key, commitment) = match change {
        MembershipChange::Insert(key) => (key, None),
        MembershipChange::Put(key, hash) => (key, Some(hash)),
        MembershipChange::Remove(_) => return Ok(()),
    };
    spans.push(Span::of(&Node::new_committed_leaf(
        key.domain(),
        key,
        commitment,
    )?));
    Ok(())
}

fn successor_roots(verified: &Verified<'_>, changes: [Vec<MembershipChange>; 3]) -> Result<Roots> {
    let mut roots = Roots::of(verified.boundary());
    for (domain, mut changes) in DOMAINS.into_iter().zip(changes) {
        if changes.is_empty() {
            continue;
        }
        changes.sort_unstable_by_key(change_key);
        for key in changes.iter().map(change_key) {
            if !verified.authorizes(key) {
                return Err(Error::Insufficient(key));
            }
        }
        let atoms = &verified.witness.frontiers[index(domain)].atoms;
        let mut spans = Vec::new();
        reserve(&mut spans, atoms.len() + changes.len())?;
        let mut pending = changes.into_iter().peekable();
        for atom in atoms {
            let old = Span::of(&atom.node);
            while pending
                .peek()
                .is_some_and(|change| interval::bytes(change_key(change)) < old.low)
            {
                stage(&mut spans, pending.next().expect("peeked change"))?;
            }
            if let Some(change) = pending.peek()
                && old.covers(interval::bytes(change_key(change)))
            {
                let key = change_key(change);
                if atom.node.leaf_key() != Some(key) {
                    return Err(Error::Insufficient(key));
                }
                stage(&mut spans, pending.next().expect("peeked change"))?;
            } else {
                spans.push(old);
            }
        }
        for change in pending {
            stage(&mut spans, change)?;
        }
        roots.set(domain, interval::fold(domain, &spans)?.0);
    }
    Ok(roots)
}
