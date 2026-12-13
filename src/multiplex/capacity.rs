//! Integer packing of a declared funding and recipient profile under the frozen wire grammar.
use super::{Error, Result, Suite};
use crate::transaction::{OUTPUT_FIXED_BYTES, SPEND_INPUT_FIXED_BYTES, TRANSACTION_FIXED_BYTES};
use crate::{
    Amount, Block, Hash256, NetworkParams, Transaction, UtxoSet, authenticated_utxo::IndexContext,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capacity {
    pub work_budget: usize,
    pub transactions: usize,
    pub recipients: usize,
    pub change_outputs: usize,
    pub funding_inputs: usize,
    pub work: usize,
    pub block_bytes: usize,
    pub coinbase_and_header_bytes: usize,
    pub recipients_per_target_day: u64,
    pub transactions_per_target_day: u64,
    pub net_live_growth: i64,
}

/// The `recipients` pattern repeats from its first element in each ordinary transaction.
/// The candidate height selects the aggregate and per-transaction work budgets.
pub fn calculate(
    params: &NetworkParams,
    height: u64,
    inputs: &[Suite],
    recipients: &[Vec<u8>],
    change: Option<&[u8]>,
    coinbase_recipient: &[u8],
    coinbase_message: &[u8],
) -> Result<Capacity> {
    if height == 0
        || params.target_block_interval_secs == 0
        || inputs.is_empty()
        || inputs.len() > params.max_transaction_inputs
        || recipients.is_empty()
        || recipients.len() > 1024
    {
        return Err(Error::Resource("capacity scenario"));
    }
    let work_budget = params.max_post_quantum_inputs_per_block_at(height);
    let mut pq = 0;
    let mut input_bytes = 0;
    for &suite in inputs {
        suite.check(params, height, false)?;
        pq += suite.pq_units();
        input_bytes += SPEND_INPUT_FIXED_BYTES + suite.unlocking_bytes();
    }
    if pq > params.max_post_quantum_inputs_at(height) {
        return Err(Error::Resource("transaction work"));
    }
    let mut pattern = Vec::new();
    for r in recipients {
        Suite::from_recipient(r)?.check(params, height, true)?;
        pattern.push(OUTPUT_FIXED_BYTES + r.len());
    }
    let change_size = change
        .map(|r| -> Result<_> {
            Suite::from_recipient(r)?.check(params, height, true)?;
            Ok(OUTPUT_FIXED_BYTES + r.len())
        })
        .transpose()?
        .unwrap_or(0);
    Suite::from_recipient(coinbase_recipient)?.check(params, height, true)?;
    if coinbase_message.len()
        > if params.state_commitment_active_at(height) {
            52
        } else {
            92
        }
    {
        return Err(Error::Resource("coinbase message"));
    }
    let parent = Hash256::from_bytes([1; 32]);
    // Positive fees or subsidy fund an ordinary coinbase with one output.
    let mut coinbase = Transaction::coinbase(
        height,
        Amount::from_base_units(1),
        coinbase_recipient.to_vec(),
        coinbase_message,
    );
    if params.state_commitment_active_at(height) {
        let context = IndexContext {
            network: Hash256::ZERO,
            consensus_profile: params.commitment_profile_for_child(height),
        };
        UtxoSet::new()
            .parent_state_commitment(&context, parent, height - 1)
            .attach_to_coinbase(&mut coinbase)
            .map_err(Error::Format)?;
    }
    let block = Block::new(height, parent, 0, params.pow_limit, vec![coinbase]);
    let header = crate::network::objects::encoded_block_len(&block);
    let base = TRANSACTION_FIXED_BYTES + input_bytes + change_size;
    let mut costs = vec![0usize];
    let max_outputs = params
        .max_transaction_outputs
        .min(1024)
        .saturating_sub(usize::from(change.is_some()));
    for i in 0..max_outputs {
        let bytes = costs.last().unwrap() + pattern[i % pattern.len()];
        if base + bytes > params.max_transaction_bytes {
            break;
        }
        costs.push(bytes);
    }
    if costs.len() < 2 || header > params.max_block_bytes {
        return Err(Error::Unfundable);
    }
    let room = params.max_block_bytes - header;
    let max_transactions = (if pq == 0 {
        usize::MAX
    } else {
        work_budget / pq
    })
    .min(params.max_block_transactions.saturating_sub(1))
    .min(room / (4 + base + costs[1]));
    let mut best = (0, 0, 0);
    if pattern.iter().all(|n| *n == pattern[0]) {
        for n in 1..=max_transactions {
            let count = (n * (costs.len() - 1)).min((room - n * (base + 4)) / pattern[0]);
            if count >= n && count > best.0 {
                best = (count, n, n * (base + 4) + count * pattern[0]);
            }
        }
    } else if pattern.len() <= 3 {
        // For each transaction length mod m, the number of whole recipient cycles
        // ranges over a closed interval. Summing those intervals has no holes.
        let m = pattern.len();
        let cycle: usize = pattern.iter().sum();
        let max = costs.len() - 1;
        let mut charged = 0;
        for n in 1..=max_transactions {
            for k1 in 0..=n {
                for k2 in 0..=if m == 3 { n - k1 } else { 0 } {
                    charged += 1;
                    if charged > 5_000_000 {
                        return Err(Error::SearchLimit);
                    }
                    let counts = [n - k1 - k2, k1, k2];
                    let mut only_residual_bytes = n * (base + 4);
                    let mut reserved_count = 0;
                    let mut min_cycles = 0;
                    let mut max_cycles = 0;
                    for (r, &count) in counts[..m].iter().enumerate() {
                        if count == 0 {
                            continue;
                        }
                        if r > max {
                            only_residual_bytes = room + 1;
                            break;
                        }
                        only_residual_bytes += count * costs[r];
                        reserved_count += count * r;
                        min_cycles += usize::from(r == 0) * count;
                        max_cycles += ((max - r) / m) * count;
                    }
                    if max_cycles < min_cycles || only_residual_bytes > room {
                        continue;
                    }
                    let k = max_cycles.min((room - only_residual_bytes) / cycle);
                    if k < min_cycles {
                        continue;
                    }
                    let recipients = reserved_count + k * m;
                    let bytes = only_residual_bytes + k * cycle;
                    if recipients > best.0
                        || (recipients == best.0 && n == best.1 && bytes < best.2)
                    {
                        best = (recipients, n, bytes);
                    }
                }
            }
        }
    } else {
        // Bounded exact min-plus DP. One frontier tracks the fewest bytes for each output count.
        let min = pattern.iter().copied().min().unwrap();
        let outputs = ((costs.len() - 1) * max_transactions).min(room / min);
        let mut current = vec![usize::MAX; outputs + 1];
        current[0] = 0;
        let mut work = 0usize;
        for n in 1..=max_transactions {
            let mut next = vec![usize::MAX; outputs + 1];
            for k in (n - 1)..=best.0 {
                if current[k] == usize::MAX {
                    continue;
                }
                for (j, &bytes) in costs.iter().enumerate().skip(1).take(outputs - k) {
                    work += 1;
                    if work > 30_000_000 {
                        return Err(Error::SearchLimit);
                    }
                    let candidate = current[k] + base + 4 + bytes;
                    if candidate > room {
                        break;
                    }
                    next[k + j] = next[k + j].min(candidate);
                }
            }
            if let Some((count, &bytes)) = next.iter().enumerate().rfind(|(_, b)| **b != usize::MAX)
            {
                if count > best.0 {
                    best = (count, n, bytes);
                }
            } else {
                break;
            }
            current = next;
        }
    }
    let (outputs, n, bytes) = best;
    if n == 0 {
        return Err(Error::Unfundable);
    }
    let change_outputs = n * usize::from(change.is_some());
    let funding_inputs = n * inputs.len();
    let day = 86_400 / params.target_block_interval_secs;
    Ok(Capacity {
        work_budget,
        transactions: n,
        recipients: outputs,
        change_outputs,
        funding_inputs,
        work: n * pq,
        block_bytes: bytes + header,
        coinbase_and_header_bytes: header,
        recipients_per_target_day: outputs as u64 * day,
        transactions_per_target_day: n as u64 * day,
        net_live_growth: 1 + outputs as i64 + change_outputs as i64 - funding_inputs as i64,
    })
}
