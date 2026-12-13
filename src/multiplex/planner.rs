use super::{Coin, Error, FeePolicy, Funding, Manifest, Result, hex, total};
use crate::post_quantum::{self as pq, OutputOwnership, PqOutputCondition};
use crate::{
    Amount, Hash256, NetworkParams, PROTOCOL_VERSION, Transaction, TxInput, TxOutput, UtxoEntry,
};
use std::{cmp::Reverse, fmt::Write, ops::Range};

use crate::transaction::{
    OUTPUT_FIXED_BYTES as OUTPUT, SPEND_INPUT_FIXED_BYTES as INPUT,
    TRANSACTION_FIXED_BYTES as HEADER,
};
pub(super) const MAX_BATCH_SIGNED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Suite {
    Classical = 1,
    Ml = 2,
    EcMl = 3,
    Slh = 4,
    EcSlh = 5,
    MlSlh = 6,
}
impl Suite {
    pub const ALL: [Self; 6] = [
        Self::Classical,
        Self::Ml,
        Self::EcMl,
        Self::Slh,
        Self::EcSlh,
        Self::MlSlh,
    ];
    pub fn from_recipient(recipient: &[u8]) -> Result<Self> {
        if pq::classify_output_ownership(recipient).map_err(|_| Error::Ownership)?
            == OutputOwnership::Classical
        {
            return Ok(Self::Classical);
        }
        let c = PqOutputCondition::decode(recipient).map_err(|_| Error::Ownership)?;
        Ok(Self::ALL[usize::from(c.authorization_suite().identifier - 1)])
    }
    pub fn name(self) -> &'static str {
        pq::SUPPORTED_AUTHORIZATION_SUITES_V1[self as usize - 1].name
    }
    pub fn authorization_units(self) -> usize {
        usize::from(pq::SUPPORTED_AUTHORIZATION_SUITES_V1[self as usize - 1].verification_cost)
    }
    pub fn pq_units(self) -> usize {
        if self == Self::Classical {
            0
        } else {
            self.authorization_units()
        }
    }
    pub fn unlocking_bytes(self) -> usize {
        match self {
            Self::Classical => crate::transaction::UNLOCKING_DATA_LENGTH,
            Self::Ml => pq::PQ_UNLOCKING_DATA_LENGTH,
            Self::EcMl => pq::HYBRID_UNLOCKING_DATA_LENGTH,
            Self::Slh => pq::SLH_UNLOCKING_DATA_LENGTH,
            Self::EcSlh => pq::SLH_HYBRID_UNLOCKING_DATA_LENGTH,
            Self::MlSlh => 1 + pq::PQ_UNLOCKING_DATA_LENGTH + pq::SLH_UNLOCKING_DATA_LENGTH,
        }
    }
    pub(crate) fn check(self, p: &NetworkParams, h: u64, output: bool) -> Result<()> {
        let active = match self {
            Self::Classical if output => !p.post_quantum_new_outputs_required_at(h),
            Self::Classical => !p.post_quantum_mandatory_spending_active_at(h),
            Self::Ml | Self::EcMl => p.post_quantum_active_at(h),
            _ => p.post_quantum_active_at(h) && p.post_quantum_slh_dsa_active_at(h),
        };
        if !active || self.pq_units() > p.max_post_quantum_inputs_at(h) {
            return Err(Error::InactiveSuite);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resources {
    pub bytes: usize,
    pub inputs: usize,
    pub outputs: usize,
    pub pq_units: usize,
    pub authorization_units: usize,
}

/// The exact canonical signed envelope for a set of Gensye prior outputs.
pub fn estimate(
    inputs: &[TxOutput],
    outputs: &[TxOutput],
    params: &NetworkParams,
    height: u64,
) -> Result<Resources> {
    if inputs.is_empty()
        || inputs.len() > params.max_transaction_inputs
        || outputs.is_empty()
        || outputs.len() > params.max_transaction_outputs
    {
        return Err(Error::Resource("native transaction counts"));
    }
    let money = params.max_money.as_base_units();
    let mut input_value = 0;
    let mut output_value = 0;
    let mut r = Resources {
        bytes: HEADER,
        inputs: inputs.len(),
        outputs: outputs.len(),
        pq_units: 0,
        authorization_units: 0,
    };
    for input in inputs {
        if input.value == Amount::ZERO {
            return Err(Error::Money("input value"));
        }
        input_value = total(input_value, input.value.as_base_units(), money)?;
        let suite = Suite::from_recipient(&input.recipient)?;
        suite.check(params, height, false)?;
        r.bytes = r
            .bytes
            .checked_add(INPUT + suite.unlocking_bytes())
            .ok_or(Error::Resource("transaction bytes"))?;
        r.pq_units = r
            .pq_units
            .checked_add(suite.pq_units())
            .ok_or(Error::Resource("verification units"))?;
        r.authorization_units = r
            .authorization_units
            .checked_add(suite.authorization_units())
            .ok_or(Error::Resource("authorization units"))?;
    }
    for output in outputs {
        output_value = total(output_value, output.value.as_base_units(), money)?;
        Suite::from_recipient(&output.recipient)?.check(params, height, true)?;
        r.bytes = r
            .bytes
            .checked_add(OUTPUT + output.recipient.len())
            .ok_or(Error::Resource("transaction bytes"))?;
        if output.value == Amount::ZERO || output.value > params.max_money {
            return Err(Error::Money("output value"));
        }
    }
    if output_value > input_value {
        return Err(Error::Money("input/output conservation"));
    }
    if r.bytes > params.max_transaction_bytes
        || r.pq_units > params.max_post_quantum_inputs_at(height)
    {
        return Err(Error::Resource("native transaction byte or work allowance"));
    }
    Ok(r)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchLimits {
    pub max_evaluations: usize,
    pub exact_candidates: usize,
}
impl Default for SearchLimits {
    fn default() -> Self {
        Self {
            max_evaluations: 1_000_000,
            exact_candidates: 14,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Prepared {
    pub transaction: Transaction,
    pub previous: Vec<UtxoEntry>,
    pub payments: Range<usize>,
    pub fee: u64,
    pub change: u64,
    pub resources: Resources,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Batch {
    pub tip: Hash256,
    pub height: u64,
    pub network: String,
    pub magic: [u8; 4],
    pub transactions: Vec<Prepared>,
    pub fees: u64,
    pub change: u64,
    pub search_evaluations: usize,
    pub used_heuristic: bool,
}

impl Batch {
    pub fn review(&self, manifest: &Manifest) -> String {
        let mut out = format!(
            "GENSYE-MULTIPLEX-PLAN-V2\nnetwork {} {}\ncontext {} {}\nfee-total {}\nchange-total {}\n",
            self.network,
            hex(&self.magic),
            self.tip,
            self.height,
            self.fees,
            self.change
        );
        for (i, p) in self.transactions.iter().enumerate() {
            writeln!(
                out,
                "transaction {i} {} {} {} {} {} {} {}",
                p.resources.bytes,
                p.resources.inputs,
                p.resources.outputs,
                p.resources.pq_units,
                p.resources.authorization_units,
                p.fee,
                p.change
            )
            .unwrap();
            writeln!(out, "unsigned {}", hex(&p.transaction.consensus_encode())).unwrap();
            for (input, prior) in p.transaction.inputs.iter().zip(&p.previous) {
                let prev = input.previous_output.as_ref().unwrap();
                writeln!(
                    out,
                    "previous {} {} {} {} {} h:{}",
                    prev.txid,
                    prev.output_index,
                    prior.output.value.as_base_units(),
                    prior.block_height,
                    u8::from(prior.is_coinbase),
                    hex(&prior.output.recipient)
                )
                .unwrap();
            }
            for (vout, j) in p.payments.clone().enumerate() {
                let payment = &manifest.payments[j];
                writeln!(
                    out,
                    "payment {j} {} {i} {vout} {} h:{}",
                    payment.id.as_deref().unwrap_or("-"),
                    payment.output.value.as_base_units(),
                    hex(&payment.output.recipient)
                )
                .unwrap();
            }
            if p.change != 0 {
                writeln!(
                    out,
                    "change {i} {} {} h:{}",
                    p.payments.len(),
                    p.change,
                    hex(&manifest.change)
                )
                .unwrap();
            }
        }
        out
    }
}

#[derive(Clone, Copy)]
struct Eligible<'a> {
    coin: &'a Coin,
    suite: Suite,
}
#[derive(Clone, Copy, Default)]
struct Sum {
    input: u64,
    bytes: usize,
    work: usize,
    count: usize,
}
impl Sum {
    fn add(self, c: Eligible<'_>, limits: Envelope) -> Option<Self> {
        let input = self
            .input
            .checked_add(c.coin.entry.output.value.as_base_units())?;
        let bytes = self.bytes + INPUT + c.suite.unlocking_bytes();
        let work = self.work + c.suite.pq_units();
        let count = self.count + 1;
        (input <= limits.money
            && bytes + HEADER <= limits.bytes
            && work <= limits.work
            && count <= limits.inputs)
            .then_some(Self {
                input,
                bytes,
                work,
                count,
            })
    }
}
#[derive(Clone, Copy)]
struct Envelope {
    money: u64,
    bytes: usize,
    work: usize,
    inputs: usize,
    outputs: usize,
}
#[derive(Clone, Copy, Default)]
struct Prefix {
    money: u64,
    bytes: usize,
}
struct Slice<'a> {
    prefixes: &'a [Prefix],
    start: usize,
    end: usize,
    change_bytes: usize,
    fee: FeePolicy,
    fee_left: u64,
    limits: Envelope,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Score {
    recipients: Reverse<usize>,
    fee: u64,
    work: usize,
    bytes: usize,
    inputs: usize,
    change: u64,
}

impl Slice<'_> {
    fn proposal(&self, s: Sum, end: usize, with_change: bool) -> Option<(u64, u64, usize)> {
        let base = self.prefixes[self.start];
        let prefix = self.prefixes[end];
        let bytes = HEADER + s.bytes + prefix.bytes - base.bytes
            + if with_change { self.change_bytes } else { 0 };
        let n = end - self.start + usize::from(with_change);
        if n > self.limits.outputs || bytes > self.limits.bytes {
            return None;
        }
        let fee = self.fee.minimum(bytes).ok()?;
        if fee > self.fee_left {
            return None;
        }
        let left = s
            .input
            .checked_sub(prefix.money.checked_sub(base.money)?)?
            .checked_sub(fee)?;
        Some((fee, left, bytes))
    }

    fn best(&self, s: Sum) -> Option<Score> {
        let mut best = None;
        for change in [false, true] {
            // Value and byte prefixes strictly increase. Find the largest affordable shape.
            let (mut lo, mut hi) = (self.start, self.end + 1);
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                let feasible = self
                    .proposal(s, mid, change)
                    .is_some_and(|(_, left, _)| !change || left > 0);
                if feasible {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            if lo == self.start {
                continue;
            }
            let (mut fee, mut residual, bytes) = self.proposal(s, lo, change)?;
            if !change {
                if residual > self.fee.max_no_change_excess {
                    continue;
                }
                fee = fee.checked_add(residual)?;
                residual = 0;
                if fee > self.fee_left {
                    continue;
                }
            }
            let score = Score {
                recipients: Reverse(lo - self.start),
                fee,
                work: s.work,
                bytes,
                inputs: s.count,
                change: residual,
            };
            if best.is_none_or(|current| score < current) {
                best = Some(score);
            }
        }
        best
    }
}

struct Search<'a> {
    slice: Slice<'a>,
    coins: &'a [Eligible<'a>],
    remaining: usize,
    best: Option<(Score, Vec<usize>)>,
}
impl Search<'_> {
    fn consider(&mut self, sum: Sum, indices: &[usize]) -> Result<()> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::SearchLimit)?;
        if let Some(score) = self.slice.best(sum)
            && self.best.as_ref().is_none_or(|(best, _)| score < *best)
        {
            self.best = Some((score, indices.to_vec()));
        }
        Ok(())
    }

    fn exact(&mut self, from: usize, sum: Sum, indices: &mut Vec<usize>) -> Result<()> {
        for i in from..self.coins.len() {
            if let Some(next) = sum.add(self.coins[i], self.slice.limits) {
                indices.push(i);
                self.consider(next, indices)?;
                self.exact(i + 1, next, indices)?;
                indices.pop();
            }
        }
        Ok(())
    }

    fn heuristic(&mut self) -> Result<()> {
        for i in 0..self.coins.len() {
            if let Some(s) = Sum::default().add(self.coins[i], self.slice.limits) {
                self.consider(s, &[i])?;
            }
        }
        let mut order: Vec<_> = (0..self.coins.len()).collect();
        for mode in 0..3 {
            order.sort_unstable_by_key(|&i| {
                let c = self.coins[i];
                let v = u128::from(c.coin.entry.output.value.as_base_units());
                let rank = match mode {
                    0 => v,
                    1 => (v << 20) / (1 + c.suite.pq_units()) as u128,
                    _ => (v << 20) / (INPUT + c.suite.unlocking_bytes()) as u128,
                };
                (Reverse(rank), i)
            });
            let mut s = Sum::default();
            let mut picked = Vec::new();
            for &i in &order {
                if let Some(next) = s.add(self.coins[i], self.slice.limits) {
                    s = next;
                    picked.push(i);
                    self.consider(s, &picked)?;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn plan(
    manifest: &Manifest,
    funding: &Funding,
    params: &NetworkParams,
    search: SearchLimits,
) -> Result<Batch> {
    manifest.check(params)?;
    funding.check(params)?;
    if search.exact_candidates > 16
        || search.max_evaluations == 0
        || search.max_evaluations > 20_000_000
    {
        return Err(Error::SearchLimit);
    }
    let h = funding.spend_height;
    Suite::from_recipient(&manifest.change)?.check(params, h, true)?;
    if !funding.owners.contains(&manifest.change) {
        return Err(Error::Ownership);
    }
    let envelope = Envelope {
        money: params.max_money.as_base_units(),
        bytes: params.max_transaction_bytes,
        work: params.max_post_quantum_inputs_at(h),
        inputs: params.max_transaction_inputs,
        outputs: params.max_transaction_outputs,
    };
    let mut prefixes = vec![Prefix::default()];
    for pay in &manifest.payments {
        Suite::from_recipient(&pay.output.recipient)?.check(params, h, true)?;
        let prev = *prefixes.last().unwrap();
        prefixes.push(Prefix {
            money: total(prev.money, pay.output.value.as_base_units(), envelope.money)?,
            bytes: prev
                .bytes
                .checked_add(OUTPUT + pay.output.recipient.len())
                .ok_or(Error::Resource("output bytes"))?,
        });
    }
    let mut eligible = Vec::new();
    let mut available = 0u64;
    for coin in &funding.coins {
        let suite = Suite::from_recipient(&coin.entry.output.recipient)?;
        if suite.check(params, h, false).is_err()
            || params
                .founder_migration
                .as_ref()
                .is_some_and(|rule| rule.outpoint == coin.point)
        {
            continue;
        }
        if coin.entry.is_coinbase
            && coin
                .entry
                .block_height
                .checked_add(params.coinbase_maturity)
                .is_none_or(|maturity| h < maturity)
        {
            continue;
        }
        available = total(
            available,
            coin.entry.output.value.as_base_units(),
            envelope.money,
        )?;
        eligible.push(Eligible { coin, suite });
    }
    if available < prefixes.last().unwrap().money {
        return Err(Error::Insufficient);
    }
    eligible.sort_unstable_by(|a, b| a.coin.point.cmp(&b.coin.point));
    let mut result = Batch {
        tip: funding.tip,
        height: h,
        network: manifest.network.clone(),
        magic: manifest.magic,
        transactions: Vec::new(),
        fees: 0,
        change: 0,
        search_evaluations: 0,
        used_heuristic: false,
    };
    let mut start = 0;
    let mut byte_total = 0usize;
    while start < manifest.payments.len() {
        if result.transactions.len() == super::MAX_COINS {
            return Err(Error::Resource("partition count"));
        }
        let end = manifest
            .payments
            .len()
            .min(start + manifest.recipient_limit);
        let slice = Slice {
            prefixes: &prefixes,
            start,
            end,
            change_bytes: OUTPUT + manifest.change.len(),
            fee: manifest.fee,
            fee_left: manifest
                .fee
                .max_total
                .checked_sub(result.fees)
                .ok_or(Error::Money("aggregate fee"))?,
            limits: envelope,
        };
        let mut solver = Search {
            slice,
            coins: &eligible,
            remaining: search.max_evaluations - result.search_evaluations,
            best: None,
        };
        let previous = solver.remaining;
        if eligible.len() <= search.exact_candidates {
            solver.exact(0, Sum::default(), &mut Vec::new())?;
        } else {
            result.used_heuristic = true;
            solver.heuristic()?;
        }
        result.search_evaluations += previous - solver.remaining;
        let (score, mut indices) = solver.best.ok_or(Error::Unfundable)?;
        indices.sort_unstable();
        let payment_range = start..start + score.recipients.0;
        let inputs = indices
            .iter()
            .map(|&i| TxInput {
                previous_output: Some(eligible[i].coin.point.clone()),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            })
            .collect();
        let mut outputs: Vec<_> = manifest.payments[payment_range.clone()]
            .iter()
            .map(|p| p.output.clone())
            .collect();
        if score.change != 0 {
            outputs.push(TxOutput {
                value: Amount::from_base_units(score.change),
                recipient: manifest.change.clone(),
            });
        }
        let previous: Vec<_> = indices
            .iter()
            .map(|&i| eligible[i].coin.entry.clone())
            .collect();

        let tx = Transaction {
            version: PROTOCOL_VERSION,
            inputs,
            outputs,
            lock_time: 0,
        };
        let funding_outputs: Vec<_> = previous.iter().map(|entry| entry.output.clone()).collect();
        let resources = estimate(&funding_outputs, &tx.outputs, params, h)?;
        let unlocking_lengths = funding_outputs
            .iter()
            .map(|output| Suite::from_recipient(&output.recipient).map(Suite::unlocking_bytes))
            .collect::<Result<Vec<_>>>()?;
        if tx.encoded_len_with_unlocking_lengths(|i, _| unlocking_lengths[i])
            != Some(resources.bytes)
        {
            return Err(Error::Resource("native signed transaction size"));
        }
        let verified_input = previous.iter().try_fold(0, |s, e| {
            total(s, e.output.value.as_base_units(), envelope.money)
        })?;
        let out = tx
            .total_output_value()
            .ok_or(Error::Money("outputs"))?
            .as_base_units();
        if verified_input.checked_sub(out) != Some(score.fee) || resources.bytes != score.bytes {
            return Err(Error::Money("settlement conservation"));
        }
        byte_total = byte_total
            .checked_add(resources.bytes)
            .filter(|n| *n <= MAX_BATCH_SIGNED_BYTES)
            .ok_or(Error::Resource("batch bytes"))?;
        result.fees = total(result.fees, score.fee, manifest.fee.max_total)?;
        result.change = total(result.change, score.change, envelope.money)?;
        start = payment_range.end;
        result.transactions.push(Prepared {
            transaction: tx,
            previous,
            payments: payment_range,
            fee: score.fee,
            change: score.change,
            resources,
        });
        for i in indices.into_iter().rev() {
            eligible.remove(i);
        }
    }
    Ok(result)
}
