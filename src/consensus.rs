use core::{cmp::Ordering, fmt};

use crate::{
    Amount, Block, EmissionSchedule, Hash256, NetworkParams,
    asert::{AsertAnchor, AsertParams, previous_mtp_next_target},
    block::merkle_root,
    params::MAINNET_LINEAR_DECAY_REFERENCE_SLOTS,
    utxo::TransactionError,
};

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct WorkScore([u64; 5]);

impl WorkScore {
    pub const ZERO: Self = Self([0; 5]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0]);

    pub const fn from_u128(value: u128) -> Self {
        Self([value as u64, (value >> 64) as u64, 0, 0, 0])
    }

    pub fn to_le_bytes(self) -> [u8; 40] {
        let mut bytes = [0_u8; 40];
        for (index, limb) in self.0.iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&limb.to_le_bytes());
        }
        bytes
    }

    pub fn from_le_bytes(bytes: [u8; 40]) -> Self {
        let mut limbs = [0_u64; 5];
        for (index, chunk) in bytes.chunks_exact(8).enumerate() {
            limbs[index] = u64::from_le_bytes(chunk.try_into().expect("fixed limb"));
        }
        Self(limbs)
    }

    pub const fn try_to_u128(self) -> Option<u128> {
        if self.0[2] == 0 && self.0[3] == 0 && self.0[4] == 0 {
            Some((self.0[1] as u128) << 64 | self.0[0] as u128)
        } else {
            None
        }
    }

    fn set_bit(&mut self, bit: usize) {
        debug_assert!(bit < 320);
        self.0[bit / 64] |= 1_u64 << (bit % 64);
    }

    pub(crate) fn checked_add(self, other: Self) -> Option<Self> {
        let mut limbs = [0_u64; 5];
        let mut carry = false;
        for (index, limb) in limbs.iter_mut().enumerate() {
            let (sum, first_overflow) = self.0[index].overflowing_add(other.0[index]);
            let (sum, second_overflow) = sum.overflowing_add(u64::from(carry));
            *limb = sum;
            carry = first_overflow || second_overflow;
        }
        if carry { None } else { Some(Self(limbs)) }
    }

    // This hook is compiled only for the isolated Kani harness feature. It
    // exposes the exact production addition path without changing normal
    // builds or WorkScore semantics.
    #[cfg(feature = "kani-harness")]
    pub fn kani_checked_add(self, other: Self) -> Option<Self> {
        self.checked_add(other)
    }

    pub(crate) fn checked_sub(self, other: Self) -> Option<Self> {
        let mut limbs = [0_u64; 5];
        let mut borrow = false;
        for (index, limb) in limbs.iter_mut().enumerate() {
            let (difference, first_underflow) = self.0[index].overflowing_sub(other.0[index]);
            let (difference, second_underflow) = difference.overflowing_sub(u64::from(borrow));
            *limb = difference;
            borrow = first_underflow || second_underflow;
        }
        (!borrow).then_some(Self(limbs))
    }

    fn div_rem_u32(&mut self, divisor: u32) -> u32 {
        let mut remainder = 0_u128;
        for index in (0..5).rev() {
            let current = (remainder << 64) | self.0[index] as u128;
            self.0[index] = (current / divisor as u128) as u64;
            remainder = current % divisor as u128;
        }
        remainder as u32
    }
}

impl fmt::Debug for WorkScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Ord for WorkScore {
    fn cmp(&self, other: &Self) -> Ordering {
        for index in (0..5).rev() {
            match self.0[index].cmp(&other.0[index]) {
                Ordering::Equal => {}
                ordering => return ordering,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for WorkScore {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for WorkScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::ZERO {
            return f.write_str("0");
        }
        let mut value = *self;
        let mut digits = Vec::new();
        while value != Self::ZERO {
            let digit = value.div_rem_u32(10);
            digits.push((b'0' + digit as u8) as char);
        }
        for digit in digits.iter().rev() {
            write!(f, "{digit}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsensusError {
    EmptyBlock,
    MissingCoinbase,
    MultipleCoinbase,
    AmountOverflow,
    ExcessiveCoinbase { allowed: Amount, actual: Amount },
    InvalidMerkleRoot,
    InvalidProofOfWork,
    UnexpectedTarget,
    InvalidAsertConfiguration,
    AsertAnchorUnavailable,
    AsertTargetCalculation,
    BlockTooLarge,
    InvalidHeight { expected: u64, actual: u64 },
    HeightOverflow,
    InvalidPreviousBlockHash,
    TimestampBeforeParent,
    TimestampNotGreaterThanMedian,
    TimestampTooFarAhead,
    GenesisMismatch,
    UtxoStateMismatch,
    Transaction(TransactionError),
}

impl fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBlock => f.write_str("block contains no transactions"),
            Self::MissingCoinbase => f.write_str("first transaction is not coinbase"),
            Self::MultipleCoinbase => f.write_str("block contains more than one coinbase"),
            Self::AmountOverflow => f.write_str("transaction output amount overflow"),
            Self::ExcessiveCoinbase { allowed, actual } => {
                write!(f, "coinbase creates {actual}, above allowed {allowed}")
            }
            Self::InvalidMerkleRoot => f.write_str("block Merkle root does not match transactions"),
            Self::InvalidProofOfWork => f.write_str("block hash does not satisfy target"),
            Self::UnexpectedTarget => f.write_str("block target does not match network rules"),
            Self::InvalidAsertConfiguration => {
                f.write_str("ASERT activation requires a nonzero height and half-life")
            }
            Self::AsertAnchorUnavailable => {
                f.write_str("ASERT anchor is unavailable from candidate history")
            }
            Self::AsertTargetCalculation => f.write_str("ASERT target calculation failed"),
            Self::BlockTooLarge => f.write_str("serialized block exceeds consensus size limit"),
            Self::InvalidHeight { expected, actual } => {
                write!(f, "invalid block height {actual}; expected {expected}")
            }
            Self::HeightOverflow => f.write_str("block height overflow"),
            Self::InvalidPreviousBlockHash => f.write_str("previous block hash does not match tip"),
            Self::TimestampBeforeParent => {
                f.write_str("block timestamp is earlier than its parent")
            }
            Self::TimestampNotGreaterThanMedian => {
                f.write_str("block timestamp is not greater than median recent chain time")
            }
            Self::TimestampTooFarAhead => {
                f.write_str("block timestamp is too far ahead of its parent")
            }
            Self::GenesisMismatch => f.write_str("genesis block does not match network genesis"),
            Self::UtxoStateMismatch => {
                f.write_str("stored UTXO state does not match deterministic reconstruction")
            }
            Self::Transaction(error) => write!(f, "transaction validation failed: {error}"),
        }
    }
}

impl std::error::Error for ConsensusError {}

impl From<TransactionError> for ConsensusError {
    fn from(error: TransactionError) -> Self {
        match error {
            TransactionError::ExcessiveCoinbase { allowed, actual } => {
                Self::ExcessiveCoinbase { allowed, actual }
            }
            other => Self::Transaction(other),
        }
    }
}

/// Authoritative consensus subsidy calculation used by mining and validation.
pub fn block_subsidy(params: &NetworkParams, height: u64) -> Amount {
    if height == 0 {
        return Amount::ZERO;
    }
    match params.emission_schedule {
        EmissionSchedule::FixedUntilCap => fixed_until_cap_subsidy(params, height),
        EmissionSchedule::FixedThenLinearDecay { activation_height } => match activation_height {
            Some(activation_height) if height >= activation_height => {
                linear_decay_subsidy(params, activation_height, height)
            }
            _ => fixed_until_cap_subsidy(params, height),
        },
        EmissionSchedule::Halving => {
            let halvings = height / params.halving_interval;
            if halvings >= 64 {
                Amount::ZERO
            } else {
                Amount::from_base_units(params.initial_subsidy.as_base_units() >> halvings)
            }
        }
    }
}

fn fixed_until_cap_subsidy(params: &NetworkParams, height: u64) -> Amount {
    let subsidy = params.initial_subsidy.as_base_units();
    if subsidy == 0 {
        return Amount::ZERO;
    }
    let mineable = match params.max_money.checked_sub(params.genesis_allocation) {
        Some(value) => value.as_base_units(),
        None => return Amount::ZERO,
    };
    let full_blocks = mineable / subsidy;
    let final_partial = mineable % subsidy;
    if height <= full_blocks {
        params.initial_subsidy
    } else if height == full_blocks.saturating_add(1) && final_partial > 0 {
        Amount::from_base_units(final_partial)
    } else {
        Amount::ZERO
    }
}

fn linear_decay_subsidy(params: &NetworkParams, activation_height: u64, height: u64) -> Amount {
    let Some(slot) = height
        .checked_sub(activation_height)
        .and_then(|offset| offset.checked_add(1))
    else {
        return Amount::ZERO;
    };
    let Some(schedule_slots) = linear_decay_remaining_slots(activation_height) else {
        return Amount::ZERO;
    };
    if slot > schedule_slots || schedule_slots <= 1 {
        return Amount::ZERO;
    }
    let Some(current) =
        linear_decay_cumulative_authorized(params.initial_subsidy, slot, schedule_slots)
    else {
        return Amount::ZERO;
    };
    let Some(previous) = linear_decay_cumulative_authorized(
        params.initial_subsidy,
        slot.saturating_sub(1),
        schedule_slots,
    ) else {
        return Amount::ZERO;
    };
    current.checked_sub(previous).unwrap_or(Amount::ZERO)
}

fn linear_decay_remaining_slots(activation_height: u64) -> Option<u64> {
    let historical_slots = activation_height.checked_sub(1)?;
    MAINNET_LINEAR_DECAY_REFERENCE_SLOTS.checked_sub(historical_slots.checked_mul(2)?)
}

fn linear_decay_cumulative_authorized(
    reward: Amount,
    slot: u64,
    schedule_slots: u64,
) -> Option<Amount> {
    if slot == 0 {
        return Some(Amount::ZERO);
    }
    if slot > schedule_slots || schedule_slots <= 1 {
        return None;
    }
    let reward = u128::from(reward.as_base_units());
    let slot = u128::from(slot);
    let schedule_slots = u128::from(schedule_slots);
    let descending = schedule_slots
        .checked_mul(2)?
        .checked_sub(slot)?
        .checked_sub(1)?;
    let numerator = reward.checked_mul(slot)?.checked_mul(descending)?;
    let denominator = schedule_slots.checked_sub(1)?.checked_mul(2)?;
    let value = numerator / denominator;
    u64::try_from(value).ok().map(Amount::from_base_units)
}

pub fn nonzero_subsidy_eras(params: &NetworkParams) -> u64 {
    if matches!(
        params.emission_schedule,
        EmissionSchedule::FixedUntilCap | EmissionSchedule::FixedThenLinearDecay { .. }
    ) {
        return 1;
    }
    let mut eras = 0_u64;
    while eras < 64 && (params.initial_subsidy.as_base_units() >> eras) > 0 {
        eras += 1;
    }
    eras
}

pub fn theoretical_lifetime_issuance(params: &NetworkParams) -> Option<Amount> {
    if matches!(
        params.emission_schedule,
        EmissionSchedule::FixedUntilCap | EmissionSchedule::FixedThenLinearDecay { .. }
    ) {
        return Some(params.max_money);
    }
    if params.halving_interval == 0 {
        return None;
    }
    let mut total = 0_u64;
    for era in 0..nonzero_subsidy_eras(params) {
        let subsidy = params.initial_subsidy.as_base_units() >> era;
        let blocks = if era == 0 {
            params.halving_interval.checked_sub(1)?
        } else {
            params.halving_interval
        };
        total = total.checked_add(subsidy.checked_mul(blocks)?)?;
    }
    Some(Amount::from_base_units(total))
}

pub fn theoretical_unissued_below_cap(params: &NetworkParams) -> Option<Amount> {
    params
        .max_money
        .checked_sub(theoretical_lifetime_issuance(params)?)
}

pub fn next_work_required(previous_blocks: &[Block], params: &NetworkParams) -> Hash256 {
    try_next_work_required(previous_blocks, params)
        .expect("ASERT configuration and candidate history must be valid")
}

pub fn try_next_work_required(
    previous_blocks: &[Block],
    params: &NetworkParams,
) -> Result<Hash256, ConsensusError> {
    try_next_work_required_view(&HistoryView::one(previous_blocks), params)
}

/// Validates against an unchanged active prefix plus a small candidate suffix
/// without materializing a Genesis-to-tip block vector.
pub fn validate_successor_with_history_parts(
    block: &Block,
    prefix: &[Block],
    suffix: &[Block],
    params: &NetworkParams,
) -> Result<(), ConsensusError> {
    validate_successor_with_history_view(block, &HistoryView::two(prefix, suffix), params)
}

struct HistoryView<'a> {
    prefix: &'a [Block],
    suffix: &'a [Block],
}

impl<'a> HistoryView<'a> {
    fn one(prefix: &'a [Block]) -> Self {
        Self {
            prefix,
            suffix: &[],
        }
    }
    fn two(prefix: &'a [Block], suffix: &'a [Block]) -> Self {
        Self { prefix, suffix }
    }
    fn through(&self, end: usize) -> Self {
        let prefix_end = end.min(self.prefix.len());
        Self {
            prefix: &self.prefix[..prefix_end],
            suffix: &self.suffix[..end - prefix_end],
        }
    }
    fn len(&self) -> usize {
        self.prefix.len() + self.suffix.len()
    }
    fn get(&self, index: usize) -> Option<&Block> {
        self.prefix
            .get(index)
            .or_else(|| self.suffix.get(index.checked_sub(self.prefix.len())?))
    }
    fn effective_mtp(&self, end: usize, params: &NetworkParams) -> Result<u64, ConsensusError> {
        let count = params.median_time_past_blocks.max(1).min(end);
        let next_height = self
            .get(end - 1)
            .ok_or(ConsensusError::AsertAnchorUnavailable)?
            .header
            .height
            .checked_add(1)
            .ok_or(ConsensusError::HeightOverflow)?;
        let plan = params
            .asert_recovery
            .filter(|p| next_height >= p.activation_height);
        let mut times = Vec::with_capacity(count);
        for i in end - count..end {
            let header = &self
                .get(i)
                .ok_or(ConsensusError::AsertAnchorUnavailable)?
                .header;
            times.push(match plan {
                Some(p) => p
                    .effective_timestamp(header.height, header.timestamp)
                    .ok_or(ConsensusError::AsertTargetCalculation)?,
                None => header.timestamp,
            });
        }
        times.sort_unstable();
        Ok(times[times.len() / 2])
    }
    fn median_time_past(&self, end: usize, count: usize) -> u64 {
        let count = count.max(1).min(end);
        let mut timestamps = (end - count..end)
            .filter_map(|index| self.get(index).map(|block| block.header.timestamp))
            .collect::<Vec<_>>();
        timestamps.sort_unstable();
        timestamps[timestamps.len() / 2]
    }
}

/// The bounded header facts that determine one expected target.
///
/// [`try_next_work_required`] reads only these facts from history: the parent's
/// height, target and median-time-past, the median-time-past at the start of the
/// legacy adjustment window, and (under ASERT) the fixed activation anchor's
/// target and median-time-past. A caller that already holds those headers can
/// therefore reproduce the exact production target without materializing a
/// Genesis-to-tip block vector.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WorkRequiredFacts {
    pub parent_height: u64,
    pub parent_target: Hash256,
    pub parent_median_time_past: u64,
    pub legacy_start_median_time_past: Option<u64>,
    pub asert_anchor: Option<AsertAnchorFacts>,
    pub history_recovery: Option<crate::history_recovery::HistoryRecoveryFacts>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AsertAnchorFacts {
    pub height: u64,
    pub target: Hash256,
    pub median_time_past: u64,
}

/// Computes the expected next target from header facts alone.
///
/// This is the single implementation of the target rule. The full-history
/// wrapper below only extracts the same facts from a block slice, so a
/// header-only caller cannot diverge from [`try_next_work_required`].
pub(crate) fn try_next_work_required_from_facts(
    facts: WorkRequiredFacts,
    params: &NetworkParams,
) -> Result<Hash256, ConsensusError> {
    let next_height = facts
        .parent_height
        .checked_add(1)
        .ok_or(ConsensusError::HeightOverflow)?;
    let activation = match (params.asert_activation_height, params.asert_half_life_secs) {
        (None, None) => None,
        (Some(height), Some(half_life_secs)) if height > 0 && half_life_secs > 0 => {
            Some((height, half_life_secs))
        }
        _ => return Err(ConsensusError::InvalidAsertConfiguration),
    };
    if params
        .asert_recovery
        .is_some_and(|p| activation.is_none_or(|(a, _)| p.activation_height <= a))
    {
        return Err(ConsensusError::InvalidAsertConfiguration);
    }
    if let Some(plan) = params.asert_history_recovery {
        if !plan.valid(params.asert_activation_height, params.asert_recovery.map(|p| p.activation_height), params.median_time_past_blocks)
            || activation.is_none() {
            return Err(ConsensusError::InvalidAsertConfiguration);
        }
        if facts.parent_height >= plan.activation_height {
            let era = facts.history_recovery.ok_or(ConsensusError::AsertAnchorUnavailable)?;
            return plan.next_target(facts.parent_height, era.anchor_target, era.median_relative_secs,
                params.pow_limit, activation.expect("validated above").1,
                params.target_block_interval_secs, params.median_time_past_blocks)
                .map_err(|_| ConsensusError::AsertTargetCalculation);
        }
    }
    let Some((activation_height, half_life_secs)) = activation else {
        return Ok(legacy_next_work_required_from_facts(facts, params));
    };
    if next_height < activation_height {
        return Ok(legacy_next_work_required_from_facts(facts, params));
    }
    let anchor_height = match params.asert_recovery {
        Some(plan) => {
            if plan.activation_height <= activation_height {
                return Err(ConsensusError::InvalidAsertConfiguration);
            }
            if next_height >= plan.activation_height {
                plan.activation_height - 1
            } else {
                activation_height - 1
            }
        }
        None => activation_height - 1,
    };
    let anchor = facts
        .asert_anchor
        .ok_or(ConsensusError::AsertAnchorUnavailable)?;
    if anchor.height != anchor_height {
        return Err(ConsensusError::AsertAnchorUnavailable);
    }
    previous_mtp_next_target(
        AsertParams {
            anchor: AsertAnchor {
                height: anchor_height,
                median_time_past: anchor.median_time_past,
                target: anchor.target,
            },
            pow_limit: params.pow_limit,
            half_life_secs,
            target_spacing_secs: params.target_block_interval_secs,
        },
        facts.parent_height,
        facts.parent_median_time_past,
    )
    .map_err(|_| ConsensusError::AsertTargetCalculation)
}

/// The same median-time-past calculation used by successor validation.
pub(crate) fn median_time_past_for_next_block(
    previous_blocks: &[Block],
    params: &NetworkParams,
) -> u64 {
    HistoryView::one(previous_blocks)
        .median_time_past(previous_blocks.len(), params.median_time_past_blocks)
}

fn legacy_next_work_required_from_facts(
    facts: WorkRequiredFacts,
    params: &NetworkParams,
) -> Hash256 {
    let window = params.difficulty_adjustment_window;
    let history_len = u128::from(facts.parent_height) + 1;
    if window == 0 || history_len <= u128::from(window) {
        return params.pow_limit;
    }
    // Every caller that reaches this branch supplied the window-start median.
    // A missing fact is an internal construction error, never peer input.
    let start_mtp = facts
        .legacy_start_median_time_past
        .expect("legacy work facts require the window-start median-time-past");
    let actual_timespan = facts.parent_median_time_past.saturating_sub(start_mtp);
    let target_timespan = window
        .saturating_mul(params.target_block_interval_secs)
        .max(1);
    let factor = params.max_difficulty_adjustment_factor.max(1);
    let min_timespan = (target_timespan / factor).max(1);
    let max_timespan = target_timespan.saturating_mul(factor);
    let adjusted_timespan = actual_timespan.clamp(min_timespan, max_timespan);
    scale_target(
        facts.parent_target,
        adjusted_timespan,
        target_timespan,
        params.pow_limit,
    )
}

fn try_next_work_required_view(
    previous_blocks: &HistoryView<'_>,
    params: &NetworkParams,
) -> Result<Hash256, ConsensusError> {
    let history_len = previous_blocks.len();
    let parent = previous_blocks
        .get(history_len.saturating_sub(1))
        .ok_or(ConsensusError::AsertAnchorUnavailable)?;
    if let Some(plan) = params.asert_history_recovery.filter(|p| parent.header.height >= p.activation_height) {
        let first = previous_blocks.get(usize::try_from(plan.activation_height).map_err(|_| ConsensusError::AsertAnchorUnavailable)?)
            .filter(|b| b.header.height == plan.activation_height)
            .ok_or(ConsensusError::AsertAnchorUnavailable)?;
        let count = params.median_time_past_blocks.max(1).min(history_len);
        let mut relative = Vec::with_capacity(count);
        for i in history_len - count..history_len {
            let header = &previous_blocks.get(i).ok_or(ConsensusError::AsertAnchorUnavailable)?.header;
            relative.push(plan.relative_timestamp(header.height, header.timestamp, first.header.timestamp, params.target_block_interval_secs));
        }
        relative.sort_unstable();
        return try_next_work_required_from_facts(WorkRequiredFacts {
            parent_height: parent.header.height,
            parent_target: parent.header.target,
            parent_median_time_past: 0,
            legacy_start_median_time_past: None,
            asert_anchor: None,
            history_recovery: Some(crate::history_recovery::HistoryRecoveryFacts {
                anchor_target: first.header.target,
                median_relative_secs: relative[count / 2],
            }),
        }, params);
    }
    let parent_median_time_past = previous_blocks.effective_mtp(history_len, params)?;
    let next_height = parent
        .header
        .height
        .checked_add(1)
        .ok_or(ConsensusError::HeightOverflow)?;
    let activation = match (params.asert_activation_height, params.asert_half_life_secs) {
        (None, None) => None,
        (Some(height), Some(half_life_secs)) if height > 0 && half_life_secs > 0 => Some(height),
        _ => return Err(ConsensusError::InvalidAsertConfiguration),
    };
    let window = params.difficulty_adjustment_window as usize;
    let legacy_start_median_time_past = if window != 0 && history_len > window {
        let start_index = history_len - 1 - window;
        Some(previous_blocks.median_time_past(start_index + 1, params.median_time_past_blocks))
    } else {
        None
    };
    let recovery = params
        .asert_recovery
        .filter(|p| next_height >= p.activation_height);
    if let Some(plan) = params.asert_recovery {
        if activation.is_none_or(|a| plan.activation_height <= a) {
            return Err(ConsensusError::InvalidAsertConfiguration);
        }
    }
    let asert_anchor = match activation {
        Some(activation_height) if next_height >= activation_height => {
            let anchor_height = recovery.map_or(activation_height, |p| p.activation_height) - 1;
            let anchor_index = (0..history_len)
                .find(|index| {
                    previous_blocks
                        .get(*index)
                        .is_some_and(|block| block.header.height == anchor_height)
                })
                .ok_or(ConsensusError::AsertAnchorUnavailable)?;
            let anchor = previous_blocks
                .get(anchor_index)
                .ok_or(ConsensusError::AsertAnchorUnavailable)?;
            let (target, median_time_past) = if let Some(plan) = recovery {
                let mut old = params.clone();
                old.asert_recovery = None;
                let target =
                    try_next_work_required_view(&previous_blocks.through(anchor_index + 1), &old)?;
                let mtp = previous_blocks
                    .median_time_past(anchor_index + 1, params.median_time_past_blocks);
                (
                    target,
                    plan.anchor(mtp, target)
                        .ok_or(ConsensusError::AsertTargetCalculation)?
                        .median_time_past,
                )
            } else {
                (
                    anchor.header.target,
                    previous_blocks
                        .median_time_past(anchor_index + 1, params.median_time_past_blocks),
                )
            };
            Some(AsertAnchorFacts {
                height: anchor_height,
                target,
                median_time_past,
            })
        }
        _ => None,
    };
    try_next_work_required_from_facts(
        WorkRequiredFacts {
            parent_height: parent.header.height,
            parent_target: parent.header.target,
            parent_median_time_past,
            legacy_start_median_time_past,
            asert_anchor,
            history_recovery: None,
        },
        params,
    )
}

pub fn validate_block_structure(
    block: &Block,
    params: &NetworkParams,
) -> Result<(), ConsensusError> {
    if crate::network::objects::encoded_block_len_checked(block)
        .is_none_or(|len| len > params.max_block_bytes)
    {
        return Err(ConsensusError::BlockTooLarge);
    }
    if block.transactions.len() > params.max_block_transactions {
        return Err(ConsensusError::BlockTooLarge);
    }
    if block.transactions.is_empty() {
        return Err(ConsensusError::EmptyBlock);
    }
    if !block.transactions[0].is_coinbase() {
        return Err(ConsensusError::MissingCoinbase);
    }
    if block.transactions[1..].iter().any(|tx| tx.is_coinbase()) {
        return Err(ConsensusError::MultipleCoinbase);
    }
    if merkle_root(&block.transactions) != block.header.merkle_root {
        return Err(ConsensusError::InvalidMerkleRoot);
    }
    if !block.header.satisfies_pow() {
        return Err(ConsensusError::InvalidProofOfWork);
    }

    Ok(())
}

pub fn validate_successor(
    block: &Block,
    previous: &Block,
    params: &NetworkParams,
) -> Result<(), ConsensusError> {
    validate_successor_with_history(block, std::slice::from_ref(previous), params)
}

pub fn validate_successor_with_history(
    block: &Block,
    previous_blocks: &[Block],
    params: &NetworkParams,
) -> Result<(), ConsensusError> {
    validate_successor_with_history_view(block, &HistoryView::one(previous_blocks), params)
}

fn validate_successor_with_history_view(
    block: &Block,
    previous_blocks: &HistoryView<'_>,
    params: &NetworkParams,
) -> Result<(), ConsensusError> {
    let previous = previous_blocks
        .get(previous_blocks.len().saturating_sub(1))
        .ok_or(ConsensusError::InvalidPreviousBlockHash)?;
    let expected_height = previous
        .header
        .height
        .checked_add(1)
        .ok_or(ConsensusError::HeightOverflow)?;
    if block.header.height != expected_height {
        return Err(ConsensusError::InvalidHeight {
            expected: expected_height,
            actual: block.header.height,
        });
    }
    if block.header.previous_block_hash != previous.hash() {
        return Err(ConsensusError::InvalidPreviousBlockHash);
    }
    if block.header.target != try_next_work_required_view(previous_blocks, params)? {
        return Err(ConsensusError::UnexpectedTarget);
    }
    validate_successor_timestamp(
        block.header.height,
        block.header.timestamp,
        previous.header.timestamp,
        previous_blocks.median_time_past(previous_blocks.len(), params.median_time_past_blocks),
        params,
    )?;
    validate_block_structure(block, params)
}

/// Shared full/header/mining transition timestamp floor. Stored headers remain unchanged.
pub(crate) fn minimum_successor_timestamp(
    height: u64,
    parent_timestamp: u64,
    raw_mtp: u64,
    params: &NetworkParams,
) -> Result<u64, ConsensusError> {
    let parent = match params
        .asert_recovery
        .filter(|p| height == p.activation_height)
    {
        Some(plan) => plan
            .effective_timestamp(height - 1, parent_timestamp)
            .ok_or(ConsensusError::AsertTargetCalculation)?
            .max(parent_timestamp),
        None => parent_timestamp,
    };
    Ok(parent.max(
        raw_mtp
            .checked_add(1)
            .ok_or(ConsensusError::AsertTargetCalculation)?,
    ))
}

pub(crate) fn validate_successor_timestamp(
    height: u64,
    timestamp: u64,
    parent_timestamp: u64,
    raw_mtp: u64,
    params: &NetworkParams,
) -> Result<(), ConsensusError> {
    let parent = match params
        .asert_recovery
        .filter(|p| height == p.activation_height)
    {
        Some(plan) => plan
            .effective_timestamp(height - 1, parent_timestamp)
            .ok_or(ConsensusError::AsertTargetCalculation)?
            .max(parent_timestamp),
        None => parent_timestamp,
    };
    if timestamp < parent {
        return Err(ConsensusError::TimestampBeforeParent);
    }
    if timestamp <= raw_mtp {
        return Err(ConsensusError::TimestampNotGreaterThanMedian);
    }
    Ok(())
}

pub fn validate_contextual_block_time(
    block: &Block,
    params: &NetworkParams,
    validation_now: u64,
) -> Result<(), ConsensusError> {
    let max_timestamp = validation_now.saturating_add(params.max_future_time_drift_secs);
    if block.header.timestamp > max_timestamp {
        return Err(ConsensusError::TimestampTooFarAhead);
    }
    Ok(())
}

pub fn validate_successor_contextual(
    block: &Block,
    previous_blocks: &[Block],
    params: &NetworkParams,
    validation_now: u64,
) -> Result<(), ConsensusError> {
    validate_successor_with_history(block, previous_blocks, params)?;
    validate_contextual_block_time(block, params, validation_now)
}

pub fn chain_work_score(blocks: &[Block]) -> WorkScore {
    blocks
        .iter()
        .map(|block| target_work(block.header.target))
        .fold(WorkScore::ZERO, |sum, work| {
            sum.checked_add(work)
                .expect("u320 work score cannot overflow for an in-memory block vector")
        })
}

pub fn has_more_work(candidate: &[Block], current: &[Block]) -> bool {
    chain_work_score(candidate) > chain_work_score(current)
}

fn scale_target(target: Hash256, multiplier: u64, divisor: u64, pow_limit: Hash256) -> Hash256 {
    if divisor == 0 {
        return pow_limit;
    }
    let mut limbs = u256_from_hash(target);
    let remainder = div_u64(&mut limbs, divisor);
    let overflow = mul_u64(&mut limbs, multiplier);
    if overflow {
        return pow_limit;
    }
    let remainder_contribution = ((remainder as u128) * (multiplier as u128)) / (divisor as u128);
    if add_u64(&mut limbs, remainder_contribution as u64) {
        return pow_limit;
    }
    if is_zero(&limbs) {
        limbs[0] = 1;
    }
    let scaled = hash_from_u256(limbs);
    scaled.min(pow_limit)
}

pub fn target_work_score(target: Hash256) -> WorkScore {
    if target.as_bytes() == &[0xff; 32] {
        return WorkScore::ONE;
    }
    let mut denominator = u256_from_hash(target);
    if add_one(&mut denominator) {
        return WorkScore::ONE;
    }
    let mut remainder = [0_u64; 4];
    let mut quotient = WorkScore::ZERO;
    for bit in (0..=256).rev() {
        shl1(&mut remainder);
        if bit == 256 {
            remainder[0] |= 1;
        }
        if ge(&remainder, &denominator) {
            sub_assign(&mut remainder, &denominator);
            quotient.set_bit(bit);
        }
    }
    quotient.max(WorkScore::ONE)
}

fn target_work(target: Hash256) -> WorkScore {
    target_work_score(target)
}

fn u256_from_hash(hash: Hash256) -> [u64; 4] {
    let bytes = hash.as_bytes();
    [
        u64::from_be_bytes(bytes[24..32].try_into().expect("limb")),
        u64::from_be_bytes(bytes[16..24].try_into().expect("limb")),
        u64::from_be_bytes(bytes[8..16].try_into().expect("limb")),
        u64::from_be_bytes(bytes[0..8].try_into().expect("limb")),
    ]
}

fn hash_from_u256(limbs: [u64; 4]) -> Hash256 {
    let mut bytes = [0_u8; 32];
    bytes[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    bytes[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    bytes[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    bytes[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    Hash256::from_bytes(bytes)
}

fn add_one(value: &mut [u64; 4]) -> bool {
    for limb in value.iter_mut() {
        let (next, overflow) = limb.overflowing_add(1);
        *limb = next;
        if !overflow {
            return false;
        }
    }
    true
}

fn shl1(value: &mut [u64; 4]) {
    let mut carry = 0_u64;
    for limb in value.iter_mut() {
        let next_carry = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next_carry;
    }
}

fn ge(left: &[u64; 4], right: &[u64; 4]) -> bool {
    for index in (0..4).rev() {
        if left[index] != right[index] {
            return left[index] > right[index];
        }
    }
    true
}

fn sub_assign(left: &mut [u64; 4], right: &[u64; 4]) {
    let mut borrow = false;
    for index in 0..4 {
        let (next, first_borrow) = left[index].overflowing_sub(right[index]);
        let (next, second_borrow) = next.overflowing_sub(u64::from(borrow));
        left[index] = next;
        borrow = first_borrow || second_borrow;
    }
}

fn mul_u64(value: &mut [u64; 4], multiplier: u64) -> bool {
    let mut carry = 0_u128;
    for limb in value.iter_mut() {
        let product = (*limb as u128)
            .saturating_mul(multiplier as u128)
            .saturating_add(carry);
        *limb = product as u64;
        carry = product >> 64;
    }
    carry != 0
}

fn div_u64(value: &mut [u64; 4], divisor: u64) -> u64 {
    let mut remainder = 0_u128;
    for index in (0..4).rev() {
        let current = (remainder << 64) | value[index] as u128;
        value[index] = (current / divisor as u128) as u64;
        remainder = current % divisor as u128;
    }
    remainder as u64
}

fn add_u64(value: &mut [u64; 4], addend: u64) -> bool {
    let (next, mut carry) = value[0].overflowing_add(addend);
    value[0] = next;
    for limb in value.iter_mut().skip(1) {
        if !carry {
            return false;
        }
        let (next, overflow) = limb.overflowing_add(1);
        *limb = next;
        carry = overflow;
    }
    carry
}

fn is_zero(value: &[u64; 4]) -> bool {
    value.iter().all(|limb| *limb == 0)
}

pub fn validate_genesis_identity(
    actual: &Block,
    expected_hash: Hash256,
) -> Result<(), ConsensusError> {
    if actual.hash() != expected_hash {
        return Err(ConsensusError::GenesisMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{MAINNET_BLOCK_SUBSIDY_BASE_UNITS, MAINNET_MINEABLE_SUPPLY_BASE_UNITS};

    #[test]
    fn subsidy_halves_on_schedule() {
        let params = NetworkParams::devnet();
        assert_eq!(block_subsidy(&params, 1), params.initial_subsidy);
        assert_eq!(
            block_subsidy(&params, 209_999),
            Amount::from_base_units(50 * params.base_units_per_gen)
        );
        assert_eq!(
            block_subsidy(&params, 210_000),
            Amount::from_base_units(25 * params.base_units_per_gen)
        );
        assert_eq!(
            block_subsidy(&params, 420_000),
            Amount::from_base_units(1_250_000_000)
        );
        assert_eq!(
            block_subsidy(&params, 630_000),
            Amount::from_base_units(625_000_000)
        );
    }

    #[test]
    fn theoretical_issuance_is_exact_and_below_cap() {
        let params = NetworkParams::devnet();
        assert_eq!(nonzero_subsidy_eras(&params), 33);
        assert_eq!(
            block_subsidy(&params, params.halving_interval * 33),
            Amount::ZERO
        );
        let issued = theoretical_lifetime_issuance(&params).unwrap();
        assert_eq!(issued.as_base_units(), 2_099_994_997_690_000);
        assert!(issued <= params.max_money);
        assert_eq!(
            theoretical_unissued_below_cap(&params)
                .unwrap()
                .as_base_units(),
            97_900_005_002_310_000
        );
    }

    #[test]
    fn legacy_fixed_subsidy_reaches_exact_cap() {
        let mut params = NetworkParams::mainnet_candidate();
        params.emission_schedule = EmissionSchedule::FixedUntilCap;
        assert_eq!(params.emission_schedule, EmissionSchedule::FixedUntilCap);
        assert_eq!(block_subsidy(&params, 1), params.initial_subsidy);
        assert_eq!(block_subsidy(&params, 1_759_999), params.initial_subsidy);
        assert_eq!(block_subsidy(&params, 1_760_000), params.initial_subsidy);
        assert_eq!(block_subsidy(&params, 1_760_001), Amount::ZERO);
        assert_eq!(
            theoretical_lifetime_issuance(&params),
            Some(params.max_money)
        );
        assert_eq!(theoretical_unissued_below_cap(&params), Some(Amount::ZERO));
    }

    fn linear_decay_params(activation_height: u64) -> NetworkParams {
        let mut params = NetworkParams::mainnet_candidate();
        params.emission_schedule = EmissionSchedule::FixedThenLinearDecay {
            activation_height: Some(activation_height),
        };
        params
    }

    #[test]
    fn linear_decay_schedule_matches_endpoint_arithmetic() {
        let activation_height = 10;
        let params = linear_decay_params(activation_height);
        let historical_slots = activation_height - 1;
        let schedule_slots = MAINNET_LINEAR_DECAY_REFERENCE_SLOTS - 2 * historical_slots;
        let first_zero_height = activation_height + schedule_slots - 1;
        let final_positive_height = first_zero_height - 1;
        let early_decay_height = activation_height + 2;
        let midpoint_height = activation_height + (schedule_slots / 2) - 1;

        assert_eq!(
            block_subsidy(&params, activation_height - 1),
            params.initial_subsidy
        );
        assert_eq!(
            block_subsidy(&params, activation_height),
            params.initial_subsidy
        );
        assert!(block_subsidy(&params, activation_height + 1) <= params.initial_subsidy);
        assert!(block_subsidy(&params, early_decay_height) > Amount::ZERO);
        assert!(block_subsidy(&params, early_decay_height) < params.initial_subsidy);
        assert!(block_subsidy(&params, midpoint_height) > Amount::ZERO);

        for numerator in [1_u64, 2, 3] {
            let slot = schedule_slots * numerator / 4;
            let height = activation_height + slot - 1;
            assert!(block_subsidy(&params, height) > Amount::ZERO);
        }

        assert!(block_subsidy(&params, final_positive_height) > Amount::ZERO);
        assert_eq!(block_subsidy(&params, first_zero_height), Amount::ZERO);
        assert_eq!(block_subsidy(&params, first_zero_height + 1), Amount::ZERO);
        assert_eq!(block_subsidy(&params, first_zero_height + 10), Amount::ZERO);

        let historical = MAINNET_BLOCK_SUBSIDY_BASE_UNITS * historical_slots;
        let remaining = MAINNET_MINEABLE_SUPPLY_BASE_UNITS - historical;
        assert_eq!(
            linear_decay_cumulative_authorized(
                params.initial_subsidy,
                schedule_slots,
                schedule_slots
            )
            .unwrap()
            .as_base_units(),
            remaining
        );
        assert_eq!(
            params.genesis_allocation.as_base_units() + historical + remaining,
            params.max_money.as_base_units()
        );
        assert_eq!(params.max_money.as_base_units(), 100_000_000_000_000_000);
    }

    #[test]
    fn linear_decay_schedule_is_monotonic_and_sums_exactly() {
        let activation_height = 10;
        let params = linear_decay_params(activation_height);
        let historical_slots = activation_height - 1;
        let schedule_slots = MAINNET_LINEAR_DECAY_REFERENCE_SLOTS - 2 * historical_slots;
        let remaining = MAINNET_MINEABLE_SUPPLY_BASE_UNITS
            - MAINNET_BLOCK_SUBSIDY_BASE_UNITS * historical_slots;
        let mut previous = params.initial_subsidy;
        let mut sum = 0_u64;

        for slot in 1..=schedule_slots {
            let height = activation_height + slot - 1;
            let subsidy = block_subsidy(&params, height);
            assert!(subsidy <= previous);
            sum = sum.checked_add(subsidy.as_base_units()).unwrap();
            previous = subsidy;
        }

        assert_eq!(sum, remaining);
    }

    #[test]
    fn linear_decay_boundary_inputs_fail_closed() {
        let mut params = linear_decay_params(0);
        assert_eq!(block_subsidy(&params, 1), Amount::ZERO);

        params.emission_schedule = EmissionSchedule::FixedThenLinearDecay {
            activation_height: Some(1_760_001),
        };
        assert_eq!(block_subsidy(&params, 1_760_000), params.initial_subsidy);
        assert_eq!(block_subsidy(&params, 1_760_001), Amount::ZERO);
        assert_eq!(block_subsidy(&params, u64::MAX), Amount::ZERO);
    }

    #[test]
    fn chainwork_preserves_order_above_u128_saturation() {
        let max_work_target = Hash256::ZERO;
        let one = vec![Block::new(
            0,
            Hash256::ZERO,
            0,
            max_work_target,
            vec![crate::Transaction::coinbase(
                0,
                Amount::ZERO,
                vec![1; 20],
                b"work",
            )],
        )];
        let mut two = one.clone();
        two.push(Block::new(
            1,
            one[0].hash(),
            1,
            max_work_target,
            vec![crate::Transaction::coinbase(
                1,
                Amount::ZERO,
                vec![1; 20],
                b"work",
            )],
        ));

        assert!(chain_work_score(&one).try_to_u128().is_none());
        assert!(chain_work_score(&two) > chain_work_score(&one));
        assert!(has_more_work(&two, &one));
    }

    #[test]
    fn target_work_vectors_cover_zero_minimum_and_maximum_targets() {
        let zero_target = target_work(Hash256::ZERO);
        let one_target = target_work(Hash256::from_bytes({
            let mut bytes = [0_u8; 32];
            bytes[31] = 1;
            bytes
        }));
        let max_target = target_work(Hash256::from_bytes([0xff; 32]));

        assert!(zero_target.try_to_u128().is_none());
        assert!(one_target.try_to_u128().is_none());
        assert!(zero_target > one_target);
        assert_eq!(max_target, WorkScore::ONE);
    }

    #[test]
    fn workscore_order_compares_high_limbs() {
        let max_work = chain_work_score(&[Block::new(
            0,
            Hash256::ZERO,
            0,
            Hash256::ZERO,
            vec![crate::Transaction::coinbase(
                0,
                Amount::ZERO,
                vec![1; 20],
                b"high-limb",
            )],
        )]);
        let half_work_twice = chain_work_score(&[
            Block::new(
                0,
                Hash256::ZERO,
                0,
                Hash256::from_bytes({
                    let mut bytes = [0_u8; 32];
                    bytes[31] = 1;
                    bytes
                }),
                vec![crate::Transaction::coinbase(
                    0,
                    Amount::ZERO,
                    vec![1; 20],
                    b"high-limb",
                )],
            ),
            Block::new(
                1,
                Hash256::ZERO,
                1,
                Hash256::from_bytes({
                    let mut bytes = [0_u8; 32];
                    bytes[31] = 1;
                    bytes
                }),
                vec![crate::Transaction::coinbase(
                    1,
                    Amount::ZERO,
                    vec![1; 20],
                    b"high-limb",
                )],
            ),
        ]);
        let slightly_more_than_half_work_twice = chain_work_score(&[
            Block::new(
                0,
                Hash256::ZERO,
                0,
                Hash256::ZERO,
                vec![crate::Transaction::coinbase(
                    0,
                    Amount::ZERO,
                    vec![1; 20],
                    b"high-limb",
                )],
            ),
            Block::new(
                1,
                Hash256::ZERO,
                1,
                Hash256::from_bytes({
                    let mut bytes = [0_u8; 32];
                    bytes[31] = 1;
                    bytes
                }),
                vec![crate::Transaction::coinbase(
                    1,
                    Amount::ZERO,
                    vec![1; 20],
                    b"high-limb",
                )],
            ),
        ]);

        assert_eq!(max_work, half_work_twice);
        assert!(slightly_more_than_half_work_twice > max_work);
        assert!(slightly_more_than_half_work_twice.try_to_u128().is_none());
    }

    #[test]
    fn workscore_order_is_numeric_across_all_limbs() {
        let zero = WorkScore::ZERO;
        let one = WorkScore::ONE;
        let low_max = WorkScore([u64::MAX, 0, 0, 0, 0]);
        let u64_boundary = WorkScore([0, 1, 0, 0, 0]);
        let u128_boundary = WorkScore([0, 0, 1, 0, 0]);
        let highest_limb = WorkScore([0, 0, 0, 0, 1]);
        let max = WorkScore([u64::MAX; 5]);

        assert_eq!(zero.cmp(&WorkScore::ZERO), Ordering::Equal);
        assert!(zero < one);
        assert!(one < low_max);
        assert!(low_max < u64_boundary);
        assert!(u64_boundary < u128_boundary);
        assert!(u128_boundary < highest_limb);
        assert!(highest_limb < max);
        assert_eq!(u128_boundary.max(one), u128_boundary);
        assert_eq!(u128_boundary.min(one), one);
        assert!(zero < u64_boundary && u64_boundary < u128_boundary && zero < u128_boundary);
    }

    #[test]
    fn legacy_derived_order_was_little_endian_limb_order_not_numeric_order() {
        fn legacy_low_limb_first_cmp(left: WorkScore, right: WorkScore) -> Ordering {
            left.0.cmp(&right.0)
        }

        let lower_limb_max = WorkScore([u64::MAX, 0, 0, 0, 0]);
        let higher_limb_one = WorkScore([0, 1, 0, 0, 0]);
        let former_u128_boundary = WorkScore([0, 0, 1, 0, 0]);

        assert!(higher_limb_one > lower_limb_max);
        assert_eq!(
            legacy_low_limb_first_cmp(higher_limb_one, lower_limb_max),
            Ordering::Less
        );
        assert!(former_u128_boundary > higher_limb_one);
        assert_eq!(
            legacy_low_limb_first_cmp(former_u128_boundary, higher_limb_one),
            Ordering::Less
        );
    }

    #[test]
    fn corrected_fork_choice_can_diverge_from_legacy_limb_order() {
        fn legacy_low_limb_first_more_work(candidate: &[Block], current: &[Block]) -> bool {
            legacy_low_limb_first_cmp(chain_work_score(candidate), chain_work_score(current))
                == Ordering::Greater
        }

        fn legacy_low_limb_first_cmp(left: WorkScore, right: WorkScore) -> Ordering {
            left.0.cmp(&right.0)
        }

        let low_work_current = [Block::new(
            0,
            Hash256::ZERO,
            0,
            Hash256::from_bytes([0xff; 32]),
            vec![crate::Transaction::coinbase(
                0,
                Amount::ZERO,
                vec![1; 20],
                b"legacy-current",
            )],
        )];
        let high_work_candidate = [Block::new(
            0,
            Hash256::ZERO,
            0,
            Hash256::from_bytes({
                let mut bytes = [0_u8; 32];
                bytes[31] = 1;
                bytes
            }),
            vec![crate::Transaction::coinbase(
                0,
                Amount::ZERO,
                vec![2; 20],
                b"legacy-candidate",
            )],
        )];

        assert!(has_more_work(&high_work_candidate, &low_work_current));
        assert!(!legacy_low_limb_first_more_work(
            &high_work_candidate,
            &low_work_current
        ));
    }

    #[test]
    fn legacy_target_work_returned_one_when_correct_quotient_low_limb_was_zero() {
        fn legacy_target_work_floor(correct_quotient: WorkScore) -> WorkScore {
            if correct_quotient.0.cmp(&WorkScore::ONE.0) == Ordering::Less {
                WorkScore::ONE
            } else {
                correct_quotient
            }
        }

        let target_one = Hash256::from_bytes({
            let mut bytes = [0_u8; 32];
            bytes[31] = 1;
            bytes
        });
        let correct = target_work(target_one);

        assert_eq!(
            correct.to_string(),
            "57896044618658097711785492504343953926634992332820282019728792003956564819968"
        );
        assert_eq!(legacy_target_work_floor(correct), WorkScore::ONE);
        assert_ne!(correct, WorkScore::ONE);
    }

    #[test]
    fn target_work_matches_independent_decimal_boundaries() {
        let one_target = Hash256::from_bytes({
            let mut bytes = [0_u8; 32];
            bytes[31] = 1;
            bytes
        });
        let former_u128_boundary_target = Hash256::from_bytes({
            let mut bytes = [0_u8; 32];
            bytes[16..32].copy_from_slice(&[0xff; 16]);
            bytes
        });
        let target_plus_one_boundary = Hash256::from_bytes({
            let mut bytes = [0_u8; 32];
            bytes[16] = 0x10;
            bytes
        });

        assert_eq!(
            target_work(Hash256::ZERO).to_string(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        );
        assert_eq!(
            target_work(one_target).to_string(),
            "57896044618658097711785492504343953926634992332820282019728792003956564819968"
        );
        assert_eq!(target_work(Hash256::from_bytes([0xff; 32])), WorkScore::ONE);
        assert_eq!(
            target_work(former_u128_boundary_target).to_string(),
            "340282366920938463463374607431768211456"
        );
        assert_eq!(
            target_work(target_plus_one_boundary).to_string(),
            "5444517870735015415413993718908291383040"
        );
        assert!(
            target_work(target_plus_one_boundary)
                .try_to_u128()
                .is_none()
        );
    }

    #[test]
    fn header_only_work_required_facts_match_full_history_targets() {
        fn median(blocks: &[Block], end: usize, count: usize) -> u64 {
            let count = count.max(1).min(end);
            let mut timestamps: Vec<u64> = blocks[end - count..end]
                .iter()
                .map(|block| block.header.timestamp)
                .collect();
            timestamps.sort_unstable();
            timestamps[timestamps.len() / 2]
        }

        fn facts(blocks: &[Block], params: &NetworkParams) -> WorkRequiredFacts {
            let parent = blocks.last().expect("the caller supplies a prefix");
            let len = blocks.len();
            let window = params.difficulty_adjustment_window as usize;
            let legacy_start_median_time_past = (window != 0 && len > window).then(|| {
                let start_index = len - 1 - window;
                median(blocks, start_index + 1, params.median_time_past_blocks)
            });
            let next_height = parent.header.height + 1;
            let asert_anchor = match (params.asert_activation_height, params.asert_half_life_secs) {
                (Some(activation), Some(_)) if activation > 0 && next_height >= activation => {
                    let anchor_height = activation - 1;
                    let anchor_index = blocks
                        .iter()
                        .position(|block| block.header.height == anchor_height)
                        .expect("an activated chain contains its anchor");
                    Some(AsertAnchorFacts {
                        height: anchor_height,
                        target: blocks[anchor_index].header.target,
                        median_time_past: median(
                            blocks,
                            anchor_index + 1,
                            params.median_time_past_blocks,
                        ),
                    })
                }
                _ => None,
            };
            WorkRequiredFacts {
                parent_height: parent.header.height,
                parent_target: parent.header.target,
                parent_median_time_past: median(blocks, len, params.median_time_past_blocks),
                legacy_start_median_time_past,
                asert_anchor,
                history_recovery: None,
            }
        }

        fn mined_chain(params: NetworkParams, count: u64) -> Vec<Block> {
            let mut chain = crate::Blockchain::new(params);
            for _ in 0..count {
                chain
                    .mine_to(crate::PublicKeyHash::from_bytes([0x5a; 20]))
                    .unwrap();
            }
            chain.blocks().to_vec()
        }

        let mut legacy = NetworkParams::devnet();
        legacy.pow_limit = Hash256::from_bytes([0xff; 32]);
        legacy.difficulty_adjustment_window = 5;
        legacy.median_time_past_blocks = 3;
        legacy.asert_activation_height = None;
        legacy.asert_half_life_secs = None;

        let mut asert = NetworkParams::devnet();
        asert.pow_limit = Hash256::from_bytes([0xff; 32]);
        asert.difficulty_adjustment_window = 0;
        asert.median_time_past_blocks = 3;
        asert.asert_activation_height = Some(3);
        asert.asert_half_life_secs = Some(600);

        for params in [legacy, asert] {
            let blocks = mined_chain(params.clone(), 24);
            for len in 1..=blocks.len() {
                let full = try_next_work_required(&blocks[..len], &params).unwrap();
                let bounded =
                    try_next_work_required_from_facts(facts(&blocks[..len], &params), &params)
                        .unwrap();
                assert_eq!(
                    full, bounded,
                    "bounded facts diverged at prefix length {len} for {:?}",
                    params.network
                );
            }
        }
    }
}
