//! One-time, branch-derived ASERT calibration. No deployment epoch or clock.
//!
//! Block H keeps the old-rule required target. Once H is validated, its actual
//! timestamp F and target A are immutable facts of this branch. For difficulty
//! only, pre-H timestamps in the MTP window become F - (H-height)*spacing.
//! Stored headers and ordinary timestamp admissibility are never rewritten.
//! The anchor is (H, F - floor(window/2)*spacing, A). Thus arbitrary downtime
//! BEFORE H cancels exactly, including throughout the MTP transition window.
//! Later inactivity does not reset this anchor. Competing forks derive their
//! own H; only greatest validated cumulative work decides which is canonical.

use crate::{
    Hash256,
    asert::{AsertError, target_from_exponent_q16},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryRecoveryPlan {
    pub activation_height: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HistoryRecoveryFacts {
    pub anchor_target: Hash256,
    pub median_relative_secs: i128,
}

impl HistoryRecoveryPlan {
    pub(crate) fn valid(
        self,
        original_activation: Option<u64>,
        previous_recovery: Option<u64>,
        window: usize,
    ) -> bool {
        window > 0
            && window % 2 == 1
            && self.activation_height >= window as u64
            && original_activation.is_some_and(|h| self.activation_height > h)
            && previous_recovery.is_none_or(|h| self.activation_height > h)
    }

    /// Signed relative coordinates avoid u64 underflow near Unix zero and
    /// overflow near u64::MAX. No timestamp saturation can change the median.
    pub fn relative_timestamp(
        self,
        height: u64,
        timestamp: u64,
        first_timestamp: u64,
        spacing: u64,
    ) -> i128 {
        if height < self.activation_height {
            -(i128::from(self.activation_height - height) * i128::from(spacing))
        } else {
            i128::from(timestamp) - i128::from(first_timestamp)
        }
    }

    pub fn next_target(
        self,
        parent_height: u64,
        anchor_target: Hash256,
        median_relative_secs: i128,
        pow_limit: Hash256,
        half_life: u64,
        spacing: u64,
        window: usize,
    ) -> Result<Hash256, AsertError> {
        if half_life == 0 {
            return Err(AsertError::NonPositiveHalfLife);
        }
        if spacing == 0 {
            return Err(AsertError::NonPositiveTargetSpacing);
        }
        let delta = parent_height
            .checked_sub(self.activation_height)
            .ok_or(AsertError::ParentBeforeAnchor)?;
        let lag = i128::try_from(window / 2)
            .map_err(|_| AsertError::TimeDeltaOverflow)?
            .checked_mul(i128::from(spacing))
            .ok_or(AsertError::TimeDeltaOverflow)?;
        let ideal = i128::from(delta)
            .checked_mul(i128::from(spacing))
            .ok_or(AsertError::HeightDeltaOverflow)?;
        let drift = median_relative_secs
            .checked_add(lag)
            .and_then(|v| v.checked_sub(ideal))
            .ok_or(AsertError::TimeDeltaOverflow)?;
        let exponent = drift
            .checked_mul(65_536)
            .ok_or(AsertError::ExponentOverflow)?
            / i128::from(half_life);
        target_from_exponent_q16(anchor_target, pow_limit, exponent)
    }
}
