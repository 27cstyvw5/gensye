//! Mining-template timestamp policies (AEGIS investigation artifact).
//!
//! Background: JANUS II stock templates set the candidate block timestamp to
//! `parent_timestamp + target_block_interval_secs` (see `Blockchain::prepare_mining_sizing_block`).
//! Under that rule the chain advances exactly 600 chain-seconds per block, regardless
//! of wall-clock mining speed. Observed consequences on the live network are recorded in
//! `docs/aegis-timestamp-investigation.md`: chain time lags wall clock by months while
//! remaining fully consensus-valid, MTP/future-drift checks always pass, and ASERT
//! (active at height 20) observes zero drift, pinning the target at its anchor value.
//!
//! This module develops and tests the two candidate template policies in isolation.
//! It is deliberately NOT wired into the production template path. Adopting a policy
//! is a mining/node operator decision with consensus-irrelevant but economically
//! significant consequences (difficulty adjustment) and is gated behind a separate,
//! explicit integration review. No production behaviour changes by existing.
#![allow(dead_code)]

/// Candidate block timestamp selection rule for a mining template.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimestampPolicy {
    /// Current JANUS II behaviour: `parent_timestamp + target_block_interval_secs`.
    #[default]
    ParentPlusInterval,
    /// Wall-clock seconds minus a FIXED, operator-recorded offset. Set the
    /// offset once from a trusted observation of the existing chain; do not
    /// recompute it per block or after restarts. This preserves historical
    /// clock lag while letting elapsed real time reach the existing ASERT.
    /// It changes mining policy only, never validation or the height-19 anchor.
    OffsetWallClock { offset_secs: u64 },
    /// Clamp wall-clock now into the consensus-valid window: at or above
    /// `max(parent_timestamp, MTP + 1)` and at or below `now + max_future_time_drift`.
    ///
    /// Fails closed (Err) when no wall-clock-valid timestamp exists, i.e. when the
    /// parent is further in the future than the validation horizon allows.
    WallClockClamped,
}

/// Why a timestamp could not be derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampPolicyError {
    /// No timestamp can satisfy both the parent/MTP lower bound and the
    /// wall-clock future-drift upper bound.
    Infeasible,
}

/// Compute the template timestamp under `policy`.
///
/// `now_secs` is the wall clock reading at template construction.
/// `median_time_past` is the MTP over the configured window ending at the parent.
pub const fn template_timestamp(
    policy: TimestampPolicy,
    parent_timestamp: u64,
    parent_plus_interval: u64,
    median_time_past: u64,
    now_secs: u64,
    max_future_time_drift_secs: u64,
) -> Result<u64, TimestampPolicyError> {
    match policy {
        TimestampPolicy::ParentPlusInterval => Ok(parent_plus_interval),
        TimestampPolicy::WallClockClamped | TimestampPolicy::OffsetWallClock { .. } => {
            let Some(mtp_floor) = median_time_past.checked_add(1) else {
                return Err(TimestampPolicyError::Infeasible);
            };
            let lower = if parent_timestamp >= mtp_floor {
                parent_timestamp
            } else {
                mtp_floor
            };
            let upper = now_secs.saturating_add(max_future_time_drift_secs);
            if lower > upper {
                return Err(TimestampPolicyError::Infeasible);
            }
            let selected = match policy {
                TimestampPolicy::OffsetWallClock { offset_secs } => {
                    let Some(value) = now_secs.checked_sub(offset_secs) else {
                        return Err(TimestampPolicyError::Infeasible);
                    };
                    value
                }
                _ => now_secs,
            };
            if selected < lower {
                Ok(lower)
            } else if selected > upper {
                Ok(upper)
            } else {
                Ok(selected)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTP: u64 = 1_791_357_600; // consistent with the live chain at height ~14

    #[test]
    fn fixed_offset_preserves_lag_and_tracks_fast_and_slow_elapsed_time() {
        let parent = 1_791_366_040;
        let lag = 58 * 86400;
        let policy = TimestampPolicy::OffsetWallClock { offset_secs: lag };
        for elapsed in [1, 60, 600, 3600, 86400] {
            let now = parent + lag + elapsed;
            assert_eq!(
                template_timestamp(policy, parent, parent + 600, parent - 3000, now, 7200),
                Ok(parent + elapsed)
            );
        }
    }

    #[test]
    fn offset_clock_rejects_underflow_and_impossible_strict_mtp() {
        let policy = TimestampPolicy::OffsetWallClock { offset_secs: 2000 };
        assert_eq!(
            template_timestamp(policy, 10, 610, 9, 1000, 7200),
            Err(TimestampPolicyError::Infeasible)
        );
        assert_eq!(
            template_timestamp(
                TimestampPolicy::WallClockClamped,
                1,
                601,
                u64::MAX,
                u64::MAX,
                7200
            ),
            Err(TimestampPolicyError::Infeasible)
        );
    }

    #[test]
    fn parent_plus_interval_matches_stock_behaviour() {
        assert_eq!(
            template_timestamp(
                TimestampPolicy::ParentPlusInterval,
                1_791_366_040,
                1_791_366_640,
                MTP,
                1_796_374_000,
                7200
            ),
            Ok(1_791_366_640)
        );
    }

    #[test]
    fn wall_clock_uses_now_when_in_bounds() {
        let parent = 1_791_366_040_u64;
        let now = 1_796_374_000_u64; // ~58 days later, like the observed mainnet lag
        let ts = template_timestamp(
            TimestampPolicy::WallClockClamped,
            parent,
            parent + 600,
            MTP,
            now,
            7200,
        )
        .unwrap();
        assert_eq!(ts, now);
        assert!(ts >= parent);
        assert!(ts > MTP);
        assert!(ts <= now + 7200);
    }

    #[test]
    fn wall_clock_clamps_up_to_mtp_floor_when_clock_lags_chain() {
        let parent = 1_791_366_040_u64;
        let now = parent - 100; // clock lags the chain, but within the drift horizon
        let ts = template_timestamp(
            TimestampPolicy::WallClockClamped,
            parent,
            parent + 600,
            MTP,
            now,
            7200,
        )
        .unwrap();
        assert_eq!(ts, parent);
    }

    #[test]
    fn wall_clock_fails_closed_when_clock_lags_beyond_drift_horizon() {
        let parent = 1_791_366_040_u64;
        let now = 1_000_u64; // absurdly skewed clock; no valid timestamp can exist
        let result = template_timestamp(
            TimestampPolicy::WallClockClamped,
            parent,
            parent + 600,
            MTP,
            now,
            7200,
        );
        assert_eq!(result, Err(TimestampPolicyError::Infeasible));
    }

    #[test]
    fn wall_clock_fails_closed_when_parent_beyond_drift_horizon() {
        let parent = 1_796_374_000_u64;
        let now = 1_791_000_000_u64;
        let result = template_timestamp(
            TimestampPolicy::WallClockClamped,
            parent,
            parent + 600,
            parent - 1,
            now,
            7200,
        );
        assert_eq!(result, Err(TimestampPolicyError::Infeasible));
    }

    #[test]
    fn wall_clock_monotonicity_matches_mtp_floor() {
        let parent = 1_791_366_040_u64;
        let earlier = template_timestamp(
            TimestampPolicy::WallClockClamped,
            parent,
            parent + 600,
            MTP,
            1_796_374_000,
            7200,
        )
        .unwrap();
        let later = template_timestamp(
            TimestampPolicy::WallClockClamped,
            parent,
            parent + 600,
            MTP,
            1_796_380_000,
            7200,
        )
        .unwrap();
        assert!(later > earlier);
    }
}
