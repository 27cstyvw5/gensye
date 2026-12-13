//! Deterministic ASERT era recovery shared by production validation.
//!
//! At the source-fixed amendment height H, a new ASERT era can preserve the target
//! already required for H while translating PRE-H timestamps by one fixed
//! consensus offset for difficulty measurement only. Stored headers and PoW
//! preimages never change. Translating the entire MTP window avoids a second
//! discontinuity while old timestamps age out. This is a consensus amendment,
//! not a mining-policy toggle. Pre-amendment history retains the height-19 rule.

use crate::{
    Hash256,
    asert::{AsertAnchor, AsertError, AsertParams, previous_mtp_next_target},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryPlan {
    pub activation_height: u64,
    pub historical_time_offset_secs: u64,
    /// Fixed normalization ceiling prevents a pre-H wall-clock outlier from
    /// being translated into the distant future. Never applied to stored headers.
    pub historical_time_ceiling_secs: Option<u64>,
}

impl RecoveryPlan {
    pub fn effective_timestamp(self, height: u64, timestamp: u64) -> Option<u64> {
        if self.activation_height == 0 {
            return None;
        }
        if height < self.activation_height {
            timestamp
                .checked_add(self.historical_time_offset_secs)
                .map(|t| {
                    self.historical_time_ceiling_secs
                        .map_or(t, |ceiling| t.min(ceiling))
                })
        } else {
            Some(timestamp)
        }
    }

    /// The target must come from the OLD rule evaluated on this branch for H,
    /// not an RPC value, a clock reading, or a discretionary administrator.
    pub fn anchor(self, prior_mtp: u64, old_required_target_at_h: Hash256) -> Option<AsertAnchor> {
        Some(AsertAnchor {
            height: self.activation_height.checked_sub(1)?,
            median_time_past: self
                .effective_timestamp(self.activation_height.checked_sub(1)?, prior_mtp)?,
            target: old_required_target_at_h,
        })
    }

    pub fn next_target(
        self,
        anchor: AsertAnchor,
        pow_limit: Hash256,
        half_life_secs: u64,
        target_spacing_secs: u64,
        parent_height: u64,
        effective_parent_mtp: u64,
    ) -> Result<Hash256, AsertError> {
        if self.activation_height.checked_sub(1) != Some(anchor.height) {
            return Err(AsertError::ParentBeforeAnchor);
        }
        previous_mtp_next_target(
            AsertParams {
                anchor,
                pow_limit,
                half_life_secs,
                target_spacing_secs,
            },
            parent_height,
            effective_parent_mtp,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transition_window_and_target_are_continuous_without_rewriting_headers() {
        let plan = RecoveryPlan {
            activation_height: 1000,
            historical_time_offset_secs: 58 * 86400,
            historical_time_ceiling_secs: None,
        };
        let target = Hash256::from_bytes([0x01; 32]);
        let anchor = plan.anchor(1_000_000, target).unwrap();
        assert_eq!(
            plan.next_target(
                anchor,
                Hash256::from_bytes([0xff; 32]),
                21600,
                600,
                999,
                anchor.median_time_past
            )
            .unwrap(),
            target
        );
        let before: Vec<(u64, u64)> = (989..=999)
            .map(|h| (h, 1_000_000 + (h - 989) * 600))
            .collect();
        // Explicit examples straddling H; only difficulty's virtual view changes.
        assert_eq!(
            plan.effective_timestamp(999, 1_003_000),
            Some(1_003_000 + 58 * 86400)
        );
        assert_eq!(
            plan.effective_timestamp(1000, 1_003_600 + 58 * 86400),
            Some(1_003_600 + 58 * 86400)
        );
        for new_blocks in 0..=11 {
            let mut window = before[new_blocks..].to_vec();
            for i in 0..new_blocks {
                window.push((
                    1000 + i as u64,
                    1_000_000 + (11 + i as u64) * 600 + 58 * 86400,
                ));
            }
            let mut effective: Vec<_> = window
                .iter()
                .map(|&(h, t)| plan.effective_timestamp(h, t).unwrap())
                .collect();
            effective.sort_unstable();
            assert_eq!(
                effective[5],
                1_003_000 + new_blocks as u64 * 600 + 58 * 86400
            );
        }
        assert_eq!(before[0], (989, 1_000_000));
    }
    #[test]
    fn invalid_recovery_era_and_timestamp_overflow_fail_closed() {
        let plan = RecoveryPlan {
            activation_height: 0,
            historical_time_offset_secs: 1,
            historical_time_ceiling_secs: None,
        };
        assert!(plan.anchor(1, Hash256::from_bytes([1; 32])).is_none());
        assert!(plan.effective_timestamp(0, 1).is_none());
        let plan = RecoveryPlan {
            activation_height: 100,
            historical_time_offset_secs: 1,
            historical_time_ceiling_secs: None,
        };
        assert!(plan.effective_timestamp(99, u64::MAX).is_none());
    }
}
