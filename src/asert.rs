//! Integer ASERT target calculation primitives.
//!
//! This module is wired into consensus validation only through the explicit
//! activation configuration in `NetworkParams`. MAINNET activates it at height
//! 20 with a 21,600-second half-life.

use core::cmp::Ordering;

use crate::Hash256;

/// ASERT anchor coordinates for configured activation.
///
/// For previous-MTP ASERT, the anchor is the final block before activation:
/// `height` is that block's height, `median_time_past` is computed from the
/// candidate branch ending at that block, and `target` is the enforced target
/// of that block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsertAnchor {
    pub height: u64,
    pub median_time_past: u64,
    pub target: Hash256,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsertParams {
    pub anchor: AsertAnchor,
    pub pow_limit: Hash256,
    pub half_life_secs: u64,
    pub target_spacing_secs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsertError {
    NonPositiveHalfLife,
    NonPositiveTargetSpacing,
    ParentBeforeAnchor,
    HeightDeltaOverflow,
    TimeDeltaOverflow,
    ExponentOverflow,
    PolynomialOverflow,
    FactorOverflow,
}

/// Computes the target for the child of `parent_height` using parent-chain MTP.
///
/// Mathematical definition:
///
/// ```text
/// drift = MTP(parent) - MTP(anchor)
///       - target_spacing_secs * (parent_height - anchor_height)
/// target(child) = clamp(anchor_target * 2^(drift / half_life_secs), 1, pow_limit)
/// ```
///
/// All arithmetic is integer-only. The exponent is represented as signed Q16.
/// Signed division truncates toward zero. The fractional `2^x` term is rounded
/// by the ASERT cubic polynomial after adding `2^47`, then shifting right by
/// 48. Left-shift overflow saturates to `pow_limit`; right-shift underflow
/// floors the target to one.
pub fn previous_mtp_next_target(
    params: AsertParams,
    parent_height: u64,
    parent_median_time_past: u64,
) -> Result<Hash256, AsertError> {
    if params.half_life_secs == 0 {
        return Err(AsertError::NonPositiveHalfLife);
    }
    if params.target_spacing_secs == 0 {
        return Err(AsertError::NonPositiveTargetSpacing);
    }
    let height_delta = parent_height
        .checked_sub(params.anchor.height)
        .ok_or(AsertError::ParentBeforeAnchor)?;
    let height_delta = i128::from(height_delta);
    let time_delta =
        i128::from(parent_median_time_past) - i128::from(params.anchor.median_time_past);
    let ideal = height_delta
        .checked_mul(i128::from(params.target_spacing_secs))
        .ok_or(AsertError::HeightDeltaOverflow)?;
    let drift = time_delta
        .checked_sub(ideal)
        .ok_or(AsertError::TimeDeltaOverflow)?;
    let exponent_q16 = drift
        .checked_mul(65_536)
        .ok_or(AsertError::ExponentOverflow)?
        / i128::from(params.half_life_secs);
    target_from_exponent_q16(params.anchor.target, params.pow_limit, exponent_q16)
}

pub(crate) fn target_from_exponent_q16(
    anchor_target: Hash256,
    pow_limit: Hash256,
    exponent_q16: i128,
) -> Result<Hash256, AsertError> {
    let shifts = exponent_q16 >> 16;
    let frac = (exponent_q16 - (shifts << 16)) as u64;
    let frac2 = frac
        .checked_mul(frac)
        .ok_or(AsertError::PolynomialOverflow)?;
    let frac3 = frac2
        .checked_mul(frac)
        .ok_or(AsertError::PolynomialOverflow)?;
    let polynomial = 195_766_423_245_049_u128
        .checked_mul(u128::from(frac))
        .and_then(|value| value.checked_add(971_821_376_u128.checked_mul(u128::from(frac2))?))
        .and_then(|value| value.checked_add(5_127_u128.checked_mul(u128::from(frac3))?))
        .and_then(|value| value.checked_add(1_u128 << 47))
        .ok_or(AsertError::PolynomialOverflow)?;
    let factor = 65_536_u64
        .checked_add((polynomial >> 48) as u64)
        .ok_or(AsertError::FactorOverflow)?;

    let pow_limit = U256::from_hash(pow_limit);
    let mut target = U320::mul_u64(U256::from_hash(anchor_target), factor);
    let net_shift = shifts.checked_sub(16).ok_or(AsertError::ExponentOverflow)?;
    if net_shift >= 0 {
        if net_shift >= 320 || target.overflowing_shl(net_shift as u32) {
            return Ok(pow_limit.to_hash());
        }
    } else {
        let right_shift = (-net_shift).min(i128::from(u32::MAX)) as u32;
        target.shr(right_shift);
    }

    let Some(mut target) = target.try_u256() else {
        return Ok(pow_limit.to_hash());
    };
    if target.is_zero() {
        target = U256::ONE;
    }
    if target > pow_limit {
        target = pow_limit;
    }
    Ok(target.to_hash())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct U256([u64; 4]);

impl U256 {
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_hash(hash: Hash256) -> Self {
        let bytes = hash.as_bytes();
        Self([
            u64::from_be_bytes(bytes[24..32].try_into().expect("limb")),
            u64::from_be_bytes(bytes[16..24].try_into().expect("limb")),
            u64::from_be_bytes(bytes[8..16].try_into().expect("limb")),
            u64::from_be_bytes(bytes[0..8].try_into().expect("limb")),
        ])
    }

    fn to_hash(self) -> Hash256 {
        let mut bytes = [0_u8; 32];
        bytes[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        bytes[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        bytes[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        bytes[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        Hash256::from_bytes(bytes)
    }

    fn is_zero(self) -> bool {
        self.0.iter().all(|limb| *limb == 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct U320([u64; 5]);

impl U320 {
    fn mul_u64(value: U256, multiplier: u64) -> Self {
        let mut limbs = [0_u64; 5];
        let mut carry = 0_u128;
        for (index, limb) in value.0.iter().enumerate() {
            let product = (*limb as u128) * (multiplier as u128) + carry;
            limbs[index] = product as u64;
            carry = product >> 64;
        }
        limbs[4] = carry as u64;
        Self(limbs)
    }

    fn overflowing_shl(&mut self, shift: u32) -> bool {
        if shift == 0 {
            return false;
        }
        if shift >= 320 {
            let overflow = self.0.iter().any(|limb| *limb != 0);
            self.0 = [0; 5];
            return overflow;
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let original = self.0;
        let mut limbs = [0_u64; 5];
        let mut overflow = false;
        for index in (0..5).rev() {
            if original[index] == 0 {
                continue;
            }
            let dest = index + limb_shift;
            if dest >= 5 {
                overflow = true;
                continue;
            }
            limbs[dest] |= original[index] << bit_shift;
            if bit_shift != 0 {
                let high = original[index] >> (64 - bit_shift);
                if high != 0 {
                    if dest + 1 >= 5 {
                        overflow = true;
                    } else {
                        limbs[dest + 1] |= high;
                    }
                }
            }
        }
        self.0 = limbs;
        overflow
    }

    fn shr(&mut self, shift: u32) {
        if shift == 0 {
            return;
        }
        if shift >= 320 {
            self.0 = [0; 5];
            return;
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let original = self.0;
        let mut limbs = [0_u64; 5];
        for index in limb_shift..5 {
            let dest = index - limb_shift;
            limbs[dest] |= original[index] >> bit_shift;
            if bit_shift != 0 && index + 1 < 5 {
                limbs[dest] |= original[index + 1] << (64 - bit_shift);
            }
        }
        self.0 = limbs;
    }

    fn try_u256(self) -> Option<U256> {
        (self.0[4] == 0).then_some(U256([self.0[0], self.0[1], self.0[2], self.0[3]]))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for index in (0..4).rev() {
            match self.0[index].cmp(&other.0[index]) {
                Ordering::Equal => {}
                ordering => return ordering,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(low: u64) -> Hash256 {
        let mut bytes = [0_u8; 32];
        bytes[24..32].copy_from_slice(&low.to_be_bytes());
        Hash256::from_bytes(bytes)
    }

    fn params() -> AsertParams {
        AsertParams {
            anchor: AsertAnchor {
                height: 100,
                median_time_past: 1_000_000,
                target: hash(1_000_000_000),
            },
            pow_limit: hash(4_000_000_000),
            half_life_secs: 3_600,
            target_spacing_secs: 600,
        }
    }

    #[test]
    fn first_child_is_continuous_at_anchor_coordinates() {
        let params = params();
        let target =
            previous_mtp_next_target(params, params.anchor.height, params.anchor.median_time_past)
                .unwrap();
        assert_eq!(target, params.anchor.target);
    }

    #[test]
    fn steady_parent_mtp_keeps_anchor_target() {
        let params = params();
        let target = previous_mtp_next_target(
            params,
            params.anchor.height + 42,
            params.anchor.median_time_past + 42 * params.target_spacing_secs,
        )
        .unwrap();
        assert_eq!(target, params.anchor.target);
    }

    #[test]
    fn half_life_boundaries_double_and_halve_target() {
        let params = params();
        assert_eq!(
            previous_mtp_next_target(params, 101, 1_000_000 + 600 + 3_600).unwrap(),
            hash(2_000_000_000)
        );
        assert_eq!(
            previous_mtp_next_target(params, 101, 1_000_000 + 600 - 3_600).unwrap(),
            hash(500_000_000)
        );
    }

    #[test]
    fn clamps_to_pow_limit_and_minimum_target() {
        let mut params = params();
        params.anchor.target = hash(3_000_000_000);
        assert_eq!(
            previous_mtp_next_target(params, 101, 1_000_000 + 600 + 3_600).unwrap(),
            params.pow_limit
        );

        params.anchor.target = hash(1);
        assert_eq!(
            previous_mtp_next_target(params, 101, 1_000_000 + 600 - 3_600).unwrap(),
            hash(1)
        );
    }

    #[test]
    fn rejects_invalid_parameters_and_parent_before_anchor() {
        let mut params = params();
        params.half_life_secs = 0;
        assert_eq!(
            previous_mtp_next_target(params, 100, 1_000_000),
            Err(AsertError::NonPositiveHalfLife)
        );
        params = self::params();
        params.target_spacing_secs = 0;
        assert_eq!(
            previous_mtp_next_target(params, 100, 1_000_000),
            Err(AsertError::NonPositiveTargetSpacing)
        );
        params = self::params();
        assert_eq!(
            previous_mtp_next_target(params, 99, 1_000_000),
            Err(AsertError::ParentBeforeAnchor)
        );
    }

    #[test]
    fn wide_intermediate_preserves_easy_target_continuity_and_fractional_decrease() {
        let easy = Hash256::from_bytes([0x7f; 32]);
        let params = AsertParams {
            anchor: AsertAnchor {
                height: 100,
                median_time_past: 1_000_000,
                target: easy,
            },
            pow_limit: easy,
            half_life_secs: 3_600,
            target_spacing_secs: 600,
        };
        assert_eq!(
            previous_mtp_next_target(params, 100, 1_000_000).unwrap(),
            easy
        );
        let slightly_harder = previous_mtp_next_target(params, 100, 999_999).unwrap();
        assert!(slightly_harder < easy);
    }
}
