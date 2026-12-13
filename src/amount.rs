use core::fmt;

use crate::params::BASE_UNITS_PER_GEN;

/// An amount of Gensye Coin in indivisible base units.
///
/// Floating-point values are deliberately not supported.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Amount(u64);

impl Amount {
    pub const ZERO: Self = Self(0);

    pub const fn from_base_units(base_units: u64) -> Self {
        Self(base_units)
    }

    pub const fn as_base_units(self) -> u64 {
        self.0
    }

    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.0.checked_sub(other.0) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    pub fn format_as_gen(self, base_units_per_gen: u64) -> Option<String> {
        if base_units_per_gen == 0 {
            return None;
        }
        let decimals = base_units_per_gen.ilog10();
        if 10_u64.checked_pow(decimals) != Some(base_units_per_gen) {
            return None;
        }
        if decimals == 0 {
            return Some(format!("{} GEN", self.0));
        }
        Some(format!(
            "{}.{:0width$} GEN",
            self.0 / base_units_per_gen,
            self.0 % base_units_per_gen,
            width = decimals as usize
        ))
    }

    /// Parses a non-negative decimal GEN amount without floating point.
    pub fn parse_gen(input: &str) -> Result<Self, AmountParseError> {
        if input.is_empty() || input.starts_with(['-', '+']) {
            return Err(AmountParseError::InvalidFormat);
        }
        let mut parts = input.split('.');
        let whole = parts.next().ok_or(AmountParseError::InvalidFormat)?;
        let fraction = parts.next();
        if parts.next().is_some()
            || whole.is_empty()
            || !whole.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(AmountParseError::InvalidFormat);
        }
        let fraction = fraction.unwrap_or("");
        if fraction.is_empty() && input.contains('.') {
            return Err(AmountParseError::InvalidFormat);
        }
        if !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(AmountParseError::InvalidFormat);
        }
        if fraction.len() > 8 {
            return Err(AmountParseError::ExcessivePrecision);
        }
        let whole = whole
            .parse::<u64>()
            .map_err(|_| AmountParseError::Overflow)?;
        let whole_units = whole
            .checked_mul(BASE_UNITS_PER_GEN)
            .ok_or(AmountParseError::Overflow)?;
        let fraction_value = if fraction.is_empty() {
            0
        } else {
            let parsed = fraction
                .parse::<u64>()
                .map_err(|_| AmountParseError::InvalidFormat)?;
            parsed
                .checked_mul(10_u64.pow(8 - fraction.len() as u32))
                .ok_or(AmountParseError::Overflow)?
        };
        whole_units
            .checked_add(fraction_value)
            .map(Self)
            .ok_or(AmountParseError::Overflow)
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} base units", self.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AmountParseError {
    InvalidFormat,
    ExcessivePrecision,
    Overflow,
}

impl fmt::Display for AmountParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("invalid GEN amount"),
            Self::ExcessivePrecision => f.write_str("GEN amount has more than 8 decimal places"),
            Self::Overflow => f.write_str("GEN amount exceeds the integer range"),
        }
    }
}

impl std::error::Error for AmountParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_is_integer_and_formats_exactly() {
        assert_eq!(
            Amount::from_base_units(123_456_789).format_as_gen(100_000_000),
            Some("1.23456789 GEN".to_owned())
        );
        assert_eq!(Amount::from_base_units(7).to_string(), "7 base units");
        assert_eq!(Amount::from_base_units(7).format_as_gen(0), None);
        assert_eq!(Amount::from_base_units(7).format_as_gen(3), None);
    }

    #[test]
    fn checked_arithmetic_rejects_overflow_and_underflow() {
        assert!(
            Amount::from_base_units(u64::MAX)
                .checked_add(Amount::from_base_units(1))
                .is_none()
        );
        assert!(
            Amount::ZERO
                .checked_sub(Amount::from_base_units(1))
                .is_none()
        );
    }

    #[test]
    fn parses_gen_without_floating_point() {
        assert_eq!(Amount::parse_gen("1").unwrap().as_base_units(), 100_000_000);
        assert_eq!(
            Amount::parse_gen("0.1").unwrap().as_base_units(),
            10_000_000
        );
        assert_eq!(Amount::parse_gen("0.00000001").unwrap().as_base_units(), 1);
        assert_eq!(
            Amount::parse_gen("0.000000001"),
            Err(AmountParseError::ExcessivePrecision)
        );
        assert!(Amount::parse_gen("-1").is_err());
        assert!(Amount::parse_gen("1.").is_err());
    }
}
