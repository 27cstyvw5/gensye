use core::fmt;
use sha2::{Digest, Sha256};

/// A 256-bit hash. Bytes are compared and displayed in digest (big-endian)
/// order. This convention is consensus-critical.
#[derive(Clone, Copy, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(64);
        for byte in self.0 {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
        output
    }

    pub fn from_hex(input: &str) -> Result<Self, HashParseError> {
        if input.len() != 64 {
            return Err(HashParseError::InvalidLength(input.len()));
        }
        let mut bytes = [0_u8; 32];
        for (index, pair) in input.as_bytes().chunks_exact(2).enumerate() {
            let high = hex_value(pair[0]).ok_or(HashParseError::InvalidCharacter)?;
            let low = hex_value(pair[1]).ok_or(HashParseError::InvalidCharacter)?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashParseError {
    InvalidLength(usize),
    InvalidCharacter,
}

impl fmt::Display for HashParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(length) => write!(f, "hash has invalid hex length {length}"),
            Self::InvalidCharacter => f.write_str("hash contains a non-hex character"),
        }
    }
}

impl std::error::Error for HashParseError {}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Bitcoin-style double SHA-256.
pub fn double_sha256(data: &[u8]) -> Hash256 {
    let first = Sha256::digest(data);
    Hash256(Sha256::digest(first).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_hash_is_stable() {
        assert_eq!(
            double_sha256(b"gensye").to_hex(),
            "bc4a759cf316d3916b6539eafe0205c2cd94722cf1426b2c475b83857eeb021c"
        );
    }
}
