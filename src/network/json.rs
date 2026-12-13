//! Strictly bounded RFC-8259 JSON parser and deterministic emitter for ATLAS
//! discovery configuration and portable peer directories.
//!
//! No recursion without explicit depth bounds, no duplicate object keys, and
//! explicit input byte / string / collection ceilings prevent allocation and
//! key-smuggling attacks on untrusted inputs.

use core::fmt;
use std::collections::BTreeMap;

pub const DEFAULT_MAX_JSON_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_JSON_DEPTH: usize = 16;
pub const DEFAULT_MAX_STRING_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_COLLECTION_ITEMS: usize = 16_384;

#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Integer(i64),
    Unsigned(u64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Unsigned(v) => Some(*v),
            Self::Integer(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            Self::Unsigned(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        write_pretty(self, 0, &mut out);
        out.push('\n');
        out
    }

    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out);
        out
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JsonLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_string_bytes: usize,
    pub max_collection_items: usize,
}

impl Default for JsonLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_JSON_BYTES,
            max_depth: DEFAULT_MAX_JSON_DEPTH,
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
            max_collection_items: DEFAULT_MAX_COLLECTION_ITEMS,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonError {
    InputTooLarge,
    InvalidUtf8,
    DepthExceeded,
    StringTooLong,
    CollectionTooLarge,
    DuplicateKey(String),
    UnexpectedEnd,
    UnexpectedToken(usize),
    InvalidEscape(usize),
    InvalidNumber(usize),
    TrailingContent(usize),
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => f.write_str("JSON input exceeds size limit"),
            Self::InvalidUtf8 => f.write_str("JSON input is not valid UTF-8"),
            Self::DepthExceeded => f.write_str("JSON nesting depth exceeds limit"),
            Self::StringTooLong => f.write_str("JSON string exceeds size limit"),
            Self::CollectionTooLarge => f.write_str("JSON array or object exceeds item limit"),
            Self::DuplicateKey(key) => write!(f, "JSON object contains duplicate key '{key}'"),
            Self::UnexpectedEnd => f.write_str("unexpected end of JSON input"),
            Self::UnexpectedToken(pos) => write!(f, "unexpected JSON token at byte {pos}"),
            Self::InvalidEscape(pos) => write!(f, "invalid JSON string escape at byte {pos}"),
            Self::InvalidNumber(pos) => write!(f, "invalid JSON number at byte {pos}"),
            Self::TrailingContent(pos) => write!(f, "trailing JSON content at byte {pos}"),
        }
    }
}

impl std::error::Error for JsonError {}

pub fn parse_json_bounded(bytes: &[u8], limits: JsonLimits) -> Result<JsonValue, JsonError> {
    if bytes.len() > limits.max_bytes {
        return Err(JsonError::InputTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| JsonError::InvalidUtf8)?;
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        limits,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingContent(parser.pos));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    limits: JsonLimits,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= self.limits.max_depth {
            return Err(JsonError::DepthExceeded);
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(JsonError::UnexpectedEnd);
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(JsonError::UnexpectedToken(self.pos)),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(JsonError::UnexpectedToken(self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            if map.len() >= self.limits.max_collection_items {
                return Err(JsonError::CollectionTooLarge);
            }
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::UnexpectedToken(self.pos));
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(JsonError::DuplicateKey(key));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::UnexpectedToken(self.pos));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(_) => return Err(JsonError::UnexpectedToken(self.pos)),
                None => return Err(JsonError::UnexpectedEnd),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            if items.len() >= self.limits.max_collection_items {
                return Err(JsonError::CollectionTooLarge);
            }
            let value = self.parse_value(depth)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(_) => return Err(JsonError::UnexpectedToken(self.pos)),
                None => return Err(JsonError::UnexpectedEnd),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JsonError::UnexpectedToken(self.pos));
            }
            if b == b'\\' {
                let escape_pos = self.pos;
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(JsonError::UnexpectedEnd);
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4(escape_pos)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate must be followed by \uXXXX low surrogate.
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(JsonError::InvalidEscape(escape_pos));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4(escape_pos)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonError::InvalidEscape(escape_pos));
                            }
                            let combined =
                                0x1_0000 + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or(JsonError::InvalidEscape(escape_pos))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JsonError::InvalidEscape(escape_pos));
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or(JsonError::InvalidEscape(escape_pos))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JsonError::InvalidEscape(escape_pos)),
                }
                if out.len() > self.limits.max_string_bytes {
                    return Err(JsonError::StringTooLong);
                }
            } else {
                // Consume valid UTF-8 character starting at self.pos.
                let len = match b { 0x00..=0x7f => 1, 0xc2..=0xdf => 2, 0xe0..=0xef => 3, 0xf0..=0xf4 => 4, _ => return Err(JsonError::InvalidUtf8) };
                let bytes = self.bytes.get(self.pos..self.pos + len).ok_or(JsonError::UnexpectedEnd)?;
                let s = std::str::from_utf8(bytes).map_err(|_| JsonError::InvalidUtf8)?;
                let ch = s.chars().next().ok_or(JsonError::UnexpectedEnd)?;
                self.pos += len;
                out.push(ch);
                if out.len() > self.limits.max_string_bytes {
                    return Err(JsonError::StringTooLong);
                }
            }
        }
        Err(JsonError::UnexpectedEnd)
    }

    fn parse_hex4(&mut self, escape_pos: usize) -> Result<u16, JsonError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(JsonError::UnexpectedEnd);
        };
        let s = std::str::from_utf8(slice).map_err(|_| JsonError::InvalidEscape(escape_pos))?;
        let val = u16::from_str_radix(s, 16).map_err(|_| JsonError::InvalidEscape(escape_pos))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::InvalidNumber(start));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidNumber(start)),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber(start));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber(start));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JsonError::InvalidNumber(start))?;
        if is_float {
            let val = slice
                .parse::<f64>()
                .map_err(|_| JsonError::InvalidNumber(start))?;
            if !val.is_finite() {
                return Err(JsonError::InvalidNumber(start));
            }
            return Ok(JsonValue::Float(val));
        }
        if slice.starts_with('-') {
            let val = slice
                .parse::<i64>()
                .map_err(|_| JsonError::InvalidNumber(start))?;
            Ok(JsonValue::Integer(val))
        } else {
            let val = slice
                .parse::<u64>()
                .map_err(|_| JsonError::InvalidNumber(start))?;
            Ok(JsonValue::Unsigned(val))
        }
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_compact(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Integer(i) => out.push_str(&i.to_string()),
        JsonValue::Unsigned(u) => out.push_str(&u.to_string()),
        JsonValue::Float(f) => out.push_str(&f.to_string()),
        JsonValue::String(s) => write_escaped_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(k, out);
                out.push(':');
                write_compact(v, out);
            }
            out.push('}');
        }
    }
}

fn write_pretty(value: &JsonValue, indent: usize, out: &mut String) {
    match value {
        JsonValue::Array(items) if !items.is_empty() => {
            out.push_str("[\n");
            for (idx, item) in items.iter().enumerate() {
                push_indent(out, indent + 2);
                write_pretty(item, indent + 2, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push(']');
        }
        JsonValue::Object(map) if !map.is_empty() => {
            out.push_str("{\n");
            let total = map.len();
            for (idx, (k, v)) in map.iter().enumerate() {
                push_indent(out, indent + 2);
                write_escaped_string(k, out);
                out.push_str(": ");
                write_pretty(v, indent + 2, out);
                if idx + 1 < total {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push('}');
        }
        other => write_compact(other, out),
    }
}

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_valid_json_and_escapes() {
        let input = br#"{"format_version":1,"network_id":"gensye-mainnet-janus-ii-v1","peers":[{"capabilities":["network","dht\u0020v1"],"endpoint":"203.0.113.1:8336"}],"ok":true,"note":null}"#;
        let parsed = parse_json_bounded(input, JsonLimits::default()).unwrap();
        let pretty = parsed.to_pretty_string();
        let reparsed = parse_json_bounded(pretty.as_bytes(), JsonLimits::default()).unwrap();
        assert_eq!(parsed, reparsed);
        let obj = reparsed.as_object().unwrap();
        assert_eq!(obj["format_version"].as_u64(), Some(1));
        assert_eq!(obj["ok"].as_bool(), Some(true));
    }

    #[test]
    fn rejects_duplicate_keys_depth_size_and_trailing_garbage() {
        assert!(matches!(
            parse_json_bounded(br#"{"a":1,"a":2}"#, JsonLimits::default()),
            Err(JsonError::DuplicateKey(_))
        ));
        let deep = format!("{}1{}", "[".repeat(20), "]".repeat(20));
        assert_eq!(
            parse_json_bounded(deep.as_bytes(), JsonLimits::default()),
            Err(JsonError::DepthExceeded)
        );
        assert_eq!(
            parse_json_bounded(
                br#"{}"#,
                JsonLimits {
                    max_bytes: 1,
                    ..JsonLimits::default()
                }
            ),
            Err(JsonError::InputTooLarge)
        );
        assert!(matches!(
            parse_json_bounded(br#"{} trailing"#, JsonLimits::default()),
            Err(JsonError::TrailingContent(_))
        ));
    }
}
