use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::config::Network;

pub const HEADER_BYTES: usize = 124;
const MAX_REPLY_BYTES: usize = 8_500_000;
const MAX_BLOCK_BYTES: usize = 4_000_000;
const API: &str = "gensye-mining-v1";
const MAINNET_POW_LIMIT: [u8; 32] = [
    0x00, 0x00, 0x00, 0x0d, 0x1e, 0x41, 0x34, 0x3a, 0xb9, 0xc4, 0xf3, 0xfd, 0xb2, 0x48, 0x78, 0xd6,
    0xce, 0x39, 0x7c, 0xff, 0x86, 0xbe, 0x3a, 0xcc, 0xa7, 0xb8, 0x80, 0xf1, 0xac, 0x17, 0x00, 0xc9,
];

/// Independent integer model of the source-bound MAINNET monetary profile.
/// This miner does not trust an RPC server to invent its maximum subsidy.
pub fn mainnet_maximum_subsidy(height: u64) -> u64 {
    const REWARD: u128 = 50_000_000_000;
    const ACTIVATION: u64 = 20;
    const SLOTS: u64 = 3_520_000 - 2 * (ACTIVATION - 1);
    if height == 0 {
        return 0;
    }
    if height < ACTIVATION {
        return REWARD as u64;
    }
    let slot = height - ACTIVATION + 1;
    if slot > SLOTS {
        return 0;
    }
    let cumulative = |n: u64| {
        REWARD * u128::from(n) * (2 * u128::from(SLOTS) - u128::from(n) - 1)
            / (2 * (u128::from(SLOTS) - 1))
    };
    (cumulative(slot) - cumulative(slot - 1)) as u64
}

pub fn sha256d(bytes: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(bytes);
    Sha256::digest(first).into()
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

pub fn unhex(value: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) || value.len() / 2 > max_bytes {
        return Err("invalid or oversized hex field".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            Ok((digit(pair[0]).ok_or("non-hex field")? << 4)
                | digit(pair[1]).ok_or("non-hex field")?)
        })
        .collect::<Result<Vec<_>, &str>>()
        .map_err(str::to_owned)
}

fn fixed_hex<const N: usize>(value: &str) -> Result<[u8; N], String> {
    unhex(value, N)?
        .try_into()
        .map_err(|_| format!("expected {N} bytes of hex"))
}

pub fn validate_address(address: &str, network: Network) -> Result<Vec<u8>, String> {
    if address.len() > 110 {
        return Err("reward address is too long".into());
    }
    let bytes = bs58::decode(address)
        .into_vec()
        .map_err(|_| "invalid Base58 reward address")?;
    if bytes.first() != Some(&network.address_prefix()) {
        return Err("reward address belongs to another network".into());
    }
    // A classical address has a fixed decoded length. Its first hash byte
    // can equal the suite tag, so only consider the tag for other lengths.
    if bytes.len() != 25
        && bytes.get(1) == Some(&0x75)
        && matches!(network, Network::PqDevnet | Network::Mainnet)
    {
        let end = bytes.len().checked_sub(4).ok_or("invalid suite address")?;
        if end < 6 || sha256d(&bytes[..end])[..4] != bytes[end..] {
            return Err("invalid suite address checksum".into());
        }
        let condition = &bytes[2..end];
        if condition[..2] != [0x51, 1]
            || !matches!(
                (condition[2], condition[3], condition.len()),
                (1, 1 | 2, 36) | (2, 1 | 2, 56) | (3, 2, 68)
            )
        {
            return Err("unsupported suite reward condition".into());
        }
        return Ok(condition.to_vec());
    }
    match bytes.len() {
        25 => {
            if sha256d(&bytes[..21])[..4] != bytes[21..] {
                return Err("reward address checksum is invalid".into());
            }
            if network == Network::Mainnet {
                return Err(
                    "JANUS II MAINNET mining requires a PQ-only or hybrid reward address".into(),
                );
            }
            Ok(bytes[1..21].to_vec())
        }
        // PqAddress: network prefix, address tag, algorithm, 32-byte
        // commitment, checksum. Activation is enforced by the validating node.
        39 if matches!(network, Network::PqDevnet | Network::Mainnet) => {
            if !matches!((bytes[1],bytes[2]),(0x71,1)|(0x73,2)) || sha256d(&bytes[..35])[..4] != bytes[35..] {
                return Err("post-quantum reward address is invalid".into());
            }
            let mut recipient = Vec::with_capacity(36);
            recipient.extend_from_slice(&[0x51, 1, 1, bytes[2]]);
            recipient.extend_from_slice(&bytes[3..35]);
            Ok(recipient)
        }
        // HybridAddress preserves both ownership commitments. Spending this
        // recipient requires ECDSA AND ML-DSA-65 at the validating node.
        59 if matches!(network, Network::PqDevnet | Network::Mainnet) => {
            if !matches!((bytes[1],bytes[2]),(0x72,1)|(0x74,2)) || sha256d(&bytes[..55])[..4] != bytes[55..] {
                return Err("hybrid reward address is invalid".into());
            }
            let mut recipient = Vec::with_capacity(56);
            recipient.extend_from_slice(&[0x51, 1, 2, bytes[2]]);
            recipient.extend_from_slice(&bytes[3..55]);
            Ok(recipient)
        }
        _ => Err("reward address has an unsupported encoding".into()),
    }
}

pub struct Rpc {
    endpoint: SocketAddr,
    timeout: Duration,
}

impl Rpc {
    pub fn new(endpoint: SocketAddr, timeout: Duration) -> Self {
        Self { endpoint, timeout }
    }

    pub fn call(&self, command: &str, reply_limit: usize) -> Result<String, String> {
        if command.len() >= MAX_REPLY_BYTES || !command.is_ascii() || command.contains(['\n', '\r'])
        {
            return Err("invalid or oversized RPC command".into());
        }
        let mut stream = TcpStream::connect_timeout(&self.endpoint, self.timeout)
            .map_err(|error| format!("RPC connect to {} failed: {error}", self.endpoint))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        stream
            .write_all(command.as_bytes())
            .and_then(|_| stream.write_all(b"\n"))
            .map_err(|error| format!("RPC write failed: {error}"))?;
        let mut response = Vec::new();
        loop {
            let mut chunk = [0; 8192];
            let count = stream
                .read(&mut chunk)
                .map_err(|error| format!("RPC read failed: {error}"))?;
            if count == 0 {
                return Err("RPC closed without a complete reply".into());
            }
            if response.len().saturating_add(count) > reply_limit.min(MAX_REPLY_BYTES) {
                return Err("RPC reply exceeds configured protocol bound".into());
            }
            response.extend_from_slice(&chunk[..count]);
            if let Some(position) = response.iter().position(|byte| *byte == b'\n') {
                if position + 1 != response.len() {
                    return Err("RPC sent multiple lines".into());
                }
                response.pop();
                if response.last() == Some(&b'\r') {
                    response.pop();
                }
                return String::from_utf8(response).map_err(|_| "RPC reply is not UTF-8".into());
            }
        }
    }

    pub fn status(&self, network: Network) -> Result<NodeStatus, String> {
        let response = self.call("status", 16_384)?;
        let fields = ok_fields(&response)?;
        let expected_genesis = match network {
            Network::Devnet => "000e97cfd8f91b1ea9f9410004191a262ab7c025d51c0370cec497c21f8fbb7b",
            Network::PqDevnet => "000e7c7218eaa3b66870b0457cc01d5e62c1b459ddd0b4319c9dc8e2c138b3ae",
            Network::Mainnet => "000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a",
        };
        if field(&fields, "network")? != network.name()
            || field(&fields, "network_id")? != network.id()
            || field(&fields, "genesis")? != expected_genesis
        {
            return Err("RPC node network identity or genesis mismatch; mining stopped".into());
        }
        Ok(NodeStatus {
            tip: fixed_hex(field(&fields, "bestblockhash")?)?,
            height: number(&fields, "height")?,
        })
    }

    pub fn template(&self, address: &str, network: Network) -> Result<Template, String> {
        let response = self.call(&format!("getblocktemplate {address}"), MAX_REPLY_BYTES)?;
        Template::parse(&response, network, validate_address(address, network)?)
    }

    pub fn submit(&self, block: &[u8]) -> Result<Submission, String> {
        if block.len() > MAX_BLOCK_BYTES {
            return Err("candidate block exceeds RPC size bound".into());
        }
        let response = self.call(&format!("submitblock {}", hex(block)), 16_384)?;
        if let Some(message) = response.strip_prefix("ERR ") {
            // An execution timeout can follow a durable commit. Reconcile
            // this unacknowledged outcome; do not count it or terminate.
            return Err(format!("submission was not acknowledged: {message}"));
        }
        Submission::parse(&response)
            .map_err(|error| format!("submission protocol violation: {error}"))
    }

    pub fn block(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        let response = self.call(&format!("getblock {}", hex(hash)), MAX_REPLY_BYTES)?;
        if response == "ERR not found" || response == "ERR object not found" {
            return Ok(None);
        }
        if let Some(message) = response.strip_prefix("ERR ") {
            return Err(format!("block lookup unavailable: {message}"));
        }
        let value = response
            .strip_prefix("OK ")
            .ok_or("malformed getblock reply")?;
        Ok(Some(unhex(value, MAX_BLOCK_BYTES)?))
    }

    pub fn blockhash(&self, height: u64) -> Result<[u8; 32], String> {
        let response = self.call(&format!("getblockhash {height}"), 256)?;
        let value = response.strip_prefix("OK ").ok_or("getblockhash failed")?;
        fixed_hex(value)
    }
}

#[derive(Debug)]
pub struct NodeStatus {
    pub tip: [u8; 32],
    pub height: u64,
}

fn ok_fields(response: &str) -> Result<BTreeMap<&str, &str>, String> {
    if let Some(message) = response.strip_prefix("ERR ") {
        return Err(format!("node RPC error: {message}"));
    }
    let body = response
        .strip_prefix("OK ")
        .ok_or("RPC reply missing OK/ERR prefix")?;
    let mut fields = BTreeMap::new();
    for item in body.split_ascii_whitespace() {
        let (name, value) = item
            .split_once('=')
            .ok_or("RPC reply contains a non-field")?;
        if name.is_empty() || fields.insert(name, value).is_some() {
            return Err("RPC reply contains an empty or duplicate field".into());
        }
        if fields.len() > 64 {
            return Err("RPC reply has too many fields".into());
        }
    }
    Ok(fields)
}

fn field<'a>(fields: &'a BTreeMap<&str, &str>, name: &str) -> Result<&'a str, String> {
    fields
        .get(name)
        .copied()
        .ok_or_else(|| format!("RPC reply missing {name}"))
}

fn number(fields: &BTreeMap<&str, &str>, name: &str) -> Result<u64, String> {
    field(fields, name)?
        .parse()
        .map_err(|_| format!("invalid {name} in RPC reply"))
}

pub struct Template {
    pub id: [u8; 32],
    pub block: Vec<u8>,
    pub header: [u8; HEADER_BYTES],
    pub target: [u8; 32],
    pub parent: [u8; 32],
    pub height: u64,
    pub min_timestamp: u64,
    pub max_timestamp: u64,
    pub wall_clock: bool,
}

impl Template {
    /// Retimes only this candidate. Header layout, target, transactions and
    /// the node's consensus rules are unchanged. The offset is fixed across
    /// refreshes/restarts; deriving it again per block recreates parent+600.
    pub fn with_clock_offset(mut self, offset: u64, now: u64) -> Result<Self, String> {
        // Retained interim settings must not suppress elapsed time in the
        // permanent wall-clock era advertised by the connected validator.
        if self.wall_clock {
            return Ok(self);
        }
        let timestamp = now
            .checked_sub(offset)
            .ok_or("mining clock offset exceeds wall clock")?
            .max(self.min_timestamp);
        if timestamp > self.max_timestamp {
            return Err("offset mining clock exceeds template time bounds".into());
        }
        self.header[76..84].copy_from_slice(&timestamp.to_le_bytes());
        self.block[..HEADER_BYTES].copy_from_slice(&self.header);
        let mut identity = self.block.clone();
        identity.extend_from_slice(&self.id);
        self.id = sha256d(&identity);
        Ok(self)
    }
    pub fn parse(response: &str, network: Network, recipient: Vec<u8>) -> Result<Self, String> {
        let f = ok_fields(response)?;
        if field(&f, "api")? != API
            || field(&f, "network")? != network.name()
            || field(&f, "network_id")? != network.id()
            || fixed_hex::<4>(field(&f, "network_magic")?)? != network.magic()
        {
            return Err("mining template API or network identity mismatch".into());
        }
        if number(&f, "header_bytes")? != HEADER_BYTES as u64
            || field(&f, "merkle_rule")? != "sha256d-duplicate-last"
            || number(&f, "nonce_min")? != 0
            || number(&f, "nonce_max")? != u64::MAX
        {
            return Err("unsupported header, Merkle, or nonce protocol".into());
        }
        let max_bytes = usize::try_from(number(&f, "max_block_bytes")?)
            .map_err(|_| "block size limit overflow")?;
        if max_bytes == 0 || max_bytes > MAX_BLOCK_BYTES {
            return Err("unexpected block size limit".into());
        }
        let block = unhex(field(&f, "block_hex")?, max_bytes)?;
        if block.len() < 128 {
            return Err("template block is too short".into());
        }
        let header: [u8; HEADER_BYTES] = block[..HEADER_BYTES]
            .try_into()
            .expect("checked block length");
        let height = number(&f, "height")?;
        if height == 0 {
            return Err("a mining template cannot replace genesis".into());
        }
        let parent = fixed_hex(field(&f, "parent")?)?;
        let target = fixed_hex(field(&f, "target")?)?;
        if network == Network::Mainnet && (target == [0; 32] || target > MAINNET_POW_LIMIT) {
            return Err("MAINNET template target is outside the production PoW range".into());
        }
        let timestamp = number(&f, "timestamp")?;
        let min_timestamp = number(&f, "min_timestamp")?;
        let max_timestamp = number(&f, "max_timestamp")?;
        if min_timestamp > max_timestamp
            || timestamp < min_timestamp
            || timestamp > max_timestamp
            || timestamp < number(&f, "parent_timestamp")?
            || timestamp <= number(&f, "median_time_past")?
        {
            return Err("template timestamp violates advertised bounds".into());
        }
        if header[0..4]
            != u32::try_from(number(&f, "header_version")?)
                .map_err(|_| "invalid header version")?
                .to_le_bytes()
            || header[4..12] != height.to_le_bytes()
            || header[12..44] != parent
            || header[76..84] != timestamp.to_le_bytes()
            || header[84..116] != target
            || header[116..124] != 0_u64.to_le_bytes()
        {
            return Err("template fields disagree with canonical header bytes".into());
        }
        let txs = parse_transactions(&block)?;
        if txs.len() as u64
            != number(&f, "selected_transactions")?
                .checked_add(1)
                .ok_or("transaction count overflow")?
            || txs.len() as u64 > number(&f, "max_block_transactions")?
        {
            return Err("template transaction count mismatch".into());
        }
        if merkle_root(&txs) != header[44..76] {
            return Err("template Merkle root mismatch".into());
        }
        let fees = number(&f, "fees")?;
        let subsidy = number(&f, "subsidy")?;
        if network == Network::Mainnet
            && number(&f, "maximum_subsidy")? != mainnet_maximum_subsidy(height)
        {
            return Err(
                "MAINNET template maximum subsidy differs from the monetary schedule".into(),
            );
        }
        let value = subsidy
            .checked_add(fees)
            .ok_or("coinbase arithmetic overflow")?;
        if value != number(&f, "coinbase_value")?
            || subsidy > number(&f, "maximum_subsidy")?
            || number(&f, "coinbase_height")? != height
        {
            return Err("template coinbase accounting mismatch".into());
        }
        if value == 0 {
            check_terminal_coinbase(txs[0], height, network)?;
        } else {
            check_coinbase(txs[0], height, recipient, value)?;
        }
        let fee_entries = field(&f, "transaction_fees")?;
        if txs.len() == 1 {
            if !fee_entries.is_empty() || fees != 0 {
                return Err("unexpected fees without transactions".into());
            }
        } else {
            let mut fee_sum = 0_u64;
            let entries: Vec<_> = fee_entries.split(',').collect();
            if entries.len() != txs.len() - 1 {
                return Err("transaction fee count mismatch".into());
            }
            for (tx, entry) in txs[1..].iter().zip(entries) {
                let (id, fee) = entry
                    .split_once(':')
                    .ok_or("malformed transaction fee entry")?;
                if fixed_hex::<32>(id)? != sha256d(tx) {
                    return Err("transaction fee txid mismatch".into());
                }
                fee_sum = fee_sum
                    .checked_add(fee.parse::<u64>().map_err(|_| "invalid transaction fee")?)
                    .ok_or("fee sum overflow")?;
            }
            if fee_sum != fees {
                return Err("transaction fee sum mismatch".into());
            }
        }
        let revision = number(&f, "revision")?;
        let mut identity = block.clone();
        identity.extend_from_slice(&revision.to_le_bytes());
        identity.extend_from_slice(&network.magic());
        let id = fixed_hex(field(&f, "template_id")?)?;
        if sha256d(&identity) != id {
            return Err("template ID does not match candidate bytes and revision".into());
        }
        let wall_clock = match f.get("timestamp_policy").copied() {
            None | Some("parent-plus-interval") => false,
            Some("wall-clock") => true,
            Some(_) => return Err("unknown template timestamp policy".into()),
        };
        Ok(Self {
            id,
            block,
            header,
            target,
            parent,
            height,
            min_timestamp: min_timestamp.max(number(&f, "parent_timestamp")?).max(
                number(&f, "median_time_past")?
                    .checked_add(1)
                    .ok_or("MTP overflow")?,
            ),
            max_timestamp,
            wall_clock,
        })
    }
}

pub fn parse_transactions(block: &[u8]) -> Result<Vec<&[u8]>, String> {
    if block.len() < 128 {
        return Err("block too short".into());
    }
    let count =
        u32::from_le_bytes(block[124..128].try_into().expect("checked block length")) as usize;
    if count == 0 || count > 20_000 {
        return Err("invalid block transaction count".into());
    }
    let mut offset: usize = 128;
    let mut transactions = Vec::with_capacity(count);
    for _ in 0..count {
        if offset.checked_add(4).is_none_or(|end| end > block.len()) {
            return Err("truncated transaction length".into());
        }
        let len = u32::from_le_bytes(block[offset..offset + 4].try_into().expect("checked slice"))
            as usize;
        offset += 4;
        if len == 0 || offset.checked_add(len).is_none_or(|end| end > block.len()) {
            return Err("truncated transaction".into());
        }
        transactions.push(&block[offset..offset + len]);
        offset += len;
    }
    if offset != block.len() {
        return Err("trailing block bytes".into());
    }
    Ok(transactions)
}

pub fn merkle_root(txs: &[&[u8]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = txs.iter().map(|tx| sha256d(tx)).collect();
    while level.len() > 1 {
        if !level.len().is_multiple_of(2) {
            level.push(*level.last().expect("nonempty Merkle level"));
        }
        level = level
            .chunks_exact(2)
            .map(|pair| {
                let mut bytes = [0; 64];
                bytes[..32].copy_from_slice(&pair[0]);
                bytes[32..].copy_from_slice(&pair[1]);
                sha256d(&bytes)
            })
            .collect();
    }
    level[0]
}

fn check_coinbase(tx: &[u8], height: u64, recipient: Vec<u8>, value: u64) -> Result<(), String> {
    let mut cursor = Cursor {
        bytes: tx,
        offset: 0,
    };
    let _version = cursor.u32()?;
    if cursor.u32()? != 1 || cursor.byte()? != 0 {
        return Err("template coinbase input is not unique/null".into());
    }
    let unlock = cursor.sized()?;
    if unlock.len() < 8 || unlock[..8] != height.to_le_bytes() {
        return Err("coinbase height commitment mismatch".into());
    }
    let _sequence = cursor.u32()?;
    if cursor.u32()? != 1 || cursor.u64()? != value || cursor.sized()? != recipient.as_slice() {
        return Err("coinbase reward does not pay the requested address/value".into());
    }
    let _locktime = cursor.u64()?;
    if cursor.offset != tx.len() {
        return Err("trailing coinbase bytes".into());
    }
    Ok(())
}

/// Validate the only zero-value coinbase representation a node may advertise:
/// one null input committed to the candidate height, no outputs, and no
/// trailing fields. The node remains the consensus authority for whether that
/// representation is active at this height and authenticates the parent-state
/// digest. The miner checks its wire shape and preserves the candidate bytes.
fn check_terminal_coinbase(tx: &[u8], height: u64, network: Network) -> Result<(), String> {
    let mut cursor = Cursor {
        bytes: tx,
        offset: 0,
    };
    let _version = cursor.u32()?;
    if cursor.u32()? != 1 || cursor.byte()? != 0 {
        return Err("template terminal coinbase input is not unique/null".into());
    }
    let unlock = cursor.sized()?;
    let height_bytes = height.to_le_bytes();
    let suffix = unlock
        .strip_prefix(&height_bytes)
        .ok_or("terminal coinbase height commitment mismatch")?;
    const STATE_COMMITMENT_MARKER: &[u8] = b"GAEGIS01";
    let has_state_commitment = network == Network::Mainnet
        && suffix.len() == STATE_COMMITMENT_MARKER.len() + 32
        && suffix.starts_with(STATE_COMMITMENT_MARKER);
    if !suffix.is_empty() && !has_state_commitment {
        return Err("invalid terminal coinbase parent-state commitment".into());
    }
    let _sequence = cursor.u32()?;
    if cursor.u32()? != 0 {
        return Err("terminal coinbase must not contain outputs".into());
    }
    let _locktime = cursor.u64()?;
    if cursor.offset != tx.len() {
        return Err("trailing terminal coinbase bytes".into());
    }
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or("transaction length overflow")?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or("truncated coinbase")?;
        self.offset = end;
        Ok(slice)
    }
    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("sized slice"),
        ))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("sized slice"),
        ))
    }
    fn sized(&mut self) -> Result<&'a [u8], String> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Canonical,
    Side,
    Deferred,
    Duplicate,
    Orphan,
    Capacity,
    InvalidPow,
    InvalidTarget,
    InvalidTimestamp,
    InvalidMerkleRoot,
    InvalidTransactionOrCoinbase,
    InvalidBlock,
    StaleRetryExhausted,
    DurableFailure,
    InternalFailure,
    Shutdown,
}

#[derive(Debug)]
pub struct Submission {
    pub outcome: Outcome,
    pub hash: [u8; 32],
    pub active_tip: Option<[u8; 32]>,
    pub stale_tip: Option<bool>,
}

impl Submission {
    pub fn parse(response: &str) -> Result<Self, String> {
        let f = ok_fields(response)?;
        if field(&f, "api")? != API {
            return Err("submission API version mismatch".into());
        }
        let outcome = match field(&f, "status")? {
            "canonical" => Outcome::Canonical,
            "side" => Outcome::Side,
            "deferred" => Outcome::Deferred,
            "duplicate" => Outcome::Duplicate,
            "orphan" => Outcome::Orphan,
            "capacity" => Outcome::Capacity,
            "invalid_pow" => Outcome::InvalidPow,
            "invalid_target" => Outcome::InvalidTarget,
            "invalid_timestamp" => Outcome::InvalidTimestamp,
            "invalid_merkle_root" => Outcome::InvalidMerkleRoot,
            "invalid_transaction_or_coinbase" => Outcome::InvalidTransactionOrCoinbase,
            "invalid_block" => Outcome::InvalidBlock,
            "stale_retry_exhausted" => Outcome::StaleRetryExhausted,
            "durable_failure" => Outcome::DurableFailure,
            "internal_failure" => Outcome::InternalFailure,
            "shutdown" => Outcome::Shutdown,
            other => return Err(format!("unknown submission status {other}")),
        };
        let active_tip = f
            .get("active_tip")
            .map(|value| fixed_hex(value))
            .transpose()?;
        let stale_tip = f
            .get("stale_tip")
            .map(|value| match *value {
                "0" => Ok::<bool, String>(false),
                "1" => Ok::<bool, String>(true),
                _ => Err("invalid stale_tip".into()),
            })
            .transpose()?;
        if active_tip.is_some() != stale_tip.is_some() {
            return Err("incomplete submission context".into());
        }
        Ok(Self {
            outcome,
            hash: fixed_hex(field(&f, "hash")?)?,
            active_tip,
            stale_tip,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    const MAINNET_BLOCK1_HEADER: &str = "010000000100000000000000000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a13ddec0176e266c5a1654edc20369d10b02a11b3c202d811af7cd89d577062f120f5c56a000000000000000d1e41343ab9c4f3fdb24878d6ce397cff86be3acca7b880f1ac1700c9bb99e81e00000000";

    #[test]
    fn independent_mainnet_header_vector_and_full_width_target() {
        let bytes = unhex(MAINNET_BLOCK1_HEADER, HEADER_BYTES).unwrap();
        assert_eq!(bytes.len(), HEADER_BYTES);
        assert_eq!(
            hex(&sha256d(&bytes)),
            "0000000c1dad9e6eda4f3d7e84a34d392a71daf04d86bbd907262821e8eb119f"
        );
        let mut rebuilt = [0; HEADER_BYTES];
        rebuilt[0..4].copy_from_slice(&1_u32.to_le_bytes());
        rebuilt[4..12].copy_from_slice(&1_u64.to_le_bytes());
        rebuilt[12..44].copy_from_slice(
            &unhex(
                "000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a",
                32,
            )
            .unwrap(),
        );
        rebuilt[44..76].copy_from_slice(
            &unhex(
                "13ddec0176e266c5a1654edc20369d10b02a11b3c202d811af7cd89d577062f1",
                32,
            )
            .unwrap(),
        );
        rebuilt[76..84].copy_from_slice(&1_791_358_240_u64.to_le_bytes());
        rebuilt[84..116].copy_from_slice(
            &unhex(
                "0000000d1e41343ab9c4f3fdb24878d6ce397cff86be3acca7b880f1ac1700c9",
                32,
            )
            .unwrap(),
        );
        rebuilt[116..124].copy_from_slice(&518_560_187_u64.to_le_bytes());
        assert_eq!(rebuilt.to_vec(), bytes);
        let target: [u8; 32] = rebuilt[84..116].try_into().unwrap();
        let digest = sha256d(&rebuilt);
        assert!(digest <= target);
        assert!(digest <= digest);
        let mut below = digest;
        below[31] -= 1;
        assert!(digest > below);
        assert!([0xff; 32] > target);
    }

    #[test]
    fn parser_rejects_unknown_status_and_malformed_fields() {
        assert!(Submission::parse("OK api=gensye-mining-v1 status=surprise hash=0000").is_err());
        assert!(
            Submission::parse("OK api=gensye-mining-v1 api=gensye-mining-v1 status=canonical")
                .is_err()
        );
        assert!(Submission::parse("ERR code=capacity").is_err());
        assert!(unhex("abc", 2).is_err());
        assert!(unhex("zz", 1).is_err());
        assert!(unhex("abcd", 1).is_err());
    }

    /// A deferred reply is a recognized outcome, but it is never canonical or
    /// durable acceptance. The miner must be able to continue without treating
    /// it as an installed block.
    #[test]
    fn deferred_submission_is_recognized_and_carries_its_tip_context() {
        let hash = "11".repeat(32);
        let tip = "22".repeat(32);
        let submission = Submission::parse(&format!(
            "OK api=gensye-mining-v1 status=deferred hash={hash} active_tip={tip} stale_tip=0"
        ))
        .unwrap();
        assert!(matches!(submission.outcome, Outcome::Deferred));
        assert_eq!(hex(&submission.hash), hash);
        assert_eq!(hex(&submission.active_tip.unwrap()), tip);
        assert_eq!(submission.stale_tip, Some(false));
        // A deferred candidate is never the active tip.
        assert_ne!(submission.active_tip, Some(submission.hash));
    }

    #[test]
    fn address_validation_checks_network_and_checksum() {
        let mut payload = vec![0x26];
        payload.extend_from_slice(&[0x42; 20]);
        payload.extend_from_slice(&sha256d(&payload)[..4]);
        let address = bs58::encode(&payload).into_string();
        assert_eq!(
            validate_address(&address, Network::Devnet).unwrap(),
            [0x42; 20]
        );
        assert!(validate_address(&address, Network::Mainnet).is_err());
        payload[24] ^= 1;
        assert!(validate_address(&bs58::encode(payload).into_string(), Network::Devnet).is_err());
    }

    #[test]
    fn classical_reward_address_with_suite_tag_obeys_network_policy() {
        let mut recipient = [0x42; 20];
        recipient[0] = 0x75;
        for network in [Network::Devnet, Network::PqDevnet, Network::Mainnet] {
            let mut payload = vec![network.address_prefix()];
            payload.extend_from_slice(&recipient);
            payload.extend_from_slice(&sha256d(&payload)[..4]);
            let address = bs58::encode(&payload).into_string();
            if network == Network::Mainnet {
                assert_eq!(
                    validate_address(&address, network).unwrap_err(),
                    "JANUS II MAINNET mining requires a PQ-only or hybrid reward address"
                );
            } else {
                assert_eq!(validate_address(&address, network).unwrap(), recipient);
            }

            payload[24] ^= 1;
            let invalid_checksum = bs58::encode(payload).into_string();
            assert!(validate_address(&invalid_checksum, network).is_err());
        }
    }

    #[test]
    fn tagged_suite_reward_address_preserves_the_condition() {
        let mut condition = vec![0x51, 1, 3, 2];
        condition.extend_from_slice(&[0x5a; 64]);
        for network in [Network::PqDevnet, Network::Mainnet] {
            let mut payload = vec![network.address_prefix(), 0x75];
            payload.extend_from_slice(&condition);
            payload.extend_from_slice(&sha256d(&payload)[..4]);
            let address = bs58::encode(payload).into_string();
            assert_eq!(validate_address(&address, network).unwrap(), condition);
        }
    }

    #[test]
    fn pq_devnet_reward_address_maps_to_the_verified_pq_only_commitment() {
        let mut payload = vec![0x76, 0x71, 1];
        payload.extend_from_slice(&[0x5a; 32]);
        payload.extend_from_slice(&sha256d(&payload)[..4]);
        let address = bs58::encode(&payload).into_string();
        let mut expected = vec![0x51, 1, 1, 1];
        expected.extend_from_slice(&[0x5a; 32]);
        assert_eq!(
            validate_address(&address, Network::PqDevnet).unwrap(),
            expected
        );
        assert!(validate_address(&address, Network::Devnet).is_err());
        payload[38] ^= 1;
        assert!(validate_address(&bs58::encode(payload).into_string(), Network::PqDevnet).is_err());
    }

    #[test]
    fn rpc_disconnect_and_wrong_network_fail_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 7];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"status\n");
        });
        let rpc = Rpc::new(endpoint, Duration::from_secs(1));
        assert!(
            rpc.call("status", 1024)
                .unwrap_err()
                .contains("complete reply")
        );
        peer.join().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\n") {
                let mut chunk = [0; 32];
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0, "client closed before completing its request");
                request.extend_from_slice(&chunk[..count]);
            }
            assert_eq!(request, b"status\n");
            stream.write_all(b"OK network=mainnet network_id=gensye-mainnet-v1 genesis=000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a bestblockhash=000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a height=0\n").unwrap();
        });
        let rpc = Rpc::new(endpoint, Duration::from_secs(1));
        let error = rpc.status(Network::Devnet).unwrap_err();
        assert!(error.contains("mismatch"), "unexpected RPC error: {error}");
        peer.join().unwrap();
    }

    // R7_FIXTURE_HELPERS_BEGIN: extracted verbatim by the local edge harness.
    fn receive_submission_request(
        stream: &mut std::net::TcpStream,
        block_bytes: usize,
    ) -> Result<(), String> {
        use std::io::{BufRead, BufReader, Read};
        let expected = format!("submitblock {}\n", "00".repeat(block_bytes));
        let mut request = Vec::new();
        BufReader::new(stream.take(expected.len() as u64 + 1))
            .read_until(b'\n', &mut request)
            .map_err(|error| {
                format!(
                    "request read failed: {error}; received_bytes={}",
                    request.len()
                )
            })?;
        if request.len() > expected.len() {
            return Err(format!(
                "request oversized: received_bytes={}",
                request.len()
            ));
        }
        if request.last() != Some(&b'\n') {
            return Err(format!(
                "request incomplete: received_bytes={}",
                request.len()
            ));
        }
        if request != expected.as_bytes() {
            return Err(format!(
                "submitblock request mismatch: received_bytes={}",
                request.len()
            ));
        }
        Ok(())
    }
    // R7_FIXTURE_HELPERS_END

    #[test]
    fn unknown_submission_status_is_a_protocol_violation() {
        use std::{io::ErrorKind, net::Shutdown, time::Instant};

        const TIMEOUT: Duration = Duration::from_secs(5);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let reply = format!(
            "OK api=gensye-mining-v1 status=unknown hash={}\n",
            "00".repeat(32)
        );
        let parser_error = Submission::parse(reply.trim_end()).unwrap_err();
        assert_eq!(parser_error, "unknown submission status unknown");
        let peer = thread::spawn(move || -> Result<(), String> {
            let deadline = Instant::now() + TIMEOUT;
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return Err("accept deadline exceeded; accepted=false".into());
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => return Err(format!("accept failed: {error}; accepted=false")),
                }
            };
            eprintln!(
                "submission fixture: accepted=true request_complete=false response_sent=false"
            );
            // Windows accepted sockets can inherit the listener's nonblocking mode.
            // Restore blocking I/O before applying bounded read/write timeouts.
            stream
                .set_nonblocking(false)
                .map_err(|e| format!("set accepted stream blocking: {e}"))?;
            stream
                .set_read_timeout(Some(TIMEOUT))
                .map_err(|e| format!("set read timeout: {e}"))?;
            stream
                .set_write_timeout(Some(TIMEOUT))
                .map_err(|e| format!("set write timeout: {e}"))?;
            receive_submission_request(&mut stream, 128)?;
            eprintln!(
                "submission fixture: accepted=true request_complete=true response_sent=false"
            );
            stream
                .write_all(reply.as_bytes())
                .map_err(|e| format!("response write failed: {e}"))?;
            eprintln!("submission fixture: accepted=true request_complete=true response_sent=true");
            stream
                .shutdown(Shutdown::Write)
                .map_err(|e| format!("write shutdown failed: {e}"))?;
            Ok(())
        });
        let result = Rpc::new(endpoint, TIMEOUT).submit(&[0; 128]);
        let client_stage = match &result {
            Err(error) if error.starts_with("submission protocol violation:") => {
                "submission parsing"
            }
            Err(_) => "RPC transport/framing before submission parsing",
            Ok(_) => "unexpected submission success",
        };
        // Log the exact client error before joining, so server failure cannot mask it.
        eprintln!("submission fixture: client_stage={client_stage}; client={result:?}");
        let server = peer.join();
        assert!(
            matches!(&server, Ok(Ok(()))),
            "server={server:?}; client_stage={client_stage}; client={result:?}"
        );
        assert_eq!(
            result.as_ref().err().map(String::as_str),
            Some(format!("submission protocol violation: {parser_error}").as_str()),
            "server={server:?}; client_stage={client_stage}; client={result:?}"
        );
    }

    #[test]
    fn exact_block_framing_and_merkle_root() {
        let tx = b"one";
        let mut block = [0; 124].to_vec();
        block.extend_from_slice(&1_u32.to_le_bytes());
        block.extend_from_slice(&3_u32.to_le_bytes());
        block.extend_from_slice(tx);
        assert_eq!(parse_transactions(&block).unwrap(), vec![tx.as_slice()]);
        assert_eq!(merkle_root(&[tx]), sha256d(tx));
        block.push(0);
        assert!(parse_transactions(&block).is_err());
    }

    #[test]
    fn template_rejects_mutated_network_reward_and_candidate_bytes() {
        let parent =
            fixed_hex::<32>("000e97cfd8f91b1ea9f9410004191a262ab7c025d51c0370cec497c21f8fbb7b")
                .unwrap();
        let target =
            fixed_hex::<32>("000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                .unwrap();
        let recipient = vec![0x42; 20];
        let mut coinbase = Vec::new();
        coinbase.extend_from_slice(&1_u32.to_le_bytes());
        coinbase.extend_from_slice(&1_u32.to_le_bytes());
        coinbase.push(0);
        coinbase.extend_from_slice(&8_u32.to_le_bytes());
        coinbase.extend_from_slice(&1_u64.to_le_bytes());
        coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
        coinbase.extend_from_slice(&1_u32.to_le_bytes());
        coinbase.extend_from_slice(&5_000_000_000_u64.to_le_bytes());
        coinbase.extend_from_slice(&20_u32.to_le_bytes());
        coinbase.extend_from_slice(&recipient);
        coinbase.extend_from_slice(&0_u64.to_le_bytes());
        let mut block = Vec::new();
        block.extend_from_slice(&1_u32.to_le_bytes());
        block.extend_from_slice(&1_u64.to_le_bytes());
        block.extend_from_slice(&parent);
        block.extend_from_slice(&sha256d(&coinbase));
        block.extend_from_slice(&1_767_226_200_u64.to_le_bytes());
        block.extend_from_slice(&target);
        block.extend_from_slice(&0_u64.to_le_bytes());
        block.extend_from_slice(&1_u32.to_le_bytes());
        block.extend_from_slice(&(coinbase.len() as u32).to_le_bytes());
        block.extend_from_slice(&coinbase);
        let mut identity = block.clone();
        identity.extend_from_slice(&1_u64.to_le_bytes());
        identity.extend_from_slice(b"GDEV");
        let response = format!(
            "OK api=gensye-mining-v1 network=devnet network_id=gensye-devnet-v0.1 network_magic=47444556 template_id={} revision=1 parent={} height=1 header_version=1 header_bytes=124 target={} parent_timestamp=1767225600 median_time_past=1767225600 min_timestamp=1767225601 max_timestamp=18446744073709551615 timestamp=1767226200 coinbase_height=1 maximum_subsidy=5000000000 subsidy=5000000000 fees=0 coinbase_value=5000000000 max_block_bytes=4000000 max_block_transactions=4096 selected_transactions=0 transaction_fees= merkle_rule=sha256d-duplicate-last nonce_min=0 nonce_max=18446744073709551615 block_hex={}",
            hex(&sha256d(&identity)),
            hex(&parent),
            hex(&target),
            hex(&block)
        );
        assert!(Template::parse(&response, Network::Devnet, recipient.clone()).is_ok());
        let recovered = response.replace("block_hex=", "timestamp_policy=wall-clock block_hex=");
        let template = Template::parse(&recovered, Network::Devnet, recipient.clone()).unwrap();
        let bytes = template.block.clone();
        assert_eq!(
            template.with_clock_offset(u64::MAX, 0).unwrap().block,
            bytes
        );
        let unknown = response.replace("block_hex=", "timestamp_policy=unknown block_hex=");
        assert!(Template::parse(&unknown, Network::Devnet, recipient.clone()).is_err());
        assert!(Template::parse(&response, Network::Mainnet, recipient.clone()).is_err());
        assert!(Template::parse(&response, Network::Devnet, vec![0x43; 20]).is_err());
        assert!(
            Template::parse(
                &response.replace("coinbase_value=5000000000", "coinbase_value=5000000001"),
                Network::Devnet,
                recipient.clone()
            )
            .is_err()
        );
        assert!(
            Template::parse(
                &response.replace("nonce_min=0", "nonce_min=1"),
                Network::Devnet,
                recipient.clone()
            )
            .is_err()
        );
        assert!(
            Template::parse(
                &response.replace("revision=1", "revision=2"),
                Network::Devnet,
                recipient.clone()
            )
            .is_err()
        );
        let shortened = response.replace(&format!("block_hex={}", hex(&block)), "block_hex=00");
        assert!(Template::parse(&shortened, Network::Devnet, recipient).is_err());
    }

    fn terminal_zero_reward_response(network: Network, state_commitment: &[u8]) -> String {
        let parent =
            fixed_hex::<32>("000e97cfd8f91b1ea9f9410004191a262ab7c025d51c0370cec497c21f8fbb7b")
                .unwrap();
        let target = MAINNET_POW_LIMIT;
        let height = 3_519_981_u64;
        let mut coinbase = Vec::new();
        coinbase.extend_from_slice(&1_u32.to_le_bytes());
        coinbase.extend_from_slice(&1_u32.to_le_bytes());
        coinbase.push(0);
        coinbase.extend_from_slice(&(8 + state_commitment.len() as u32).to_le_bytes());
        coinbase.extend_from_slice(&height.to_le_bytes());
        coinbase.extend_from_slice(state_commitment);
        coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
        coinbase.extend_from_slice(&0_u32.to_le_bytes());
        coinbase.extend_from_slice(&0_u64.to_le_bytes());
        let mut block = Vec::new();
        block.extend_from_slice(&1_u32.to_le_bytes());
        block.extend_from_slice(&height.to_le_bytes());
        block.extend_from_slice(&parent);
        block.extend_from_slice(&sha256d(&coinbase));
        block.extend_from_slice(&1_767_226_200_u64.to_le_bytes());
        block.extend_from_slice(&target);
        block.extend_from_slice(&0_u64.to_le_bytes());
        block.extend_from_slice(&1_u32.to_le_bytes());
        block.extend_from_slice(&(coinbase.len() as u32).to_le_bytes());
        block.extend_from_slice(&coinbase);
        let mut identity = block.clone();
        identity.extend_from_slice(&1_u64.to_le_bytes());
        identity.extend_from_slice(&network.magic());
        format!(
            "OK api=gensye-mining-v1 network={} network_id={} network_magic={} template_id={} revision=1 parent={} height={height} header_version=1 header_bytes=124 target={} parent_timestamp=1767225600 median_time_past=1767225600 min_timestamp=1767225601 max_timestamp=18446744073709551615 timestamp=1767226200 coinbase_height={height} maximum_subsidy=0 subsidy=0 fees=0 coinbase_value=0 max_block_bytes=4000000 max_block_transactions=4096 selected_transactions=0 transaction_fees= merkle_rule=sha256d-duplicate-last nonce_min=0 nonce_max=18446744073709551615 block_hex={}",
            network.name(),
            network.id(),
            hex(&network.magic()),
            hex(&sha256d(&identity)),
            hex(&parent),
            hex(&target),
            hex(&block)
        )
    }

    #[test]
    fn terminal_mainnet_template_accepts_parent_state_commitment() {
        let mut commitment = b"GAEGIS01".to_vec();
        commitment.extend_from_slice(&[0x57; 32]);
        let response = terminal_zero_reward_response(Network::Mainnet, &commitment);
        let result = Template::parse(&response, Network::Mainnet, vec![0x42; 20]);
        assert!(result.is_ok(), "{}", result.err().unwrap_or_default());

        let response = terminal_zero_reward_response(Network::Devnet, &commitment);
        assert!(Template::parse(&response, Network::Devnet, vec![0x42; 20]).is_err());
        let response = terminal_zero_reward_response(Network::Mainnet, &commitment[..39]);
        assert!(Template::parse(&response, Network::Mainnet, vec![0x42; 20]).is_err());
        commitment[0] = b'X';
        let response = terminal_zero_reward_response(Network::Mainnet, &commitment);
        assert!(Template::parse(&response, Network::Mainnet, vec![0x42; 20]).is_err());
    }

    #[test]
    fn terminal_zero_reward_template_is_accepted_without_a_recipient_output() {
        let height = 3_519_981_u64;
        let response = terminal_zero_reward_response(Network::Devnet, &[]);
        assert!(Template::parse(&response, Network::Devnet, vec![0x42; 20]).is_ok());

        let wrong_height = response.replace(
            &format!("coinbase_height={height}"),
            "coinbase_height=3519982",
        );
        assert!(Template::parse(&wrong_height, Network::Devnet, vec![0x42; 20]).is_err());
    }
}
