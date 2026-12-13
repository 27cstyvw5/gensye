use super::{Error, Result, total};
use crate::post_quantum::{classify_output_ownership, decode_receiver};
use crate::{Address, Amount, Hash256, NetworkParams, OutPoint, TxOutput, UtxoEntry};
use std::collections::BTreeSet;
use std::fmt::Write;

pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PAYMENTS: usize = 8192;
pub const MAX_COINS: usize = 4096;
const MAX_RECIPIENT: usize = 68;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payment {
    pub id: Option<String>,
    pub output: TxOutput,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeePolicy {
    pub per_transaction: u64,
    pub per_1000_bytes: u64,
    pub max_total: u64,
    /// Maximum explicitly approved overpayment when omitting change.
    pub max_no_change_excess: u64,
}

impl FeePolicy {
    pub fn minimum(self, bytes: usize) -> Result<u64> {
        let scaled = u128::from(self.per_1000_bytes) * bytes as u128;
        let fee = u64::try_from(scaled.div_ceil(1000)).map_err(|_| Error::Money("fee rate"))?;
        Ok(self.per_transaction.max(fee))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub network: String,
    pub magic: [u8; 4],
    pub fee: FeePolicy,
    pub change: Vec<u8>,
    pub recipient_limit: usize,
    pub payments: Vec<Payment>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Coin {
    pub point: OutPoint,
    pub entry: UtxoEntry,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Funding {
    pub network: String,
    pub magic: [u8; 4],
    pub tip: Hash256,
    pub spend_height: u64,
    pub owners: BTreeSet<Vec<u8>>,
    pub coins: Vec<Coin>,
}

fn lines(text: &str) -> Result<impl Iterator<Item = &str>> {
    if text.len() > MAX_FILE_BYTES || !text.is_ascii() {
        return Err(Error::Resource("offline document bytes"));
    }
    Ok(text.lines())
}

fn fields<'a, const N: usize>(line: Option<&'a str>, tag: &str) -> Result<[&'a str; N]> {
    let mut fields = line
        .ok_or(Error::Format("missing line"))?
        .split_ascii_whitespace();
    if fields.next() != Some(tag) {
        return Err(Error::Format("line tag"));
    }
    let mut out = [""; N];
    for value in &mut out {
        *value = fields.next().ok_or(Error::Format("missing field"))?;
    }
    if fields.next().is_some() {
        return Err(Error::Format("extra field"));
    }
    Ok(out)
}

fn integer(s: &str) -> Result<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Format("base-10 integer"));
    }
    s.parse().map_err(|_| Error::Money("integer overflow"))
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 15)]));
    }
    out
}

pub fn decode_hex(s: &str, max_bytes: usize) -> Result<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) || s.len() / 2 > max_bytes {
        return Err(Error::Format("hex length"));
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            if !p.iter().all(u8::is_ascii_hexdigit) {
                return Err(Error::Format("hex digit"));
            }
            let x = std::str::from_utf8(p).map_err(|_| Error::Format("hex"))?;
            u8::from_str_radix(x, 16).map_err(|_| Error::Format("hex"))
        })
        .collect()
}

pub fn decode_recipient(s: &str, params: &NetworkParams) -> Result<Vec<u8>> {
    let r = if let Some(raw) = s.strip_prefix("h:") {
        decode_hex(raw, MAX_RECIPIENT)?
    } else if let Some(addr) = s.strip_prefix("a:") {
        if addr.len() > 256 {
            return Err(Error::Format("address length"));
        }
        if let Ok(pq) = decode_receiver(addr, params.address_prefix) {
            pq.recipient()
        } else {
            Address::decode(addr, params.address_prefix)
                .map_err(|_| Error::Format("address or network"))?
                .public_key_hash()
                .as_bytes()
                .to_vec()
        }
    } else {
        return Err(Error::Format("recipient prefix"));
    };
    classify_output_ownership(&r).map_err(|_| Error::Ownership)?;
    Ok(r)
}

fn identity(line: Option<&str>, params: &NetworkParams) -> Result<(String, [u8; 4])> {
    let [id, magic] = fields(line, "network")?;
    let magic: [u8; 4] = decode_hex(magic, 4)?
        .try_into()
        .map_err(|_| Error::Network)?;
    if id != params.network_id || magic != params.magic {
        return Err(Error::Network);
    }
    Ok((id.into(), magic))
}

impl Manifest {
    pub fn parse(text: &str, params: &NetworkParams) -> Result<Self> {
        let mut lines = lines(text)?;
        if lines.next() != Some("GENSYE-MULTIPLEX-V1") {
            return Err(Error::Format("manifest version"));
        }
        let (network, magic) = identity(lines.next(), params)?;
        let [base, rate, cap, excess] = fields(lines.next(), "fee")?;
        let fee = FeePolicy {
            per_transaction: integer(base)?,
            per_1000_bytes: integer(rate)?,
            max_total: integer(cap)?,
            max_no_change_excess: integer(excess)?,
        };
        let [change] = fields(lines.next(), "change")?;
        let change = decode_recipient(change, params)?;
        let [limit] = fields(lines.next(), "recipient-limit")?;
        let recipient_limit =
            usize::try_from(integer(limit)?).map_err(|_| Error::Resource("recipient limit"))?;
        let mut payments = Vec::new();
        for line in lines {
            if payments.len() >= MAX_PAYMENTS {
                return Err(Error::Resource("manifest payments"));
            }
            let [id, amount, to] = fields(Some(line), "pay")?;
            if id.len() > 96 {
                return Err(Error::Format("payment identifier"));
            }
            payments.push(Payment {
                id: (id != "-").then(|| id.to_owned()),
                output: TxOutput {
                    value: Amount::from_base_units(integer(amount)?),
                    recipient: decode_recipient(to, params)?,
                },
            });
        }
        let manifest = Self {
            network,
            magic,
            fee,
            change,
            recipient_limit,
            payments,
        };
        manifest.check(params)?;
        Ok(manifest)
    }

    pub fn canonical(&self) -> String {
        let mut out = format!(
            "GENSYE-MULTIPLEX-V1\nnetwork {} {}\nfee {} {} {} {}\nchange h:{}\nrecipient-limit {}\n",
            self.network,
            hex(&self.magic),
            self.fee.per_transaction,
            self.fee.per_1000_bytes,
            self.fee.max_total,
            self.fee.max_no_change_excess,
            hex(&self.change),
            self.recipient_limit
        );
        for p in &self.payments {
            writeln!(
                out,
                "pay {} {} h:{}",
                p.id.as_deref().unwrap_or("-"),
                p.output.value.as_base_units(),
                hex(&p.output.recipient)
            )
            .unwrap();
        }
        out
    }

    pub(crate) fn check(&self, params: &NetworkParams) -> Result<()> {
        if self.network != params.network_id || self.magic != params.magic {
            return Err(Error::Network);
        }
        if self.payments.is_empty() {
            return Err(Error::Format("empty manifest"));
        }
        if self.payments.len() > MAX_PAYMENTS
            || self.recipient_limit == 0
            || self.recipient_limit > params.max_transaction_outputs
        {
            return Err(Error::Resource("recipient count"));
        }
        let cap = params.max_money.as_base_units();
        if self.fee.max_total > cap
            || self.fee.per_transaction > self.fee.max_total
            || self.fee.max_no_change_excess > self.fee.max_total
        {
            return Err(Error::Money("fee authorization"));
        }
        let mut ids = BTreeSet::new();
        let mut sum = 0;
        for p in &self.payments {
            if let Some(id) = &p.id {
                if id.is_empty()
                    || id == "-"
                    || id.len() > 96
                    || !id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
                {
                    return Err(Error::Format("payment identifier"));
                }
                if !ids.insert(id) {
                    return Err(Error::Duplicate("payment identifier"));
                }
            }
            let value = p.output.value.as_base_units();
            if value == 0 {
                return Err(Error::Money("recipient amount"));
            }
            sum = total(sum, value, cap)?;
        }
        Ok(())
    }
}

impl Funding {
    pub fn parse(text: &str, params: &NetworkParams) -> Result<Self> {
        let mut lines = lines(text)?;
        if lines.next() != Some("GENSYE-MULTIPLEX-FUNDING-V1") {
            return Err(Error::Format("funding version"));
        }
        let (network, magic) = identity(lines.next(), params)?;
        let [tip, height] = fields(lines.next(), "context")?;
        let tip = Hash256::from_hex(tip).map_err(|_| Error::Format("tip hash"))?;
        let spend_height = integer(height)?;
        let mut owners = BTreeSet::new();
        let mut coins = Vec::new();
        for line in lines {
            if line.starts_with("owner ") {
                let [r] = fields(Some(line), "owner")?;
                if owners.len() >= MAX_COINS {
                    return Err(Error::Resource("owner count"));
                }
                if !owners.insert(decode_recipient(r, params)?) {
                    return Err(Error::Duplicate("owner"));
                }
            } else {
                let [txid, index, amount, created, coinbase, r] = fields(Some(line), "coin")?;
                if coins.len() >= MAX_COINS {
                    return Err(Error::Resource("funding count"));
                }
                let point = OutPoint {
                    txid: Hash256::from_hex(txid)
                        .map_err(|_| Error::Format("funding transaction id"))?,
                    output_index: u32::try_from(integer(index)?)
                        .map_err(|_| Error::Format("output index"))?,
                };
                let is_coinbase = match coinbase {
                    "0" => false,
                    "1" => true,
                    _ => return Err(Error::Format("coinbase flag")),
                };
                coins.push(Coin {
                    point,
                    entry: UtxoEntry {
                        output: TxOutput {
                            value: Amount::from_base_units(integer(amount)?),
                            recipient: decode_recipient(r, params)?,
                        },
                        block_height: integer(created)?,
                        is_coinbase,
                    },
                });
            }
        }
        let result = Self {
            network,
            magic,
            tip,
            spend_height,
            owners,
            coins,
        };
        result.check(params)?;
        Ok(result)
    }

    pub fn canonical(&self) -> String {
        let mut out = format!(
            "GENSYE-MULTIPLEX-FUNDING-V1\nnetwork {} {}\ncontext {} {}\n",
            self.network,
            hex(&self.magic),
            self.tip,
            self.spend_height
        );
        for owner in &self.owners {
            writeln!(out, "owner h:{}", hex(owner)).unwrap();
        }
        let mut coins: Vec<_> = self.coins.iter().collect();
        coins.sort_by(|x, y| x.point.cmp(&y.point));
        for c in coins {
            writeln!(
                out,
                "coin {} {} {} {} {} h:{}",
                c.point.txid,
                c.point.output_index,
                c.entry.output.value.as_base_units(),
                c.entry.block_height,
                u8::from(c.entry.is_coinbase),
                hex(&c.entry.output.recipient)
            )
            .unwrap();
        }
        out
    }

    pub(crate) fn check(&self, params: &NetworkParams) -> Result<()> {
        if self.network != params.network_id || self.magic != params.magic {
            return Err(Error::Network);
        }
        if self.spend_height == 0 || self.tip == Hash256::ZERO {
            return Err(Error::Format("funding context"));
        }
        if self.owners.len() > MAX_COINS || self.coins.len() > MAX_COINS {
            return Err(Error::Resource("funding count"));
        }
        for owner in &self.owners {
            classify_output_ownership(owner).map_err(|_| Error::Ownership)?;
        }
        let mut seen = BTreeSet::new();
        for c in &self.coins {
            if !seen.insert(&c.point) {
                return Err(Error::Duplicate("funding input"));
            }
            if !self.owners.contains(&c.entry.output.recipient) {
                return Err(Error::Ownership);
            }
            if c.entry.output.value == Amount::ZERO || c.entry.output.value > params.max_money {
                return Err(Error::Money("funding value"));
            }
            if c.entry.block_height >= self.spend_height {
                return Err(Error::Format("unconfirmed funding input"));
            }
        }
        Ok(())
    }
}
