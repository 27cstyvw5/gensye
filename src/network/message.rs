use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{Block, DevnetPolicy, Hash256, NetworkParams, Transaction};

use super::{
    discovery::normalize_socket_addr,
    objects::{ObjectDecodeError, Reader, decode_block, decode_transaction, encode_block},
};

pub const NETWORK_PROTOCOL_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum InventoryKind {
    Transaction = 1,
    Block = 2,
}

impl TryFrom<u8> for InventoryKind {
    type Error = MessageError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Transaction),
            2 => Ok(Self::Block),
            _ => Err(MessageError::UnknownInventoryKind(value)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryItem {
    pub kind: InventoryKind,
    pub hash: Hash256,
}

/// One address announcement in the capability-gated `addr` extension.
///
/// The timestamp is advisory and is never trusted for sibling selection,
/// expiry, or consensus. Receivers use their own clock for retention.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PeerAddress {
    pub address: SocketAddr,
    pub timestamp: u64,
}

impl PeerAddress {
    pub fn new(address: SocketAddr, timestamp: u64) -> Self {
        Self {
            address: normalize_socket_addr(address),
            timestamp,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionMessage {
    pub protocol_version: u16,
    pub network_id: String,
    pub genesis_hash: Hash256,
    pub height: u64,
    pub best_hash: Hash256,
    pub node_id: u64,
    pub services: u64,
    /// Present exactly when this network has an active PQ consensus profile.
    /// It binds the peer handshake to the corresponding consensus rules.
    pub pq_consensus_profile: Option<Hash256>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Message {
    Version(VersionMessage),
    VerAck,
    Ping(u64),
    Pong(u64),
    Inv(Vec<InventoryItem>),
    GetData(Vec<InventoryItem>),
    Transaction(Transaction),
    Block(Block),
    GetBlocks {
        locator: Vec<Hash256>,
        stop: Hash256,
    },
    NotFound(Vec<InventoryItem>),
    /// Version-1 extension, only sent to peers advertising
    /// [`super::discovery::SERVICE_ADDR_RELAY_V1`].
    Addr(Vec<PeerAddress>),
    /// Version-2 optional request for one bounded address sample. This is
    /// sent only after both sides advertise `SERVICE_ADDR_EXCHANGE_V2`.
    GetAddr,
    /// Optional discovery framing. Never sent without SERVICE_DHT_V1 negotiation.
    Dht(super::dht::DhtPacket),
}

impl Message {
    pub fn message_type(&self) -> u8 {
        match self {
            Self::Version(_) => 1,
            Self::VerAck => 2,
            Self::Ping(_) => 3,
            Self::Pong(_) => 4,
            Self::Inv(_) => 5,
            Self::GetData(_) => 6,
            Self::Transaction(_) => 7,
            Self::Block(_) => 8,
            Self::GetBlocks { .. } => 9,
            Self::NotFound(_) => 10,
            Self::Addr(_) => 11,
            Self::GetAddr => 12,
            Self::Dht(_) => 13,
        }
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        self.encode_payload_for_params(None)
    }

    pub fn encode_payload_for_params(&self, params: Option<&NetworkParams>) -> Vec<u8> {
        let mut output = Vec::new();
        match self {
            Self::Version(version) => {
                output.extend_from_slice(&version.protocol_version.to_le_bytes());
                put_bytes(&mut output, version.network_id.as_bytes());
                output.extend_from_slice(version.genesis_hash.as_bytes());
                output.extend_from_slice(&version.height.to_le_bytes());
                output.extend_from_slice(version.best_hash.as_bytes());
                output.extend_from_slice(&version.node_id.to_le_bytes());
                output.extend_from_slice(&version.services.to_le_bytes());
                if params
                    .and_then(NetworkParams::post_quantum_consensus_profile)
                    .is_some()
                {
                    // An active PQ profile must carry exactly one fixed hash.
                    // Absence is therefore not a legacy bypass.
                    output.extend_from_slice(
                        version
                            .pq_consensus_profile
                            .as_ref()
                            .expect("active PQ Version requires consensus profile")
                            .as_bytes(),
                    );
                }
            }
            Self::VerAck => {}
            Self::Ping(nonce) | Self::Pong(nonce) => {
                output.extend_from_slice(&nonce.to_le_bytes());
            }
            Self::Inv(items) | Self::GetData(items) | Self::NotFound(items) => {
                put_items(&mut output, items);
            }
            Self::Transaction(transaction) => {
                output.extend_from_slice(&transaction.consensus_encode())
            }
            Self::Block(block) => output.extend_from_slice(&encode_block(block)),
            Self::GetBlocks { locator, stop } => {
                put_len(&mut output, locator.len());
                for hash in locator {
                    output.extend_from_slice(hash.as_bytes());
                }
                output.extend_from_slice(stop.as_bytes());
            }
            Self::Addr(addresses) => {
                put_len(&mut output, addresses.len());
                for entry in addresses {
                    match entry.address.ip() {
                        IpAddr::V4(ip) => {
                            output.push(4);
                            output.extend_from_slice(&ip.octets());
                        }
                        IpAddr::V6(ip) => {
                            output.push(6);
                            output.extend_from_slice(&ip.octets());
                        }
                    }
                    output.extend_from_slice(&entry.address.port().to_le_bytes());
                    output.extend_from_slice(&entry.timestamp.to_le_bytes());
                }
            }
            Self::GetAddr => {}
            Self::Dht(packet) => output.extend_from_slice(&packet.encode()),
        }
        output
    }

    pub fn decode(
        message_type: u8,
        payload: &[u8],
        params: &NetworkParams,
        policy: &DevnetPolicy,
    ) -> Result<Self, MessageError> {
        let mut reader = Reader::new(payload);
        let message = match message_type {
            1 => {
                let protocol_version = reader.u16()?;
                let network_id = String::from_utf8(reader.bytes(64)?.to_vec())
                    .map_err(|_| MessageError::InvalidUtf8)?;
                let genesis_hash = reader.hash()?;
                let height = reader.u64()?;
                let best_hash = reader.hash()?;
                let node_id = reader.u64()?;
                let services = reader.u64()?;
                let pq_consensus_profile = if params.post_quantum_consensus_profile().is_some() {
                    Some(reader.hash()?)
                } else {
                    None
                };
                reader.finish()?;
                Self::Version(VersionMessage {
                    protocol_version,
                    network_id,
                    genesis_hash,
                    height,
                    best_hash,
                    node_id,
                    services,
                    pq_consensus_profile,
                })
            }
            2 => {
                reader.finish()?;
                Self::VerAck
            }
            3 | 4 => {
                let nonce = reader.u64()?;
                reader.finish()?;
                if message_type == 3 {
                    Self::Ping(nonce)
                } else {
                    Self::Pong(nonce)
                }
            }
            5 | 6 | 10 => {
                let items = read_items(&mut reader, policy.max_inventory_items)?;
                reader.finish()?;
                match message_type {
                    5 => Self::Inv(items),
                    6 => Self::GetData(items),
                    _ => Self::NotFound(items),
                }
            }
            7 => Self::Transaction(decode_transaction(payload, params)?),
            8 => Self::Block(decode_block(payload, params, policy)?),
            9 => {
                let count = reader.count(policy.max_inventory_items)?;
                let mut locator = Vec::with_capacity(count);
                for _ in 0..count {
                    locator.push(reader.hash()?);
                }
                let stop = reader.hash()?;
                reader.finish()?;
                Self::GetBlocks { locator, stop }
            }
            11 => {
                let count = reader.count(policy.max_addr_message_entries)?;
                let mut addresses = Vec::with_capacity(count);
                for _ in 0..count {
                    let family = reader.u8()?;
                    let ip = match family {
                        4 => {
                            let bytes = reader.take(4)?;
                            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
                        }
                        6 => {
                            let bytes = reader.take(16)?;
                            IpAddr::V6(Ipv6Addr::from(
                                <[u8; 16]>::try_from(bytes).expect("fixed IPv6 slice"),
                            ))
                        }
                        _ => return Err(MessageError::InvalidAddressFamily(family)),
                    };
                    let port = reader.u16()?;
                    let timestamp = reader.u64()?;
                    // Validate the canonical address, because an IPv4-mapped
                    // IPv6 input is normalized by PeerAddress::new. Checking
                    // the pre-normalization IPv6 form could otherwise admit a
                    // mapped unspecified or multicast IPv4 address.
                    let address = normalize_socket_addr(SocketAddr::new(ip, port));
                    if address.port() == 0
                        || address.ip().is_unspecified()
                        || address.ip().is_multicast()
                    {
                        return Err(MessageError::InvalidPeerAddress);
                    }
                    addresses.push(PeerAddress::new(address, timestamp));
                }
                reader.finish()?;
                Self::Addr(addresses)
            }
            12 => {
                reader.finish()?;
                Self::GetAddr
            }
            13 => Self::Dht(super::dht::DhtPacket::decode(payload).map_err(|e| MessageError::Discovery(e.to_string()))?),
            other => return Err(MessageError::UnknownMessageType(other)),
        };
        Ok(message)
    }
}

fn put_len(output: &mut Vec<u8>, length: usize) {
    let length = u32::try_from(length).expect("local message collection exceeds u32");
    output.extend_from_slice(&length.to_le_bytes());
}

fn put_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    put_len(output, bytes.len());
    output.extend_from_slice(bytes);
}

fn put_items(output: &mut Vec<u8>, items: &[InventoryItem]) {
    put_len(output, items.len());
    for item in items {
        output.push(item.kind as u8);
        output.extend_from_slice(item.hash.as_bytes());
    }
}

fn read_items(reader: &mut Reader<'_>, maximum: usize) -> Result<Vec<InventoryItem>, MessageError> {
    let count = reader.count(maximum)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(InventoryItem {
            kind: InventoryKind::try_from(reader.u8()?)?,
            hash: reader.hash()?,
        });
    }
    Ok(items)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MessageError {
    Discovery(String),
    Object(ObjectDecodeError),
    UnknownMessageType(u8),
    UnknownInventoryKind(u8),
    InvalidUtf8,
    InvalidAddressFamily(u8),
    InvalidPeerAddress,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(error) => write!(f, "discovery decode failed: {error}"),
            Self::Object(error) => write!(f, "object decode failed: {error}"),
            Self::UnknownMessageType(kind) => write!(f, "unknown message type {kind}"),
            Self::UnknownInventoryKind(kind) => write!(f, "unknown inventory kind {kind}"),
            Self::InvalidUtf8 => f.write_str("network identity is not UTF-8"),
            Self::InvalidAddressFamily(family) => {
                write!(f, "unknown peer address family {family}")
            }
            Self::InvalidPeerAddress => f.write_str("peer address is not dialable"),
        }
    }
}

impl std::error::Error for MessageError {}

impl From<ObjectDecodeError> for MessageError {
    fn from(error: ObjectDecodeError) -> Self {
        Self::Object(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_extension_round_trips_ipv4_and_ipv6() {
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        let message = Message::Addr(vec![
            PeerAddress::new("203.0.113.7:18444".parse().unwrap(), 1_700_000_000),
            PeerAddress::new("[2001:db8::7]:18444".parse().unwrap(), 1_700_000_001),
            PeerAddress::new("[::ffff:198.51.100.9]:18444".parse().unwrap(), 0),
        ]);
        let payload = message.encode_payload();
        let decoded = Message::decode(message.message_type(), &payload, &params, &policy).unwrap();
        let Message::Addr(entries) = decoded else {
            panic!("expected Addr");
        };
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].address, "203.0.113.7:18444".parse().unwrap());
        assert_eq!(entries[1].address, "[2001:db8::7]:18444".parse().unwrap());
        // IPv4-mapped IPv6 normalizes to IPv4 at the boundary.
        assert_eq!(entries[2].address, "198.51.100.9:18444".parse().unwrap());
    }

    #[test]
    fn addr_extension_rejects_zero_port_and_oversized_counts() {
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy {
            max_addr_message_entries: 2,
            ..DevnetPolicy::default()
        };
        let mut invalid = Vec::new();
        invalid.extend_from_slice(&1_u32.to_le_bytes());
        invalid.push(4);
        invalid.extend_from_slice(&[203, 0, 113, 1]);
        invalid.extend_from_slice(&0_u16.to_le_bytes());
        invalid.extend_from_slice(&0_u64.to_le_bytes());
        assert!(matches!(
            Message::decode(11, &invalid, &params, &policy),
            Err(MessageError::Object(ObjectDecodeError::TrailingBytes))
                | Err(MessageError::InvalidPeerAddress)
        ));

        // A mapped IPv6 wire address must be validated after it canonicalizes
        // to IPv4, otherwise this encodes the invalid IPv4 multicast address
        // 224.0.0.1 behind an apparently valid IPv6 representation.
        let mut mapped_multicast = Vec::new();
        mapped_multicast.extend_from_slice(&1_u32.to_le_bytes());
        mapped_multicast.push(6);
        mapped_multicast
            .extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 224, 0, 0, 1]);
        mapped_multicast.extend_from_slice(&18_444_u16.to_le_bytes());
        mapped_multicast.extend_from_slice(&0_u64.to_le_bytes());
        assert!(matches!(
            Message::decode(11, &mapped_multicast, &params, &policy),
            Err(MessageError::InvalidPeerAddress)
        ));

        let mut oversized = Vec::new();
        oversized.extend_from_slice(&3_u32.to_le_bytes());
        assert!(matches!(
            Message::decode(11, &oversized, &params, &policy),
            Err(MessageError::Object(ObjectDecodeError::CountExceeded))
        ));
    }

    #[test]
    fn getaddr_is_empty_and_rejects_trailing_bytes() {
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        assert_eq!(Message::GetAddr.encode_payload(), Vec::<u8>::new());
        assert_eq!(
            Message::decode(12, &[], &params, &policy),
            Ok(Message::GetAddr)
        );
        assert!(matches!(
            Message::decode(12, &[0], &params, &policy),
            Err(MessageError::Object(ObjectDecodeError::TrailingBytes))
        ));
    }

    #[test]
    fn pq_version_profile_is_required_and_non_pq_version_format_is_unchanged() {
        let policy = DevnetPolicy::default();
        let pq = NetworkParams::post_quantum_devnet();
        let version = VersionMessage {
            protocol_version: NETWORK_PROTOCOL_VERSION,
            network_id: pq.network_id.to_owned(),
            genesis_hash: Hash256::ZERO,
            height: 0,
            best_hash: Hash256::ZERO,
            node_id: 7,
            services: 1,
            pq_consensus_profile: pq.post_quantum_consensus_profile(),
        };
        let payload = Message::Version(version.clone()).encode_payload_for_params(Some(&pq));
        assert_eq!(
            Message::decode(1, &payload, &pq, &policy),
            Ok(Message::Version(version))
        );
        assert!(Message::decode(1, &payload[..payload.len() - 1], &pq, &policy).is_err());

        for (node_id, params) in [
            (8, NetworkParams::devnet()),
            (9, NetworkParams::testnet_candidate()),
        ] {
            let plain = VersionMessage {
                protocol_version: NETWORK_PROTOCOL_VERSION,
                network_id: params.network_id.to_owned(),
                genesis_hash: Hash256::ZERO,
                height: 0,
                best_hash: Hash256::ZERO,
                node_id,
                services: 1,
                pq_consensus_profile: params.post_quantum_consensus_profile(),
            };
            let message = Message::Version(plain.clone());
            let plain_payload = message.encode_payload_for_params(Some(&params));
            assert_eq!(
                plain_payload.len(),
                2 + 4 + params.network_id.len() + 32 + 8 + 32 + 8 + 8
            );
            assert_eq!(plain_payload, message.encode_payload());
            assert_eq!(
                Message::decode(1, &plain_payload, &params, &policy),
                Ok(Message::Version(plain))
            );
        }

        // Canonical MAINNET requires its profile before B as well: a historical
        // inactive frame cannot be mistaken for matching consensus.
        let production = NetworkParams::mainnet_candidate();
        let upgraded = VersionMessage {
            protocol_version: NETWORK_PROTOCOL_VERSION,
            network_id: production.network_id.to_owned(),
            genesis_hash: Hash256::ZERO,
            height: 0,
            best_hash: Hash256::ZERO,
            node_id: 10,
            services: 1,
            pq_consensus_profile: production.post_quantum_consensus_profile(),
        };
        let upgraded_payload =
            Message::Version(upgraded.clone()).encode_payload_for_params(Some(&production));
        assert_eq!(
            upgraded_payload.len(),
            2 + 4 + production.network_id.len() + 32 + 8 + 32 + 8 + 8 + 32
        );
        assert_eq!(
            Message::decode(1, &upgraded_payload, &production, &policy),
            Ok(Message::Version(upgraded))
        );
        assert!(
            Message::decode(
                1,
                &upgraded_payload[..upgraded_payload.len() - 32],
                &production,
                &policy
            )
            .is_err()
        );
    }
}
