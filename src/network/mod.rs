//! Explicit, bounded Gensye DEVNET networking.

pub mod codec;
pub mod config;
pub mod discovery;
pub mod dht;
pub mod identity;
pub mod json;
pub mod message;
pub mod node;
pub mod objects;
pub mod peer_directory;
pub mod peerbook;
pub mod seeder;

// Private implementation details for the concrete node's peer-facing state.
mod peer;

pub use codec::{FrameError, read_message, write_message};
pub use discovery::{
    AddressBook, AddressSource, DnsResolver, DnsSeedError, DnsSeedResolver, KnownPeer,
    PeerBookError, SERVICE_ADDR_EXCHANGE_V2, SERVICE_ADDR_RELAY_V1, SERVICE_NETWORK,
};
pub use message::{
    InventoryItem, InventoryKind, Message, NETWORK_PROTOCOL_VERSION, PeerAddress, VersionMessage,
};
pub use node::{
    NetworkInfo, NodeConfig, NodeError, NodeHandle, NodeSnapshot, PeerInfo, start_node,
    start_node_with_dns_seed_resolver,
    start_node_with_checkpoint_storage, start_node_with_discovery, start_node_with_discovery_and_resolver,
};
pub use objects::{ObjectDecodeError, decode_block, decode_transaction, encode_block};
