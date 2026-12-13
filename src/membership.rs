//! Exact authenticated membership indexes.
//!
//! A content-addressed binary Patricia trie serves three exact, separated key
//! domains:
//!
//! * spent outpoints: `txid(32) || output_index_le(4)` (36 bytes);
//! * seen transaction ids: `txid(32)` (32 bytes);
//! * live UTXOs: exact 36-byte outpoints with canonical value commitments.
//!
//! Keys are consumed most-significant bit first. Every branch stores the
//! absolute compressed prefix from the root and branches on the next bit; the
//! left child is bit `0` and the right child is bit `1`. A leaf stores the full
//! key. This representation is canonical for a key set: the trie is recovered
//! deterministically from the set alone, independent of insertion order.
//!
//! Node identity is the double-SHA-256 hash of a domain-separated canonical
//! encoding. Nodes are immutable. Proofs are exact inclusion or absence proofs;
//! a malformed, missing, or hash-mismatched node is always an error and is never
//! interpreted as absence.
//!
//! Historical nodes are retained unless a caller explicitly invokes collection
//! with its retained roots. Collection validates every retained graph before
//! removing unreachable nodes. Existing callers retain the historical behavior.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{Hash256, OutPoint, hash::double_sha256};

#[path = "membership/frontier.rs"]
mod frontier;
pub(crate) use frontier::apply_state_delta;

/// Maximum key width in bits (36-byte outpoint keys).
pub const MAX_KEY_BITS: usize = 288;
/// Maximum key width in bytes (36-byte outpoint keys).
pub const MAX_KEY_BYTES: usize = 36;
/// Maximum number of branch steps in a proof.
pub const MAX_PROOF_STEPS: usize = MAX_KEY_BITS;
/// Hard bound on one encoded node.
pub const MAX_NODE_BYTES: usize = 128;
/// Hard bound on one encoded proof.
pub const MAX_PROOF_BYTES: usize = 64 * 1024;

const NODE_HASH_DOMAIN: &[u8] = b"gensye/authenticated-membership/node/v1";
const EMPTY_ROOT_DOMAIN: &[u8] = b"gensye/authenticated-membership/empty/v1";
const PROOF_VERSION: u8 = 1;

const NODE_TAG_LEAF: u8 = 1;
const NODE_TAG_BRANCH: u8 = 2;

const TERMINAL_EMPTY: u8 = 0;
const TERMINAL_DIVERGED: u8 = 1;
const TERMINAL_LEAF: u8 = 2;

/// Stable separated key domains supported by the authenticated engine.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Domain {
    /// `txid(32) || output_index_le(4)`; 36 bytes / 288 bits.
    SpentOutPoint,
    /// `txid(32)`; 32 bytes / 256 bits.
    SeenTransactionId,
    /// Live outpoint to canonical UTXO-value commitment (JANUS II v1).
    LiveUtxo,
}

impl Domain {
    /// Stable domain tag written into node encodings and hashes.
    pub const fn tag(self) -> u8 {
        match self {
            Self::SpentOutPoint => 1,
            Self::SeenTransactionId => 2,
            Self::LiveUtxo => 3,
        }
    }

    /// Exact key length in bytes.
    pub const fn key_bytes(self) -> usize {
        match self {
            Self::SpentOutPoint | Self::LiveUtxo => 36,
            Self::SeenTransactionId => 32,
        }
    }

    /// Exact key length in bits.
    pub const fn key_bits(self) -> usize {
        self.key_bytes() * 8
    }

    /// Stable human-readable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::SpentOutPoint => "spent-outpoint",
            Self::SeenTransactionId => "seen-transaction-id",
            Self::LiveUtxo => "live-utxo-v1",
        }
    }

    /// Decode a stable domain tag.
    pub fn from_tag(tag: u8) -> Result<Self, MembershipError> {
        match tag {
            1 => Ok(Self::SpentOutPoint),
            2 => Ok(Self::SeenTransactionId),
            3 => Ok(Self::LiveUtxo),
            _ => Err(MembershipError::UnknownDomain(tag)),
        }
    }
}

/// An exact membership key in one of the supported domains.
///
/// The byte representation is canonical. Bits are consumed most-significant
/// first. Outpoint keys use the consensus transaction-id byte order followed by
/// the little-endian output index, matching [`OutPoint`]'s wire encoding.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MembershipKey {
    domain: Domain,
    bytes: [u8; MAX_KEY_BYTES],
}

impl MembershipKey {
    /// Build a key from an exact byte representation.
    pub fn from_parts(domain: Domain, bytes: &[u8]) -> Result<Self, MembershipError> {
        if bytes.len() != domain.key_bytes() {
            return Err(MembershipError::InvalidKeyLength {
                domain,
                expected: domain.key_bytes(),
                actual: bytes.len(),
            });
        }
        let mut key_bytes = [0_u8; MAX_KEY_BYTES];
        key_bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            domain,
            bytes: key_bytes,
        })
    }

    /// Build a spent-outpoint key.
    pub fn spent_outpoint(outpoint: &OutPoint) -> Self {
        let mut bytes = [0_u8; MAX_KEY_BYTES];
        bytes[..32].copy_from_slice(outpoint.txid.as_bytes());
        bytes[32..36].copy_from_slice(&outpoint.output_index.to_le_bytes());
        Self {
            domain: Domain::SpentOutPoint,
            bytes,
        }
    }

    /// Build the exact live-UTXO outpoint key in its separate domain.
    pub fn live_utxo(outpoint: &OutPoint) -> Self {
        let mut key = Self::spent_outpoint(outpoint);
        key.domain = Domain::LiveUtxo;
        key
    }

    /// Build a seen-transaction-id key.
    pub fn seen_transaction(transaction_id: Hash256) -> Self {
        let mut bytes = [0_u8; MAX_KEY_BYTES];
        bytes[..32].copy_from_slice(transaction_id.as_bytes());
        Self {
            domain: Domain::SeenTransactionId,
            bytes,
        }
    }

    /// Key domain.
    pub const fn domain(&self) -> Domain {
        self.domain
    }

    /// Exact canonical key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.domain.key_bytes()]
    }

    /// The transaction-id portion of either key domain.
    pub fn transaction_id(&self) -> Hash256 {
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&self.bytes[..32]);
        Hash256::from_bytes(bytes)
    }

    /// The output index of a spent-outpoint key.
    pub fn output_index(&self) -> Option<u32> {
        (self.domain != Domain::SeenTransactionId).then(|| {
            u32::from_le_bytes([
                self.bytes[32],
                self.bytes[33],
                self.bytes[34],
                self.bytes[35],
            ])
        })
    }

    /// Bit at `index`, most-significant bit first, if the index is in range.
    pub fn bit(&self, index: usize) -> Option<bool> {
        (index < self.domain.key_bits()).then(|| self.bit_at(index))
    }

    fn bit_at(&self, index: usize) -> bool {
        debug_assert!(index < self.domain.key_bits());
        let byte = self.bytes[index / 8];
        ((byte >> (7 - (index % 8))) & 1) == 1
    }

    fn common_prefix_len(&self, other: &Self) -> usize {
        debug_assert_eq!(self.domain, other.domain);
        let left = self.as_bytes();
        let right = other.as_bytes();
        for (index, (a, b)) in left.iter().zip(right).enumerate() {
            let difference = a ^ b;
            if difference != 0 {
                return index * 8 + difference.leading_zeros() as usize;
            }
        }
        self.domain.key_bits()
    }

    fn common_prefix_with_prefix(&self, prefix: &BitPrefix) -> usize {
        let bytes = self.as_bytes();
        let full_bytes = prefix.len as usize / 8;
        for (index, (byte, prefix_byte)) in bytes
            .iter()
            .zip(prefix.bytes.iter())
            .take(full_bytes)
            .enumerate()
        {
            let difference = byte ^ prefix_byte;
            if difference != 0 {
                return index * 8 + difference.leading_zeros() as usize;
            }
        }
        let remainder = prefix.len as usize % 8;
        if remainder != 0 {
            let mask = 0xff_u8 << (8 - remainder);
            let difference = (bytes[full_bytes] ^ prefix.bytes[full_bytes]) & mask;
            if difference != 0 {
                return full_bytes * 8 + difference.leading_zeros() as usize;
            }
        }
        prefix.len as usize
    }

    fn matches_prefix(&self, prefix: &BitPrefix) -> bool {
        self.common_prefix_with_prefix(prefix) == prefix.len as usize
    }
}

/// A compressed absolute bit prefix. Unused trailing bits are always zero.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct BitPrefix {
    bytes: [u8; MAX_KEY_BYTES],
    len: u16,
}

impl BitPrefix {
    fn from_key_prefix(key: &MembershipKey, len: usize) -> Result<Self, MembershipError> {
        if len > key.domain().key_bits() {
            return Err(MembershipError::InvalidPrefixLength {
                length: len,
                key_bits: key.domain().key_bits(),
            });
        }
        let mut bytes = [0_u8; MAX_KEY_BYTES];
        let full_bytes = len / 8;
        bytes[..full_bytes].copy_from_slice(&key.as_bytes()[..full_bytes]);
        let remainder = len % 8;
        if remainder != 0 {
            let mask = 0xff_u8 << (8 - remainder);
            bytes[full_bytes] = key.as_bytes()[full_bytes] & mask;
        }
        Ok(Self {
            bytes,
            len: u16::try_from(len).map_err(|_| MembershipError::InvalidPrefixLength {
                length: len,
                key_bits: key.domain().key_bits(),
            })?,
        })
    }

    fn from_raw(raw: &[u8], len: usize, key_bits: usize) -> Result<Self, MembershipError> {
        if len > key_bits {
            return Err(MembershipError::InvalidPrefixLength {
                length: len,
                key_bits,
            });
        }
        let expected = len.div_ceil(8);
        if raw.len() != expected {
            return Err(MembershipError::InvalidPrefixEncoding {
                expected,
                actual: raw.len(),
            });
        }
        let remainder = len % 8;
        if remainder != 0 {
            let mask = 0xff_u8 << (8 - remainder);
            if raw[expected - 1] & !mask != 0 {
                return Err(MembershipError::NonCanonicalPrefixPadding);
            }
        }
        let mut bytes = [0_u8; MAX_KEY_BYTES];
        bytes[..raw.len()].copy_from_slice(raw);
        Ok(Self {
            bytes,
            len: u16::try_from(len).map_err(|_| MembershipError::InvalidPrefixLength {
                length: len,
                key_bits,
            })?,
        })
    }

    fn bit_at(&self, index: usize) -> bool {
        debug_assert!(index < self.len as usize);
        let byte = self.bytes[index / 8];
        ((byte >> (7 - (index % 8))) & 1) == 1
    }

    fn starts_with(&self, parent: &Self) -> bool {
        if parent.len > self.len {
            return false;
        }
        let full_bytes = parent.len as usize / 8;
        if self.bytes[..full_bytes] != parent.bytes[..full_bytes] {
            return false;
        }
        let remainder = parent.len as usize % 8;
        if remainder == 0 {
            return true;
        }
        let mask = 0xff_u8 << (8 - remainder);
        (self.bytes[full_bytes] ^ parent.bytes[full_bytes]) & mask == 0
    }

    fn encoded_len(&self) -> usize {
        2 + (self.len as usize).div_ceil(8)
    }

    fn write_to(&self, output: &mut Vec<u8>) {
        output.extend_from_slice(&self.len.to_be_bytes());
        output.extend_from_slice(&self.bytes[..(self.len as usize).div_ceil(8)]);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum NodeKind {
    Leaf(MembershipKey),
    Branch {
        prefix: BitPrefix,
        left: Hash256,
        right: Hash256,
    },
}

/// An immutable, content-addressed Patricia-trie node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Node {
    domain: Domain,
    kind: NodeKind,
    value_hash: Option<Hash256>,
    hash: Hash256,
}

impl Node {
    #[cfg(test)]
    fn new_leaf(domain: Domain, key: MembershipKey) -> Result<Self, MembershipError> {
        Self::new_committed_leaf(domain, key, None)
    }

    pub(crate) fn new_committed_leaf(
        domain: Domain,
        key: MembershipKey,
        value_hash: Option<Hash256>,
    ) -> Result<Self, MembershipError> {
        if (domain == Domain::LiveUtxo) != value_hash.is_some() {
            return Err(MembershipError::CorruptNode(
                "live leaves require a value; set leaves forbid one",
            ));
        }
        if key.domain() != domain {
            return Err(MembershipError::DomainMismatch {
                expected: domain,
                actual: key.domain(),
            });
        }
        let kind = NodeKind::Leaf(key);
        let hash = node_hash(domain, &encode_leaf(domain, &key, value_hash));
        Ok(Self {
            domain,
            kind,
            value_hash,
            hash,
        })
    }

    fn new_branch(
        domain: Domain,
        prefix: BitPrefix,
        left: Hash256,
        right: Hash256,
    ) -> Result<Self, MembershipError> {
        if prefix.len as usize >= domain.key_bits() {
            return Err(MembershipError::InvalidPrefixLength {
                length: prefix.len as usize,
                key_bits: domain.key_bits(),
            });
        }
        if left == Hash256::ZERO || right == Hash256::ZERO {
            return Err(MembershipError::CorruptNode(
                "branch child is the zero hash",
            ));
        }
        if left == right {
            return Err(MembershipError::CorruptNode(
                "branch children are identical",
            ));
        }
        let kind = NodeKind::Branch {
            prefix,
            left,
            right,
        };
        let hash = node_hash(domain, &encode_branch(domain, &prefix, &left, &right));
        Ok(Self {
            domain,
            kind,
            value_hash: None,
            hash,
        })
    }

    /// Node domain.
    pub const fn domain(&self) -> Domain {
        self.domain
    }

    /// Content hash of this node.
    pub const fn hash(&self) -> Hash256 {
        self.hash
    }

    /// True when this is a leaf.
    pub const fn is_leaf(&self) -> bool {
        matches!(self.kind, NodeKind::Leaf(_))
    }

    /// Leaf key, if this is a leaf.
    pub const fn leaf_key(&self) -> Option<MembershipKey> {
        match self.kind {
            NodeKind::Leaf(key) => Some(key),
            NodeKind::Branch { .. } => None,
        }
    }

    /// Canonical value commitment of a live-UTXO leaf; absent for branches/sets.
    pub const fn value_hash(&self) -> Option<Hash256> {
        self.value_hash
    }

    /// Committed prefix length in bits, or `None` for a leaf.
    ///
    /// A branch splits on the key bit at this index.
    pub const fn prefix_len(&self) -> Option<usize> {
        match self.kind {
            NodeKind::Branch { prefix, .. } => Some(prefix.len as usize),
            NodeKind::Leaf(_) => None,
        }
    }

    /// The `(left, right)` children of a branch, or `None` for a leaf.
    pub const fn children(&self) -> Option<(Hash256, Hash256)> {
        match self.kind {
            NodeKind::Branch { left, right, .. } => Some((left, right)),
            NodeKind::Leaf(_) => None,
        }
    }

    #[cfg(feature = "witness")]
    pub(crate) fn branch_at(
        domain: Domain,
        key: MembershipKey,
        len: usize,
        left: Hash256,
        right: Hash256,
    ) -> Result<Self, MembershipError> {
        Self::new_branch(domain, BitPrefix::from_key_prefix(&key, len)?, left, right)
    }

    pub(crate) fn bounds_prefix(&self) -> ([u8; MAX_KEY_BYTES], usize) {
        match self.kind {
            NodeKind::Leaf(key) => (key.bytes, self.domain.key_bits()),
            NodeKind::Branch { prefix, .. } => (prefix.bytes, prefix.len as usize),
        }
    }

    /// Strictly decode one canonical node encoding whose domain tag is
    /// embedded in the bytes.
    ///
    /// The caller must still compare [`Node::hash`] with the requested
    /// identity: the encoding is hashed with its own domain tag, so a decoded
    /// node of the wrong domain cannot match the requested hash.
    pub fn decode_any(bytes: &[u8]) -> Result<Self, MembershipError> {
        let tag = *bytes
            .get(1)
            .ok_or(MembershipError::CorruptNode("node has no domain tag"))?;
        Self::decode(Domain::from_tag(tag)?, bytes)
    }

    /// Canonical encoded node length in bytes.
    pub fn encoded_len(&self) -> usize {
        match &self.kind {
            NodeKind::Leaf(key) => {
                3 + key.domain().key_bytes() + if self.value_hash.is_some() { 32 } else { 0 }
            }
            NodeKind::Branch { prefix, .. } => 2 + prefix.encoded_len() + 64,
        }
    }

    /// Canonical node encoding.
    pub fn encode(&self) -> Vec<u8> {
        match &self.kind {
            NodeKind::Leaf(key) => encode_leaf(self.domain, key, self.value_hash),
            NodeKind::Branch {
                prefix,
                left,
                right,
            } => encode_branch(self.domain, prefix, left, right),
        }
    }

    /// Strictly decode one canonical node encoding for `domain`.
    pub fn decode(domain: Domain, bytes: &[u8]) -> Result<Self, MembershipError> {
        if bytes.len() > MAX_NODE_BYTES {
            return Err(MembershipError::InvalidEncodedLength {
                kind: "node",
                length: bytes.len(),
                maximum: MAX_NODE_BYTES,
            });
        }
        let tag = *bytes
            .first()
            .ok_or(MembershipError::CorruptNode("node is empty"))?;
        let domain_tag = *bytes
            .get(1)
            .ok_or(MembershipError::CorruptNode("node has no domain tag"))?;
        let actual_domain = Domain::from_tag(domain_tag)?;
        if actual_domain != domain {
            return Err(MembershipError::DomainMismatch {
                expected: domain,
                actual: actual_domain,
            });
        }
        match tag {
            NODE_TAG_LEAF => {
                let key_len = usize::from(
                    *bytes
                        .get(2)
                        .ok_or(MembershipError::CorruptNode("leaf node is truncated"))?,
                );
                if key_len != domain.key_bytes() {
                    return Err(MembershipError::InvalidKeyLength {
                        domain,
                        expected: domain.key_bytes(),
                        actual: key_len,
                    });
                }
                let expected = 3 + key_len + if domain == Domain::LiveUtxo { 32 } else { 0 };
                if bytes.len() != expected {
                    return Err(MembershipError::InvalidNodeLength {
                        expected,
                        actual: bytes.len(),
                    });
                }
                let key = MembershipKey::from_parts(domain, &bytes[3..3 + key_len])?;
                let value =
                    (domain == Domain::LiveUtxo).then(|| read_hash(&bytes[3 + key_len..expected]));
                Self::new_committed_leaf(domain, key, value)
            }
            NODE_TAG_BRANCH => {
                let len_bytes = bytes.get(2..4).ok_or(MembershipError::CorruptNode(
                    "branch node has no prefix length",
                ))?;
                let prefix_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
                if prefix_len >= domain.key_bits() {
                    return Err(MembershipError::InvalidPrefixLength {
                        length: prefix_len,
                        key_bits: domain.key_bits(),
                    });
                }
                let prefix_bytes = prefix_len.div_ceil(8);
                let expected = 4 + prefix_bytes + 64;
                if bytes.len() != expected {
                    return Err(MembershipError::InvalidNodeLength {
                        expected,
                        actual: bytes.len(),
                    });
                }
                let prefix = BitPrefix::from_raw(
                    &bytes[4..4 + prefix_bytes],
                    prefix_len,
                    domain.key_bits(),
                )?;
                let left = read_hash(&bytes[4 + prefix_bytes..4 + prefix_bytes + 32]);
                let right = read_hash(&bytes[4 + prefix_bytes + 32..expected]);
                Self::new_branch(domain, prefix, left, right)
            }
            _ => Err(MembershipError::CorruptNode("unknown node tag")),
        }
    }
}

fn encode_leaf(domain: Domain, key: &MembershipKey, value_hash: Option<Hash256>) -> Vec<u8> {
    let mut output = Vec::with_capacity(3 + key.domain().key_bytes());
    output.push(NODE_TAG_LEAF);
    output.push(domain.tag());
    output.push(key.domain().key_bytes() as u8);
    output.extend_from_slice(key.as_bytes());
    if let Some(value) = value_hash {
        output.extend_from_slice(value.as_bytes());
    }
    output
}

fn encode_branch(domain: Domain, prefix: &BitPrefix, left: &Hash256, right: &Hash256) -> Vec<u8> {
    let mut output = Vec::with_capacity(2 + prefix.encoded_len() + 64);
    output.push(NODE_TAG_BRANCH);
    output.push(domain.tag());
    prefix.write_to(&mut output);
    output.extend_from_slice(left.as_bytes());
    output.extend_from_slice(right.as_bytes());
    output
}

fn node_hash(domain: Domain, encoded: &[u8]) -> Hash256 {
    let mut preimage = Vec::with_capacity(NODE_HASH_DOMAIN.len() + 1 + encoded.len());
    preimage.extend_from_slice(NODE_HASH_DOMAIN);
    preimage.push(domain.tag());
    preimage.extend_from_slice(encoded);
    double_sha256(&preimage)
}

fn leaf_hash(domain: Domain, key: &MembershipKey, value: Option<Hash256>) -> Hash256 {
    node_hash(domain, &encode_leaf(domain, key, value))
}

fn branch_hash(domain: Domain, prefix: &BitPrefix, left: Hash256, right: Hash256) -> Hash256 {
    node_hash(domain, &encode_branch(domain, prefix, &left, &right))
}

/// The domain-separated commitment to the empty set.
pub fn empty_root_hash(domain: Domain) -> Hash256 {
    let mut preimage = Vec::with_capacity(EMPTY_ROOT_DOMAIN.len() + 1);
    preimage.extend_from_slice(EMPTY_ROOT_DOMAIN);
    preimage.push(domain.tag());
    double_sha256(&preimage)
}

fn read_hash(bytes: &[u8]) -> Hash256 {
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(bytes);
    Hash256::from_bytes(hash)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProofStep {
    prefix: BitPrefix,
    left: Hash256,
    right: Hash256,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProofTerminal {
    Empty,
    Diverged,
    Leaf(MembershipKey, Option<Hash256>),
}

/// Exact inclusion or absence proof for one membership key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipProof {
    domain: Domain,
    key: MembershipKey,
    steps: Vec<ProofStep>,
    terminal: ProofTerminal,
}

/// Why a proof establishes that a key is absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbsenceReason {
    /// The committed set is empty.
    EmptyRoot,
    /// The key diverges inside a committed compressed prefix.
    PrefixDivergence,
    /// The key's committed path ends at a leaf with a different key.
    DifferentLeaf,
}

/// The exact result of verifying a membership proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofOutcome {
    Included,
    Absent(AbsenceReason),
}

impl MembershipProof {
    /// Proof domain.
    pub const fn domain(&self) -> Domain {
        self.domain
    }

    /// Proof key.
    pub const fn key(&self) -> MembershipKey {
        self.key
    }

    /// Generate an authenticated bounded path from a content-addressed loader.
    /// A failed/missing/hash-mismatched node is an error, never an absence.
    pub fn from_loader<E: From<MembershipError>>(
        domain: Domain,
        root: Hash256,
        key: MembershipKey,
        mut load: impl FnMut(Hash256) -> Result<Arc<Node>, E>,
    ) -> Result<Self, E> {
        if key.domain() != domain {
            return Err(E::from(MembershipError::DomainMismatch {
                expected: domain,
                actual: key.domain(),
            }));
        }
        let mut proof = Self {
            domain,
            key,
            steps: Vec::new(),
            terminal: ProofTerminal::Empty,
        };
        let mut expected = root;
        if root != empty_root_hash(domain) {
            loop {
                if proof.steps.len() > MAX_PROOF_STEPS {
                    return Err(E::from(MembershipError::ProofTooLarge {
                        steps: proof.steps.len(),
                    }));
                }
                let node = load(expected)?;
                if node.hash() != expected {
                    return Err(E::from(MembershipError::NodeHashMismatch {
                        requested: expected,
                        actual: node.hash(),
                    }));
                }
                if node.domain() != domain {
                    return Err(E::from(MembershipError::DomainMismatch {
                        expected: domain,
                        actual: node.domain(),
                    }));
                }
                match &node.kind {
                    NodeKind::Leaf(leaf) => {
                        proof.terminal = ProofTerminal::Leaf(*leaf, node.value_hash);
                        break;
                    }
                    NodeKind::Branch {
                        prefix,
                        left,
                        right,
                    } => {
                        proof.steps.push(ProofStep {
                            prefix: *prefix,
                            left: *left,
                            right: *right,
                        });
                        if !key.matches_prefix(prefix) {
                            proof.terminal = ProofTerminal::Diverged;
                            break;
                        }
                        expected = if key.bit_at(prefix.len as usize) {
                            *right
                        } else {
                            *left
                        };
                    }
                }
            }
        }
        proof.verify(root)?;
        Ok(proof)
    }

    /// Value commitment for the queried leaf. Use only after `verify` returns Included.
    pub fn included_value_hash(&self) -> Option<Hash256> {
        match self.terminal {
            ProofTerminal::Leaf(key, value) if key == self.key => value,
            _ => None,
        }
    }

    /// Number of committed branch steps.
    pub fn step_count(&self) -> usize {
        self.steps.len()
    }

    /// Canonical encoded proof length in bytes.
    pub fn encoded_len(&self) -> usize {
        let steps = self
            .steps
            .iter()
            .map(|step| step.prefix.encoded_len() + 64)
            .sum::<usize>();
        let terminal = match self.terminal {
            ProofTerminal::Empty | ProofTerminal::Diverged => 1,
            ProofTerminal::Leaf(key, value) => {
                2 + key.domain().key_bytes() + if value.is_some() { 32 } else { 0 }
            }
        };
        3 + self.key.domain().key_bytes() + 2 + steps + terminal
    }

    /// Canonical proof encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.encoded_len());
        output.push(if self.domain == Domain::LiveUtxo {
            2
        } else {
            PROOF_VERSION
        });
        output.push(self.domain.tag());
        output.push(self.key.domain().key_bytes() as u8);
        output.extend_from_slice(self.key.as_bytes());
        let step_count = u16::try_from(self.steps.len()).expect("proof step bound is enforced");
        output.extend_from_slice(&step_count.to_be_bytes());
        for step in &self.steps {
            step.prefix.write_to(&mut output);
            output.extend_from_slice(step.left.as_bytes());
            output.extend_from_slice(step.right.as_bytes());
        }
        match self.terminal {
            ProofTerminal::Empty => output.push(TERMINAL_EMPTY),
            ProofTerminal::Diverged => output.push(TERMINAL_DIVERGED),
            ProofTerminal::Leaf(key, value) => {
                output.push(TERMINAL_LEAF);
                output.push(key.domain().key_bytes() as u8);
                output.extend_from_slice(key.as_bytes());
                if let Some(value) = value {
                    output.extend_from_slice(value.as_bytes());
                }
            }
        }
        output
    }

    /// Strictly decode and structurally validate one canonical proof.
    pub fn decode(bytes: &[u8]) -> Result<Self, MembershipError> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(MembershipError::InvalidEncodedLength {
                kind: "proof",
                length: bytes.len(),
                maximum: MAX_PROOF_BYTES,
            });
        }
        let mut position = 0_usize;
        let version = read_u8(bytes, &mut position)?;
        if version != PROOF_VERSION && version != 2 {
            return Err(MembershipError::UnsupportedProofVersion(version));
        }
        let domain = Domain::from_tag(read_u8(bytes, &mut position)?)?;
        if version
            != if domain == Domain::LiveUtxo {
                2
            } else {
                PROOF_VERSION
            }
        {
            return Err(MembershipError::UnsupportedProofVersion(version));
        }
        let key_len = usize::from(read_u8(bytes, &mut position)?);
        if key_len != domain.key_bytes() {
            return Err(MembershipError::InvalidKeyLength {
                domain,
                expected: domain.key_bytes(),
                actual: key_len,
            });
        }
        let key = MembershipKey::from_parts(domain, take(bytes, &mut position, key_len)?)?;
        let step_count = usize::from(u16::from_be_bytes([
            read_u8(bytes, &mut position)?,
            read_u8(bytes, &mut position)?,
        ]));
        if step_count > MAX_PROOF_STEPS {
            return Err(MembershipError::ProofTooLarge { steps: step_count });
        }
        let mut steps = Vec::with_capacity(step_count);
        for _ in 0..step_count {
            let prefix_len = usize::from(u16::from_be_bytes([
                read_u8(bytes, &mut position)?,
                read_u8(bytes, &mut position)?,
            ]));
            if prefix_len >= domain.key_bits() {
                return Err(MembershipError::InvalidPrefixLength {
                    length: prefix_len,
                    key_bits: domain.key_bits(),
                });
            }
            let prefix_bytes = take(bytes, &mut position, prefix_len.div_ceil(8))?;
            let prefix = BitPrefix::from_raw(prefix_bytes, prefix_len, domain.key_bits())?;
            let left = read_hash(take(bytes, &mut position, 32)?);
            let right = read_hash(take(bytes, &mut position, 32)?);
            steps.push(ProofStep {
                prefix,
                left,
                right,
            });
        }
        let terminal = match read_u8(bytes, &mut position)? {
            TERMINAL_EMPTY => ProofTerminal::Empty,
            TERMINAL_DIVERGED => ProofTerminal::Diverged,
            TERMINAL_LEAF => {
                let leaf_len = usize::from(read_u8(bytes, &mut position)?);
                if leaf_len != domain.key_bytes() {
                    return Err(MembershipError::InvalidKeyLength {
                        domain,
                        expected: domain.key_bytes(),
                        actual: leaf_len,
                    });
                }
                let leaf =
                    MembershipKey::from_parts(domain, take(bytes, &mut position, leaf_len)?)?;
                let value = if domain == Domain::LiveUtxo {
                    Some(read_hash(take(bytes, &mut position, 32)?))
                } else {
                    None
                };
                ProofTerminal::Leaf(leaf, value)
            }
            tag => {
                return Err(MembershipError::CorruptProof(format!(
                    "unknown terminal {tag}"
                )));
            }
        };
        if position != bytes.len() {
            return Err(MembershipError::TrailingBytes {
                remaining: bytes.len() - position,
            });
        }
        let proof = Self {
            domain,
            key,
            steps,
            terminal,
        };
        proof.validate_shape()?;
        Ok(proof)
    }

    /// Verify this proof against an authenticated root commitment.
    ///
    /// Any malformed, missing, or hash-mismatched component is an error. In
    /// particular, a failed proof is never reported as absence.
    pub fn verify(&self, expected_root: Hash256) -> Result<ProofOutcome, MembershipError> {
        self.validate_shape()?;
        let empty = empty_root_hash(self.domain);
        if self.steps.is_empty() {
            return match self.terminal {
                ProofTerminal::Empty => {
                    if expected_root == empty {
                        Ok(ProofOutcome::Absent(AbsenceReason::EmptyRoot))
                    } else {
                        Err(MembershipError::RootMismatch {
                            expected: expected_root,
                            actual: empty,
                        })
                    }
                }
                ProofTerminal::Leaf(leaf, value) => {
                    let actual = leaf_hash(self.domain, &leaf, value);
                    if actual != expected_root {
                        return Err(MembershipError::RootMismatch {
                            expected: expected_root,
                            actual,
                        });
                    }
                    if leaf == self.key {
                        Ok(ProofOutcome::Included)
                    } else {
                        Ok(ProofOutcome::Absent(AbsenceReason::DifferentLeaf))
                    }
                }
                ProofTerminal::Diverged => Err(MembershipError::NonCanonicalProof(
                    "divergence requires at least one branch step",
                )),
            };
        }

        let mut expected = expected_root;
        for (index, step) in self.steps.iter().enumerate() {
            let actual = branch_hash(self.domain, &step.prefix, step.left, step.right);
            if actual != expected {
                return Err(MembershipError::RootMismatch { expected, actual });
            }
            let common = self.key.common_prefix_with_prefix(&step.prefix);
            if common < step.prefix.len as usize {
                if index + 1 != self.steps.len() || self.terminal != ProofTerminal::Diverged {
                    return Err(MembershipError::NonCanonicalProof(
                        "prefix divergence must be the final proof step",
                    ));
                }
                return Ok(ProofOutcome::Absent(AbsenceReason::PrefixDivergence));
            }
            let bit = self.key.bit_at(step.prefix.len as usize);
            expected = if bit { step.right } else { step.left };
        }

        match self.terminal {
            ProofTerminal::Empty | ProofTerminal::Diverged => Err(
                MembershipError::NonCanonicalProof("non-leaf terminal after branch steps"),
            ),
            ProofTerminal::Leaf(leaf, value) => {
                let actual = leaf_hash(self.domain, &leaf, value);
                if actual != expected {
                    return Err(MembershipError::RootMismatch { expected, actual });
                }
                if leaf == self.key {
                    return Ok(ProofOutcome::Included);
                }
                for step in &self.steps {
                    if !leaf.matches_prefix(&step.prefix)
                        || leaf.bit_at(step.prefix.len as usize)
                            != self.key.bit_at(step.prefix.len as usize)
                    {
                        return Err(MembershipError::InvalidLeafPath);
                    }
                }
                Ok(ProofOutcome::Absent(AbsenceReason::DifferentLeaf))
            }
        }
    }

    fn validate_shape(&self) -> Result<(), MembershipError> {
        if self.key.domain() != self.domain {
            return Err(MembershipError::DomainMismatch {
                expected: self.domain,
                actual: self.key.domain(),
            });
        }
        if self.steps.len() > MAX_PROOF_STEPS {
            return Err(MembershipError::ProofTooLarge {
                steps: self.steps.len(),
            });
        }
        let mut previous = None;
        for step in &self.steps {
            let len = step.prefix.len as usize;
            if len >= self.domain.key_bits() {
                return Err(MembershipError::InvalidPrefixLength {
                    length: len,
                    key_bits: self.domain.key_bits(),
                });
            }
            if let Some(previous_len) = previous
                && len <= previous_len
            {
                return Err(MembershipError::NonCanonicalProof(
                    "branch prefixes are not strictly increasing",
                ));
            }
            previous = Some(len);
        }
        match self.terminal {
            ProofTerminal::Empty => {
                if !self.steps.is_empty() {
                    return Err(MembershipError::NonCanonicalProof(
                        "empty terminal cannot follow branch steps",
                    ));
                }
            }
            ProofTerminal::Diverged => {
                let last = self.steps.last().ok_or(MembershipError::NonCanonicalProof(
                    "divergence requires a branch step",
                ))?;
                if self.key.matches_prefix(&last.prefix) {
                    return Err(MembershipError::NonCanonicalProof(
                        "divergence terminal does not diverge",
                    ));
                }
            }
            ProofTerminal::Leaf(leaf, value) => {
                if (self.domain == Domain::LiveUtxo) != value.is_some() {
                    return Err(MembershipError::NonCanonicalProof(
                        "incorrect leaf value domain",
                    ));
                }
                if leaf.domain() != self.domain {
                    return Err(MembershipError::DomainMismatch {
                        expected: self.domain,
                        actual: leaf.domain(),
                    });
                }
                if let Some(last) = self.steps.last()
                    && !self.key.matches_prefix(&last.prefix)
                {
                    return Err(MembershipError::NonCanonicalProof(
                        "leaf terminal after prefix divergence",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn read_u8(bytes: &[u8], position: &mut usize) -> Result<u8, MembershipError> {
    Ok(take(bytes, position, 1)?[0])
}

fn take<'a>(
    bytes: &'a [u8],
    position: &mut usize,
    length: usize,
) -> Result<&'a [u8], MembershipError> {
    let end = position
        .checked_add(length)
        .ok_or(MembershipError::TruncatedEncoding)?;
    if end > bytes.len() {
        return Err(MembershipError::TruncatedEncoding);
    }
    let slice = &bytes[*position..end];
    *position = end;
    Ok(slice)
}

/// Snapshot of cumulative engine work counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MembershipStats {
    pub lookups: u64,
    pub updates: u64,
    pub node_reads: u64,
    pub node_writes: u64,
    pub node_allocations: u64,
    pub bytes_written: u64,
    pub hash_operations: u64,
    pub key_comparisons: u64,
    pub max_lookup_depth: u64,
}

#[derive(Debug, Default)]
struct Metrics {
    lookups: AtomicU64,
    updates: AtomicU64,
    node_reads: AtomicU64,
    node_writes: AtomicU64,
    node_allocations: AtomicU64,
    bytes_written: AtomicU64,
    hash_operations: AtomicU64,
    key_comparisons: AtomicU64,
    max_lookup_depth: AtomicU64,
}

impl Metrics {
    fn record_lookup(&self, operation: OperationStats) {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.merge(operation);
    }

    fn record_update(&self, operation: OperationStats) {
        self.updates.fetch_add(1, Ordering::Relaxed);
        self.merge(operation);
    }

    fn merge(&self, operation: OperationStats) {
        self.node_reads
            .fetch_add(operation.node_reads, Ordering::Relaxed);
        self.node_writes
            .fetch_add(operation.node_writes, Ordering::Relaxed);
        self.node_allocations
            .fetch_add(operation.node_allocations, Ordering::Relaxed);
        self.bytes_written
            .fetch_add(operation.bytes_written, Ordering::Relaxed);
        self.hash_operations
            .fetch_add(operation.hash_operations, Ordering::Relaxed);
        self.key_comparisons
            .fetch_add(operation.key_comparisons, Ordering::Relaxed);
        self.max_lookup_depth
            .fetch_max(operation.max_depth, Ordering::Relaxed);
    }

    fn snapshot(&self) -> MembershipStats {
        MembershipStats {
            lookups: self.lookups.load(Ordering::Relaxed),
            updates: self.updates.load(Ordering::Relaxed),
            node_reads: self.node_reads.load(Ordering::Relaxed),
            node_writes: self.node_writes.load(Ordering::Relaxed),
            node_allocations: self.node_allocations.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            hash_operations: self.hash_operations.load(Ordering::Relaxed),
            key_comparisons: self.key_comparisons.load(Ordering::Relaxed),
            max_lookup_depth: self.max_lookup_depth.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.lookups.store(0, Ordering::Relaxed);
        self.updates.store(0, Ordering::Relaxed);
        self.node_reads.store(0, Ordering::Relaxed);
        self.node_writes.store(0, Ordering::Relaxed);
        self.node_allocations.store(0, Ordering::Relaxed);
        self.bytes_written.store(0, Ordering::Relaxed);
        self.hash_operations.store(0, Ordering::Relaxed);
        self.key_comparisons.store(0, Ordering::Relaxed);
        self.max_lookup_depth.store(0, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct OperationStats {
    node_reads: u64,
    node_writes: u64,
    node_allocations: u64,
    bytes_written: u64,
    hash_operations: u64,
    key_comparisons: u64,
    max_depth: u64,
}

/// Summary produced by a full authenticated traversal of one root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootSummary {
    pub domain: Domain,
    pub root: Hash256,
    pub key_count: usize,
    pub node_count: usize,
    pub max_depth: usize,
}

/// One requested membership change. Applying a change that does not alter the
/// set is a successful no-op.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipChange {
    Insert(MembershipKey),
    /// Insert or replace a LiveUtxo value. Forbidden in the historical set domains.
    Put(MembershipKey, Hash256),
    Remove(MembershipKey),
}

/// Work performed while applying one bounded membership delta.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeltaStats {
    pub changed_keys: usize,
    pub node_reads: u64,
    pub node_writes: u64,
    pub node_allocations: u64,
    pub bytes_written: u64,
    pub hash_operations: u64,
    pub key_comparisons: u64,
    pub max_depth: u64,
}

/// Result of applying a bounded delta to an existing authenticated root.
///
/// `new_nodes` contains only constructed nodes reachable from the final root.
/// Nodes constructed by an opposing/no-op sequence but no longer reachable are
/// counted in `discarded_nodes` and are not part of the publication set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeltaUpdate {
    pub domain: Domain,
    pub base_root: Hash256,
    pub root: Hash256,
    pub base_key_count: usize,
    pub key_count: usize,
    pub inserted_keys: usize,
    pub removed_keys: usize,
    pub constructed_nodes: usize,
    pub discarded_nodes: usize,
    /// Exact change in the number of reachable trie nodes.
    ///
    /// This is derived from the replacement-path operations, so a caller with
    /// a previously authenticated reachable-node count can publish an exact
    /// new count without traversing the whole trie.
    pub node_count_delta: isize,
    pub new_nodes: Vec<Node>,
    pub stats: DeltaStats,
}

/// The ordered replacement-path editor, parameterized by a node loader.
struct TreeEditor<L> {
    domain: Domain,
    load: L,
    staged: BTreeMap<Hash256, Arc<Node>>,
    operation: OperationStats,
    node_count_delta: isize,
}

impl<L> TreeEditor<L> {
    fn new(domain: Domain, load: L) -> Self {
        Self {
            domain,
            load,
            staged: BTreeMap::new(),
            operation: OperationStats::default(),
            node_count_delta: 0,
        }
    }

    fn stage(&mut self, node: Node) -> Result<Hash256, MembershipError> {
        let hash = node.hash();
        if let Some(existing) = self.staged.get(&hash)
            && existing.as_ref() != &node
        {
            return Err(MembershipError::HashCollision(hash));
        }
        self.operation.node_writes = self.operation.node_writes.saturating_add(1);
        self.operation.node_allocations = self.operation.node_allocations.saturating_add(1);
        self.operation.bytes_written = self
            .operation
            .bytes_written
            .saturating_add(node.encoded_len() as u64);
        self.operation.hash_operations = self.operation.hash_operations.saturating_add(1);
        self.staged.insert(hash, Arc::new(node));
        Ok(hash)
    }

    fn into_staged(self) -> Vec<(Hash256, Arc<Node>)> {
        self.staged.into_iter().collect()
    }
}

impl<L> TreeEditor<L> {
    fn read_node<E>(&mut self, hash: Hash256) -> Result<Arc<Node>, E>
    where
        E: From<MembershipError>,
        L: FnMut(Hash256) -> Result<Arc<Node>, E>,
    {
        let node = match self.staged.get(&hash) {
            Some(node) => Arc::clone(node),
            None => (self.load)(hash)?,
        };
        let actual = node.hash();
        if actual != hash {
            return Err(E::from(MembershipError::NodeHashMismatch {
                requested: hash,
                actual,
            }));
        }
        if node.domain() != self.domain {
            return Err(E::from(MembershipError::DomainMismatch {
                expected: self.domain,
                actual: node.domain(),
            }));
        }
        Ok(node)
    }

    fn insert<E>(
        &mut self,
        root: Option<Hash256>,
        key: MembershipKey,
        value: Option<Hash256>,
    ) -> Result<(Option<Hash256>, bool), E>
    where
        E: From<MembershipError>,
        L: FnMut(Hash256) -> Result<Arc<Node>, E>,
    {
        self.insert_inner(root, key, value, 0)
    }

    fn insert_inner<E>(
        &mut self,
        root: Option<Hash256>,
        key: MembershipKey,
        value: Option<Hash256>,
        depth: usize,
    ) -> Result<(Option<Hash256>, bool), E>
    where
        E: From<MembershipError>,
        L: FnMut(Hash256) -> Result<Arc<Node>, E>,
    {
        if depth > MAX_KEY_BITS {
            return Err(E::from(MembershipError::DepthExceeded { depth }));
        }
        let Some(hash) = root else {
            let leaf = self.stage(Node::new_committed_leaf(self.domain, key, value)?)?;
            self.node_count_delta += 1;
            return Ok((Some(leaf), true));
        };
        self.operation.node_reads = self.operation.node_reads.saturating_add(1);
        self.operation.max_depth = self.operation.max_depth.max(depth as u64 + 1);
        let node = self.read_node::<E>(hash)?;
        match &node.kind {
            NodeKind::Leaf(existing) if *existing == key => Ok((Some(hash), false)),
            NodeKind::Leaf(existing) => {
                let common = existing.common_prefix_len(&key);
                let prefix = BitPrefix::from_key_prefix(&key, common)?;
                let new_leaf = self.stage(Node::new_committed_leaf(self.domain, key, value)?)?;
                let (left, right) = if key.bit_at(common) {
                    (hash, new_leaf)
                } else {
                    (new_leaf, hash)
                };
                let branch = self.stage(Node::new_branch(self.domain, prefix, left, right)?)?;
                self.node_count_delta += 2;
                Ok((Some(branch), true))
            }
            NodeKind::Branch {
                prefix,
                left,
                right,
            } => {
                self.operation.key_comparisons = self
                    .operation
                    .key_comparisons
                    .saturating_add(prefix.len as u64);
                let common = key.common_prefix_with_prefix(prefix);
                if common < prefix.len as usize {
                    let existing_bit = prefix.bit_at(common);
                    let new_bit = key.bit_at(common);
                    debug_assert_ne!(existing_bit, new_bit);
                    let new_leaf =
                        self.stage(Node::new_committed_leaf(self.domain, key, value)?)?;
                    let (new_left, new_right) = if new_bit {
                        (hash, new_leaf)
                    } else {
                        (new_leaf, hash)
                    };
                    let new_prefix = BitPrefix::from_key_prefix(&key, common)?;
                    let branch = self.stage(Node::new_branch(
                        self.domain,
                        new_prefix,
                        new_left,
                        new_right,
                    )?)?;
                    self.node_count_delta += 2;
                    return Ok((Some(branch), true));
                }
                let bit = key.bit_at(prefix.len as usize);
                let child = if bit { *right } else { *left };
                let (new_child, inserted) =
                    self.insert_inner(Some(child), key, value, depth + 1)?;
                if !inserted {
                    return Ok((Some(hash), false));
                }
                let new_child = new_child.ok_or_else(|| {
                    E::from(MembershipError::CorruptNode(
                        "insertion removed a branch child",
                    ))
                })?;
                let (new_left, new_right) = if bit {
                    (*left, new_child)
                } else {
                    (new_child, *right)
                };
                let branch =
                    self.stage(Node::new_branch(self.domain, *prefix, new_left, new_right)?)?;
                Ok((Some(branch), true))
            }
        }
    }

    fn remove<E>(
        &mut self,
        root: Option<Hash256>,
        key: MembershipKey,
    ) -> Result<(Option<Hash256>, bool), E>
    where
        E: From<MembershipError>,
        L: FnMut(Hash256) -> Result<Arc<Node>, E>,
    {
        self.remove_inner(root, key, 0)
    }

    fn remove_inner<E>(
        &mut self,
        root: Option<Hash256>,
        key: MembershipKey,
        depth: usize,
    ) -> Result<(Option<Hash256>, bool), E>
    where
        E: From<MembershipError>,
        L: FnMut(Hash256) -> Result<Arc<Node>, E>,
    {
        if depth > MAX_KEY_BITS {
            return Err(E::from(MembershipError::DepthExceeded { depth }));
        }
        let Some(hash) = root else {
            return Ok((None, false));
        };
        self.operation.node_reads = self.operation.node_reads.saturating_add(1);
        self.operation.max_depth = self.operation.max_depth.max(depth as u64 + 1);
        let node = self.read_node::<E>(hash)?;
        match &node.kind {
            NodeKind::Leaf(existing) if *existing == key => {
                self.node_count_delta -= 1;
                Ok((None, true))
            }
            NodeKind::Leaf(_) => Ok((Some(hash), false)),
            NodeKind::Branch {
                prefix,
                left,
                right,
            } => {
                self.operation.key_comparisons = self
                    .operation
                    .key_comparisons
                    .saturating_add(prefix.len as u64);
                if !key.matches_prefix(prefix) {
                    return Ok((Some(hash), false));
                }
                let bit = key.bit_at(prefix.len as usize);
                let child = if bit { *right } else { *left };
                let (new_child, removed) = self.remove_inner(Some(child), key, depth + 1)?;
                if !removed {
                    return Ok((Some(hash), false));
                }
                let Some(new_child) = new_child else {
                    let sibling = if bit { *left } else { *right };
                    // The removed leaf was already counted once by the child
                    // call. Collapsing this branch removes only the branch.
                    self.node_count_delta -= 1;
                    return Ok((Some(sibling), true));
                };
                let (new_left, new_right) = if bit {
                    (*left, new_child)
                } else {
                    (new_child, *right)
                };
                let branch =
                    self.stage(Node::new_branch(self.domain, *prefix, new_left, new_right)?)?;
                Ok((Some(branch), true))
            }
        }
    }
}

/// Apply a bounded delta to an existing root using a caller-supplied node
/// loader. Every node returned by `load` is checked against its requested hash
/// and the selected domain before it is used.
pub fn apply_membership_delta<L, E>(
    domain: Domain,
    base_root: Hash256,
    base_key_count: usize,
    changes: &[MembershipChange],
    load: L,
) -> Result<DeltaUpdate, E>
where
    E: From<MembershipError>,
    L: FnMut(Hash256) -> Result<Arc<Node>, E>,
{
    let empty = empty_root_hash(domain);
    if base_root == empty {
        if base_key_count != 0 {
            return Err(E::from(MembershipError::KeyCountMismatch {
                expected: base_key_count,
                actual: 0,
            }));
        }
    } else if base_key_count == 0 {
        return Err(E::from(MembershipError::KeyCountMismatch {
            expected: base_key_count,
            actual: 1,
        }));
    }

    let mut editor = TreeEditor::new(domain, load);
    let mut root = (base_root != empty).then_some(base_root);
    let mut count = base_key_count;
    let mut inserted_keys = 0_usize;
    let mut removed_keys = 0_usize;

    for change in changes {
        let key = match change {
            MembershipChange::Insert(key)
            | MembershipChange::Remove(key)
            | MembershipChange::Put(key, _) => *key,
        };
        if key.domain() != domain {
            return Err(E::from(MembershipError::DomainMismatch {
                expected: domain,
                actual: key.domain(),
            }));
        }
        match change {
            MembershipChange::Insert(_) => {
                let (new_root, changed) = editor.insert(root, key, None)?;
                if changed {
                    root = new_root;
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| E::from(MembershipError::KeyCountOverflow))?;
                    inserted_keys += 1;
                }
            }
            MembershipChange::Put(_, value) => {
                if domain != Domain::LiveUtxo {
                    return Err(E::from(MembershipError::CorruptNode(
                        "value put requires live-UTXO domain",
                    )));
                }
                let (without, removed) = editor.remove(root, key)?;
                let (with_value, inserted) = editor.insert(without, key, Some(*value))?;
                root = with_value;
                if removed {
                    count = count
                        .checked_sub(1)
                        .ok_or_else(|| E::from(MembershipError::KeyCountUnderflow))?;
                    removed_keys += 1;
                }
                if inserted {
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| E::from(MembershipError::KeyCountOverflow))?;
                    inserted_keys += 1;
                }
            }
            MembershipChange::Remove(_) => {
                let (new_root, changed) = editor.remove(root, key)?;
                if changed {
                    root = new_root;
                    count = count
                        .checked_sub(1)
                        .ok_or_else(|| E::from(MembershipError::KeyCountUnderflow))?;
                    removed_keys += 1;
                }
            }
        }
    }

    let operation = editor.operation;
    let node_count_delta = editor.node_count_delta;
    let staged = editor.into_staged();
    let final_root = root.unwrap_or(empty);
    let constructed_nodes = staged.len();
    let new_nodes = reachable_staged_nodes(root, &staged)?;
    let discarded_nodes = constructed_nodes.saturating_sub(new_nodes.len());
    Ok(DeltaUpdate {
        domain,
        base_root,
        root: final_root,
        base_key_count,
        key_count: count,
        inserted_keys,
        removed_keys,
        constructed_nodes,
        discarded_nodes,
        node_count_delta,
        new_nodes,
        stats: DeltaStats {
            changed_keys: inserted_keys + removed_keys,
            node_reads: operation.node_reads,
            node_writes: operation.node_writes,
            node_allocations: operation.node_allocations,
            bytes_written: operation.bytes_written,
            hash_operations: operation.hash_operations,
            key_comparisons: operation.key_comparisons,
            max_depth: operation.max_depth,
        },
    })
}

/// Selects constructed nodes that remain reachable from the final root.
///
/// Existing subtrees stop the walk: their contents were authenticated when the
/// base root was published and are reused wholesale. The cost is proportional
/// to the number of constructed replacement nodes, not total membership.
fn reachable_staged_nodes(
    root: Option<Hash256>,
    staged: &[(Hash256, Arc<Node>)],
) -> Result<Vec<Node>, MembershipError> {
    let Some(root) = root else {
        return Ok(Vec::new());
    };
    let by_hash = staged.iter().cloned().collect::<BTreeMap<_, _>>();
    let mut reachable = BTreeSet::new();
    let mut stack = vec![(root, 0_usize)];
    while let Some((hash, depth)) = stack.pop() {
        if depth > MAX_KEY_BITS {
            return Err(MembershipError::DepthExceeded { depth });
        }
        let Some(node) = by_hash.get(&hash) else {
            continue;
        };
        if !reachable.insert(hash) {
            return Err(MembershipError::CycleOrSharedNode(hash));
        }
        if let Some((left, right)) = node.children() {
            stack.push((left, depth + 1));
            stack.push((right, depth + 1));
        }
    }
    Ok(reachable
        .into_iter()
        .filter_map(|hash| by_hash.get(&hash).map(|node| node.as_ref().clone()))
        .collect())
}

/// An isolated, exact authenticated membership set.
///
/// The engine owns its immutable node store. Reads are fallible: a missing or
/// hash-mismatched node is an error, never a `false` membership answer.
#[derive(Debug)]
pub struct MembershipTree {
    domain: Domain,
    nodes: BTreeMap<Hash256, Arc<Node>>,
    root: Option<Hash256>,
    count: usize,
    metrics: Metrics,
}

impl Clone for MembershipTree {
    fn clone(&self) -> Self {
        Self {
            domain: self.domain,
            nodes: self.nodes.clone(),
            root: self.root,
            count: self.count,
            metrics: Metrics::default(),
        }
    }
}

impl MembershipTree {
    /// Create an empty tree for `domain`.
    pub fn new(domain: Domain) -> Self {
        Self {
            domain,
            nodes: BTreeMap::new(),
            root: None,
            count: 0,
            metrics: Metrics::default(),
        }
    }

    /// Build a tree from an explicit content-addressed node set and root.
    ///
    /// This is the fallible storage boundary: every reachable node must exist,
    /// hash to the requested identity, belong to `domain`, and form a canonical
    /// Patricia trie. Unreachable nodes are retained as unreclaimed storage.
    pub fn load(
        domain: Domain,
        root: Option<Hash256>,
        nodes: impl IntoIterator<Item = Node>,
    ) -> Result<Self, MembershipError> {
        let mut stored: BTreeMap<Hash256, Arc<Node>> = BTreeMap::new();
        for node in nodes {
            if node.domain() != domain {
                return Err(MembershipError::DomainMismatch {
                    expected: domain,
                    actual: node.domain(),
                });
            }
            let hash = node.hash();
            if let Some(existing) = stored.get(&hash) {
                if existing.as_ref() != &node {
                    return Err(MembershipError::HashCollision(hash));
                }
            } else {
                stored.insert(hash, Arc::new(node));
            }
        }
        let normalized_root = root.filter(|value| *value != empty_root_hash(domain));
        let mut tree = Self {
            domain,
            nodes: stored,
            root: normalized_root,
            count: 0,
            metrics: Metrics::default(),
        };
        let summary = tree.scan()?;
        tree.count = summary.key_count;
        Ok(tree)
    }

    /// Build from a key iterator using canonical insertion.
    pub fn from_keys(
        domain: Domain,
        keys: impl IntoIterator<Item = MembershipKey>,
    ) -> Result<Self, MembershipError> {
        let mut tree = Self::new(domain);
        for key in keys {
            tree.insert(key)?;
        }
        Ok(tree)
    }

    /// Tree domain.
    pub const fn domain(&self) -> Domain {
        self.domain
    }

    /// Current authenticated root commitment. The empty set has a
    /// domain-specific non-zero commitment.
    pub fn root_hash(&self) -> Hash256 {
        self.root.unwrap_or_else(|| empty_root_hash(self.domain))
    }

    /// Number of keys in the current set.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when the current set is empty.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Number of immutable nodes retained in the store, including orphans.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Total encoded bytes retained in the store, including orphans.
    pub fn encoded_bytes(&self) -> usize {
        self.nodes.values().map(|node| node.encoded_len()).sum()
    }

    /// Canonical encodings of every retained node, including orphans.
    ///
    /// This is the storage hand-off boundary for future Stage 2 integration.
    pub fn export_nodes(&self) -> Vec<Vec<u8>> {
        self.nodes.values().map(|node| node.encode()).collect()
    }

    /// Snapshot of cumulative operation counters.
    pub fn stats(&self) -> MembershipStats {
        self.metrics.snapshot()
    }

    /// Reset cumulative operation counters without changing membership.
    pub fn reset_stats(&mut self) {
        self.metrics.reset();
    }

    fn require_key(&self, key: &MembershipKey) -> Result<(), MembershipError> {
        if key.domain() == self.domain {
            Ok(())
        } else {
            Err(MembershipError::DomainMismatch {
                expected: self.domain,
                actual: key.domain(),
            })
        }
    }

    fn node(&self, hash: &Hash256) -> Result<&Arc<Node>, MembershipError> {
        let node = self
            .nodes
            .get(hash)
            .ok_or(MembershipError::MissingNode { hash: *hash })?;
        if node.hash() != *hash {
            return Err(MembershipError::NodeHashMismatch {
                requested: *hash,
                actual: node.hash(),
            });
        }
        if node.domain() != self.domain {
            return Err(MembershipError::DomainMismatch {
                expected: self.domain,
                actual: node.domain(),
            });
        }
        Ok(node)
    }

    #[cfg(feature = "witness")]
    pub(crate) fn witness_node(&self, hash: &Hash256) -> Result<&Node, MembershipError> {
        self.node(hash).map(Arc::as_ref)
    }

    /// Exact membership lookup.
    pub fn contains(&self, key: &MembershipKey) -> Result<bool, MembershipError> {
        self.contains_at_root(self.root_hash(), *key)
    }

    /// Exact membership lookup against a retained root commitment.
    pub fn contains_at_root(
        &self,
        root: Hash256,
        key: MembershipKey,
    ) -> Result<bool, MembershipError> {
        self.require_key(&key)?;
        let mut operation = OperationStats::default();
        let result = if root == empty_root_hash(self.domain) {
            false
        } else {
            self.contains_inner(root, &key, &mut operation, 0)?
        };
        self.metrics.record_lookup(operation);
        Ok(result)
    }

    fn contains_inner(
        &self,
        hash: Hash256,
        key: &MembershipKey,
        operation: &mut OperationStats,
        depth: usize,
    ) -> Result<bool, MembershipError> {
        if depth > MAX_KEY_BITS {
            return Err(MembershipError::DepthExceeded { depth });
        }
        operation.node_reads = operation.node_reads.saturating_add(1);
        operation.max_depth = operation.max_depth.max(depth as u64 + 1);
        let node = self.node(&hash)?;
        match &node.kind {
            NodeKind::Leaf(leaf) => Ok(*leaf == *key),
            NodeKind::Branch {
                prefix,
                left,
                right,
            } => {
                operation.key_comparisons =
                    operation.key_comparisons.saturating_add(prefix.len as u64);
                if !key.matches_prefix(prefix) {
                    return Ok(false);
                }
                let next = if key.bit_at(prefix.len as usize) {
                    *right
                } else {
                    *left
                };
                self.contains_inner(next, key, operation, depth + 1)
            }
        }
    }

    /// Insert one key. Returns `true` only when the set changed.
    pub fn insert(&mut self, key: MembershipKey) -> Result<bool, MembershipError> {
        self.require_key(&key)?;
        let update = self.apply_delta(&[MembershipChange::Insert(key)])?;
        Ok(update.inserted_keys == 1)
    }

    /// Delete one key. Returns `true` only when the set changed.
    pub fn remove(&mut self, key: MembershipKey) -> Result<bool, MembershipError> {
        self.require_key(&key)?;
        let update = self.apply_delta(&[MembershipChange::Remove(key)])?;
        Ok(update.removed_keys == 1)
    }

    /// Calculate a candidate root without copying or changing the base tree.
    pub(crate) fn projected_root(
        &self,
        changes: &[MembershipChange],
    ) -> Result<Hash256, MembershipError> {
        Ok(
            apply_state_delta(self.domain, self.root_hash(), self.count, changes, |hash| {
                self.node(&hash).map(Arc::clone)
            })?
            .root,
        )
    }

    /// Prove against a bounded candidate delta without copying the base tree.
    pub(crate) fn projected_proof(
        &self,
        changes: &[MembershipChange],
        key: MembershipKey,
    ) -> Result<MembershipProof, MembershipError> {
        let update =
            apply_state_delta(self.domain, self.root_hash(), self.count, changes, |hash| {
                self.node(&hash).map(Arc::clone)
            })?;
        let staged: BTreeMap<_, _> = update
            .new_nodes
            .into_iter()
            .map(|node| (node.hash(), Arc::new(node)))
            .collect();
        MembershipProof::from_loader(self.domain, update.root, key, |hash| {
            staged
                .get(&hash)
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| self.node(&hash).map(Arc::clone))
        })
    }

    /// Apply a sequence of membership changes in caller order.
    ///
    /// Only nodes reachable from the final root are installed.
    pub fn apply_delta(
        &mut self,
        changes: &[MembershipChange],
    ) -> Result<DeltaUpdate, MembershipError> {
        let update =
            apply_membership_delta(self.domain, self.root_hash(), self.count, changes, |hash| {
                self.node(&hash).map(Arc::clone)
            })?;
        self.check_install(&update)?;
        self.install_delta(&update);
        Ok(update)
    }

    /// Prepare a validated state transition without changing the current root.
    pub(crate) fn prepare_state_delta(
        &self,
        changes: &[MembershipChange],
    ) -> Result<DeltaUpdate, MembershipError> {
        let update =
            apply_state_delta(self.domain, self.root_hash(), self.count, changes, |hash| {
                self.node(&hash).map(Arc::clone)
            })?;
        self.check_install(&update)?;
        Ok(update)
    }

    fn check_install(&self, update: &DeltaUpdate) -> Result<(), MembershipError> {
        if update.root == update.base_root {
            if update.key_count != self.count {
                return Err(MembershipError::KeyCountMismatch {
                    expected: self.count,
                    actual: update.key_count,
                });
            }
        } else {
            for node in &update.new_nodes {
                if let Some(existing) = self.nodes.get(&node.hash())
                    && existing.as_ref() != node
                {
                    return Err(MembershipError::HashCollision(node.hash()));
                }
            }
        }
        Ok(())
    }

    /// Install a plan checked against this tree and its unchanged base root.
    pub(crate) fn install_delta(&mut self, update: &DeltaUpdate) {
        debug_assert_eq!(update.domain, self.domain);
        debug_assert_eq!(update.base_root, self.root_hash());
        debug_assert_eq!(update.base_key_count, self.count);
        if update.root != update.base_root {
            for node in &update.new_nodes {
                self.nodes
                    .entry(node.hash())
                    .or_insert_with(|| Arc::new(node.clone()));
            }
            self.root = (update.root != empty_root_hash(self.domain)).then_some(update.root);
            self.count = update.key_count;
        }
        self.metrics.record_update(OperationStats {
            node_reads: update.stats.node_reads,
            node_writes: update.stats.node_writes,
            node_allocations: update.stats.node_allocations,
            bytes_written: update.stats.bytes_written,
            hash_operations: update.stats.hash_operations,
            key_comparisons: update.stats.key_comparisons,
            max_depth: update.stats.max_depth,
        });
    }

    /// Generate an exact proof for `key` under the current root.
    pub fn proof(&self, key: MembershipKey) -> Result<MembershipProof, MembershipError> {
        self.proof_at(self.root_hash(), key)
    }

    /// Generate an exact proof for `key` under a retained root.
    pub fn proof_at(
        &self,
        root: Hash256,
        key: MembershipKey,
    ) -> Result<MembershipProof, MembershipError> {
        self.require_key(&key)?;
        if root == empty_root_hash(self.domain) {
            return Ok(MembershipProof {
                domain: self.domain,
                key,
                steps: Vec::new(),
                terminal: ProofTerminal::Empty,
            });
        }
        let mut steps = Vec::new();
        let mut expected = root;
        for depth in 0..=MAX_PROOF_STEPS {
            if steps.len() > MAX_PROOF_STEPS {
                return Err(MembershipError::ProofTooLarge { steps: steps.len() });
            }
            let node = self.node(&expected)?;
            match &node.kind {
                NodeKind::Leaf(leaf) => {
                    return Ok(MembershipProof {
                        domain: self.domain,
                        key,
                        steps,
                        terminal: ProofTerminal::Leaf(*leaf, node.value_hash),
                    });
                }
                NodeKind::Branch {
                    prefix,
                    left,
                    right,
                } => {
                    steps.push(ProofStep {
                        prefix: *prefix,
                        left: *left,
                        right: *right,
                    });
                    if !key.matches_prefix(prefix) {
                        return Ok(MembershipProof {
                            domain: self.domain,
                            key,
                            steps,
                            terminal: ProofTerminal::Diverged,
                        });
                    }
                    expected = if key.bit_at(prefix.len as usize) {
                        *right
                    } else {
                        *left
                    };
                }
            }
            if depth == MAX_PROOF_STEPS {
                return Err(MembershipError::DepthExceeded { depth });
            }
        }
        Err(MembershipError::DepthExceeded {
            depth: MAX_PROOF_STEPS,
        })
    }

    /// Fully validate the current root and return authenticated metadata.
    pub fn validate(&self) -> Result<RootSummary, MembershipError> {
        let summary = self.scan()?;
        if summary.key_count != self.count {
            return Err(MembershipError::KeyCountMismatch {
                expected: self.count,
                actual: summary.key_count,
            });
        }
        Ok(summary)
    }

    fn scan(&self) -> Result<RootSummary, MembershipError> {
        let mut state = ScanState::default();
        if let Some(root) = self.root {
            self.scan_node(root, None, 0, &mut state)?;
        }
        Ok(RootSummary {
            domain: self.domain,
            root: self.root_hash(),
            key_count: state.keys.len(),
            node_count: state.node_count,
            max_depth: state.max_depth,
        })
    }

    fn scan_node(
        &self,
        hash: Hash256,
        parent: Option<(BitPrefix, bool)>,
        depth: usize,
        state: &mut ScanState,
    ) -> Result<(), MembershipError> {
        if depth > MAX_KEY_BITS {
            return Err(MembershipError::DepthExceeded { depth });
        }
        if !state.visited.insert(hash) {
            return Err(MembershipError::CycleOrSharedNode(hash));
        }
        state.node_count = state.node_count.saturating_add(1);
        state.max_depth = state.max_depth.max(depth);
        let node = self.node(&hash)?;
        match &node.kind {
            NodeKind::Leaf(key) => {
                if let Some((prefix, bit)) = parent
                    && (!key.matches_prefix(&prefix) || key.bit_at(prefix.len as usize) != bit)
                {
                    return Err(MembershipError::InvalidChildPath);
                }
                if !state.keys.insert(*key) {
                    return Err(MembershipError::DuplicateKey(*key));
                }
                Ok(())
            }
            NodeKind::Branch {
                prefix,
                left,
                right,
            } => {
                if prefix.len as usize >= self.domain.key_bits() {
                    return Err(MembershipError::InvalidPrefixLength {
                        length: prefix.len as usize,
                        key_bits: self.domain.key_bits(),
                    });
                }
                if let Some((parent_prefix, bit)) = parent {
                    if prefix.len <= parent_prefix.len || !prefix.starts_with(&parent_prefix) {
                        return Err(MembershipError::InvalidPathCompression);
                    }
                    if prefix.bit_at(parent_prefix.len as usize) != bit {
                        return Err(MembershipError::InvalidChildPath);
                    }
                }
                self.scan_node(*left, Some((*prefix, false)), depth + 1, state)?;
                self.scan_node(*right, Some((*prefix, true)), depth + 1, state)
            }
        }
    }

    /// Hashes reachable from `root`, in canonical hash order.
    pub fn reachable_nodes(&self, root: Hash256) -> Result<BTreeSet<Hash256>, MembershipError> {
        let mut reachable = BTreeSet::new();
        if root != empty_root_hash(self.domain) {
            self.collect_reachable(root, &mut reachable, 0)?;
        }
        Ok(reachable)
    }

    fn collect_reachable(
        &self,
        hash: Hash256,
        reachable: &mut BTreeSet<Hash256>,
        depth: usize,
    ) -> Result<(), MembershipError> {
        if depth > MAX_KEY_BITS {
            return Err(MembershipError::DepthExceeded { depth });
        }
        if !reachable.insert(hash) {
            return Err(MembershipError::CycleOrSharedNode(hash));
        }
        let node = self.node(&hash)?;
        if let NodeKind::Branch { left, right, .. } = &node.kind {
            self.collect_reachable(*left, reachable, depth + 1)?;
            self.collect_reachable(*right, reachable, depth + 1)?;
        }
        Ok(())
    }

    /// Explicit in-memory reclamation. The current root is always retained;
    /// callers name every additional historical root they need. Each graph is
    /// fully validated before any row is removed. Missing/corrupt roots abort.
    /// Existing callers that do not invoke this method retain all old nodes.
    pub fn collect_unreachable(&mut self, retained: &[Hash256]) -> Result<usize, MembershipError> {
        let roots = std::iter::once(self.root_hash())
            .chain(retained.iter().copied())
            .collect::<BTreeSet<_>>();
        let mut keep = BTreeSet::new();
        for root in roots {
            let hashes = self.reachable_nodes(root)?;
            let nodes = hashes
                .iter()
                .map(|hash| self.node(hash).map(|node| node.as_ref().clone()))
                .collect::<Result<Vec<_>, _>>()?;
            Self::load(self.domain, Some(root), nodes)?.validate()?;
            keep.extend(hashes);
        }
        let before = self.nodes.len();
        self.nodes.retain(|hash, _| keep.contains(hash));
        Ok(before - self.nodes.len())
    }

    /// Encoded bytes reachable from `root`, excluding unreclaimed orphans.
    pub fn reachable_encoded_bytes(&self, root: Hash256) -> Result<usize, MembershipError> {
        let reachable = self.reachable_nodes(root)?;
        let mut total = 0_usize;
        for hash in reachable {
            let node = self.node(&hash)?;
            total = total.saturating_add(node.encoded_len());
        }
        Ok(total)
    }
}

#[derive(Default)]
struct ScanState {
    keys: BTreeSet<MembershipKey>,
    visited: BTreeSet<Hash256>,
    node_count: usize,
    max_depth: usize,
}

/// Reclamation is a Stage 2 design question and is deliberately disabled in
/// this isolated prototype. Retained roots therefore never lose nodes.
pub const RECLAMATION_ENABLED: bool = false;

/// Exact membership, encoding, storage-integrity, and proof failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MembershipError {
    UnknownDomain(u8),
    DomainMismatch {
        expected: Domain,
        actual: Domain,
    },
    InvalidKeyLength {
        domain: Domain,
        expected: usize,
        actual: usize,
    },
    InvalidPrefixLength {
        length: usize,
        key_bits: usize,
    },
    InvalidPrefixEncoding {
        expected: usize,
        actual: usize,
    },
    NonCanonicalPrefixPadding,
    CorruptNode(&'static str),
    CorruptProof(String),
    InvalidEncodedLength {
        kind: &'static str,
        length: usize,
        maximum: usize,
    },
    InvalidNodeLength {
        expected: usize,
        actual: usize,
    },
    UnsupportedProofVersion(u8),
    ProofTooLarge {
        steps: usize,
    },
    TruncatedEncoding,
    TrailingBytes {
        remaining: usize,
    },
    MissingNode {
        hash: Hash256,
    },
    NodeHashMismatch {
        requested: Hash256,
        actual: Hash256,
    },
    HashCollision(Hash256),
    RootMismatch {
        expected: Hash256,
        actual: Hash256,
    },
    NonCanonicalProof(&'static str),
    InvalidLeafPath,
    InvalidChildPath,
    InvalidPathCompression,
    DuplicateKey(MembershipKey),
    CycleOrSharedNode(Hash256),
    KeyCountMismatch {
        expected: usize,
        actual: usize,
    },
    KeyCountOverflow,
    KeyCountUnderflow,
    DepthExceeded {
        depth: usize,
    },
}

impl fmt::Display for MembershipError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDomain(tag) => write!(formatter, "unknown membership domain tag {tag}"),
            Self::DomainMismatch { expected, actual } => write!(
                formatter,
                "membership domain mismatch: expected {}, got {}",
                expected.label(),
                actual.label()
            ),
            Self::InvalidKeyLength {
                domain,
                expected,
                actual,
            } => write!(
                formatter,
                "{} key must be {expected} bytes, got {actual}",
                domain.label()
            ),
            Self::InvalidPrefixLength { length, key_bits } => write!(
                formatter,
                "prefix length {length} is invalid for a {key_bits}-bit key"
            ),
            Self::InvalidPrefixEncoding { expected, actual } => write!(
                formatter,
                "prefix encoding must be {expected} bytes, got {actual}"
            ),
            Self::NonCanonicalPrefixPadding => {
                formatter.write_str("prefix has non-zero unused padding bits")
            }
            Self::CorruptNode(reason) => write!(formatter, "corrupt membership node: {reason}"),
            Self::CorruptProof(reason) => write!(formatter, "corrupt membership proof: {reason}"),
            Self::InvalidEncodedLength {
                kind,
                length,
                maximum,
            } => write!(
                formatter,
                "{kind} encoding is {length} bytes, above the {maximum}-byte bound"
            ),
            Self::InvalidNodeLength { expected, actual } => write!(
                formatter,
                "node encoding must be {expected} bytes, got {actual}"
            ),
            Self::UnsupportedProofVersion(version) => {
                write!(formatter, "unsupported membership proof version {version}")
            }
            Self::ProofTooLarge { steps } => {
                write!(formatter, "proof has {steps} steps, above the bound")
            }
            Self::TruncatedEncoding => formatter.write_str("membership encoding is truncated"),
            Self::TrailingBytes { remaining } => {
                write!(
                    formatter,
                    "membership encoding has {remaining} trailing bytes"
                )
            }
            Self::MissingNode { hash } => write!(formatter, "membership node {hash} is missing"),
            Self::NodeHashMismatch { requested, actual } => write!(
                formatter,
                "membership node is stored as {requested} but hashes to {actual}"
            ),
            Self::HashCollision(hash) => {
                write!(formatter, "membership node hash collision at {hash}")
            }
            Self::RootMismatch { expected, actual } => write!(
                formatter,
                "membership root mismatch: expected {expected}, got {actual}"
            ),
            Self::NonCanonicalProof(reason) => {
                write!(formatter, "non-canonical membership proof: {reason}")
            }
            Self::InvalidLeafPath => {
                formatter.write_str("leaf key does not follow its branch path")
            }
            Self::InvalidChildPath => formatter.write_str("child key has the wrong branch bit"),
            Self::InvalidPathCompression => {
                formatter.write_str("branch prefixes are not a valid absolute compression")
            }
            Self::DuplicateKey(key) => write!(formatter, "duplicate membership key {key:?}"),
            Self::CycleOrSharedNode(hash) => write!(
                formatter,
                "membership graph revisits node {hash}; cycle or non-canonical sharing"
            ),
            Self::KeyCountMismatch { expected, actual } => write!(
                formatter,
                "membership key count is {expected}, authenticated traversal found {actual}"
            ),
            Self::KeyCountOverflow => formatter.write_str("membership key count overflow"),
            Self::KeyCountUnderflow => formatter.write_str("membership key count underflow"),
            Self::DepthExceeded { depth } => {
                write!(formatter, "membership traversal exceeded depth {depth}")
            }
        }
    }
}

impl std::error::Error for MembershipError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(domain: Domain, first: u8, last: u8) -> MembershipKey {
        let mut bytes = vec![0_u8; domain.key_bytes()];
        if let Some(value) = bytes.first_mut() {
            *value = first;
        }
        if let Some(value) = bytes.last_mut() {
            *value = last;
        }
        MembershipKey::from_parts(domain, &bytes).expect("fixture key")
    }

    fn two_key_tree(domain: Domain) -> MembershipTree {
        let first = key(domain, 0x00, 0x01);
        let second = key(domain, 0x01, 0x02);
        MembershipTree::from_keys(domain, [first, second]).expect("fixture tree")
    }

    #[test]
    fn keys_are_exact_and_msb_first() {
        let transaction_id = Hash256::from_bytes([0x80; 32]);
        let seen = MembershipKey::seen_transaction(transaction_id);
        assert_eq!(seen.as_bytes().len(), 32);
        assert_eq!(seen.bit(0), Some(true));
        assert_eq!(seen.bit(1), Some(false));
        assert_eq!(seen.bit(256), None);

        let spent = MembershipKey::spent_outpoint(&OutPoint {
            txid: transaction_id,
            output_index: 0x0102_0304,
        });
        assert_eq!(spent.as_bytes().len(), 36);
        assert_eq!(&spent.as_bytes()[32..], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(spent.output_index(), Some(0x0102_0304));
        assert_eq!(seen.output_index(), None);
        assert_ne!(
            empty_root_hash(Domain::SpentOutPoint),
            empty_root_hash(Domain::SeenTransactionId)
        );
        assert!(matches!(
            MembershipKey::from_parts(Domain::SeenTransactionId, &[1, 2, 3]),
            Err(MembershipError::InvalidKeyLength { .. })
        ));
    }

    #[test]
    fn node_encoding_roundtrips_canonically() {
        let domain = Domain::SeenTransactionId;
        let leaf = Node::new_leaf(domain, key(domain, 0x20, 0x01)).expect("leaf");
        let encoded = leaf.encode();
        assert_eq!(encoded.len(), leaf.encoded_len());
        assert_eq!(Node::decode(domain, &encoded).expect("decoded leaf"), leaf);

        let other = Node::new_leaf(domain, key(domain, 0x20, 0x02)).expect("leaf");
        let prefix = BitPrefix::from_key_prefix(&key(domain, 0x20, 0x01), 15).expect("prefix");
        let branch = Node::new_branch(domain, prefix, leaf.hash(), other.hash()).expect("branch");
        let encoded = branch.encode();
        assert_eq!(encoded.len(), branch.encoded_len());
        assert_eq!(
            Node::decode(domain, &encoded).expect("decoded branch"),
            branch
        );
    }

    #[test]
    fn node_decode_rejects_malformed_encodings() {
        let domain = Domain::SeenTransactionId;
        let leaf = Node::new_leaf(domain, key(domain, 0x20, 0x01)).expect("leaf");
        let encoded = leaf.encode();

        assert!(Node::decode(domain, &[]).is_err());
        assert!(Node::decode(domain, &[9, 2]).is_err());
        assert!(matches!(
            Node::decode(Domain::SpentOutPoint, &encoded),
            Err(MembershipError::DomainMismatch { .. })
        ));
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            Node::decode(domain, &trailing),
            Err(MembershipError::InvalidNodeLength { .. })
        ));
        let mut wrong_key_length = encoded.clone();
        wrong_key_length[2] = 36;
        assert!(matches!(
            Node::decode(domain, &wrong_key_length),
            Err(MembershipError::InvalidKeyLength { .. })
        ));

        let mut prefix_too_long = vec![NODE_TAG_BRANCH, domain.tag(), 0x01, 0x20];
        prefix_too_long.extend_from_slice(&[1; 32]);
        prefix_too_long.extend_from_slice(&[2; 32]);
        assert!(matches!(
            Node::decode(domain, &prefix_too_long),
            Err(MembershipError::InvalidPrefixLength { .. })
        ));

        let mut noncanonical_padding = vec![NODE_TAG_BRANCH, domain.tag(), 0, 1, 0x01];
        noncanonical_padding.extend_from_slice(&[1; 32]);
        noncanonical_padding.extend_from_slice(&[2; 32]);
        assert!(matches!(
            Node::decode(domain, &noncanonical_padding),
            Err(MembershipError::NonCanonicalPrefixPadding)
        ));

        let mut zero_child = vec![NODE_TAG_BRANCH, domain.tag(), 0, 0];
        zero_child.extend_from_slice(Hash256::ZERO.as_bytes());
        zero_child.extend_from_slice(&[2; 32]);
        assert!(matches!(
            Node::decode(domain, &zero_child),
            Err(MembershipError::CorruptNode(_))
        ));

        let mut identical_children = vec![NODE_TAG_BRANCH, domain.tag(), 0, 0];
        identical_children.extend_from_slice(&[1; 32]);
        identical_children.extend_from_slice(&[1; 32]);
        assert!(matches!(
            Node::decode(domain, &identical_children),
            Err(MembershipError::CorruptNode(_))
        ));
    }

    #[test]
    fn proofs_roundtrip_and_reject_oversized_encodings() {
        let domain = Domain::SeenTransactionId;
        let tree = two_key_tree(domain);
        let present = key(domain, 0x00, 0x01);
        let absent = key(domain, 0x7f, 0x7f);

        for key in [present, absent] {
            let proof = tree.proof(key).expect("proof");
            let encoded = proof.encode();
            assert_eq!(encoded.len(), proof.encoded_len());
            let decoded = MembershipProof::decode(&encoded).expect("decoded proof");
            assert_eq!(decoded, proof);
            assert!(decoded.verify(tree.root_hash()).is_ok());
        }

        let mut trailing = tree.proof(present).expect("proof").encode();
        trailing.push(0);
        assert!(matches!(
            MembershipProof::decode(&trailing),
            Err(MembershipError::TrailingBytes { .. })
        ));

        let mut too_many_steps = Vec::new();
        too_many_steps.push(PROOF_VERSION);
        too_many_steps.push(domain.tag());
        too_many_steps.push(domain.key_bytes() as u8);
        too_many_steps.extend_from_slice(present.as_bytes());
        too_many_steps
            .extend_from_slice(&u16::try_from(MAX_PROOF_STEPS + 1).unwrap().to_be_bytes());
        assert!(matches!(
            MembershipProof::decode(&too_many_steps),
            Err(MembershipError::ProofTooLarge { .. })
        ));
        assert!(matches!(
            MembershipProof::decode(&vec![0; MAX_PROOF_BYTES + 1]),
            Err(MembershipError::InvalidEncodedLength { .. })
        ));
    }

    #[test]
    fn missing_and_tampered_nodes_are_errors_not_absence() {
        let domain = Domain::SeenTransactionId;
        let mut tree = two_key_tree(domain);
        let root = tree.root.expect("root");
        let present = key(domain, 0x00, 0x01);
        tree.nodes.remove(&root);
        assert!(matches!(
            tree.contains(&present),
            Err(MembershipError::MissingNode { .. })
        ));
        assert!(matches!(
            tree.proof(present),
            Err(MembershipError::MissingNode { .. })
        ));

        let mut tree = two_key_tree(domain);
        let root = tree.root.expect("root");
        let replacement = Node::new_leaf(domain, key(domain, 0x55, 0x55)).expect("leaf");
        tree.nodes.insert(root, Arc::new(replacement));
        assert!(matches!(
            tree.contains(&present),
            Err(MembershipError::NodeHashMismatch { .. })
        ));
    }

    #[test]
    fn validation_rejects_swapped_branches() {
        let domain = Domain::SeenTransactionId;
        let mut tree = two_key_tree(domain);
        let root = tree.root.expect("root");
        let root_node = tree.nodes.get(&root).expect("root node").clone();
        let NodeKind::Branch {
            prefix,
            left,
            right,
        } = &root_node.kind
        else {
            panic!("fixture root must be a branch");
        };
        let swapped = Node::new_branch(domain, *prefix, *right, *left).expect("swapped branch");
        let swapped_hash = swapped.hash();
        tree.nodes.insert(swapped_hash, Arc::new(swapped));
        tree.root = Some(swapped_hash);
        assert!(matches!(
            tree.validate(),
            Err(MembershipError::InvalidChildPath)
        ));
    }

    #[test]
    fn validation_rejects_inconsistent_leaf_paths() {
        let domain = Domain::SeenTransactionId;
        let wrong_left = Node::new_leaf(domain, key(domain, 0x80, 0x01)).expect("leaf");
        let right = Node::new_leaf(domain, key(domain, 0x01, 0x02)).expect("leaf");
        let prefix = BitPrefix::from_key_prefix(&key(domain, 0x00, 0x00), 0).expect("prefix");
        let root =
            Node::new_branch(domain, prefix, wrong_left.hash(), right.hash()).expect("branch");
        let mut nodes = BTreeMap::new();
        for node in [wrong_left, right, root.clone()] {
            nodes.insert(node.hash(), Arc::new(node));
        }
        let tree = MembershipTree {
            domain,
            nodes,
            root: Some(root.hash()),
            count: 2,
            metrics: Metrics::default(),
        };
        assert!(matches!(
            tree.validate(),
            Err(MembershipError::InvalidChildPath)
        ));
    }

    #[test]
    fn validation_rejects_invalid_path_compression() {
        let domain = Domain::SeenTransactionId;
        let left_leaf = Node::new_leaf(domain, key(domain, 0x00, 0x01)).expect("leaf");
        let right_leaf = Node::new_leaf(domain, key(domain, 0x01, 0x02)).expect("leaf");
        let zero_prefix = BitPrefix::from_key_prefix(&key(domain, 0, 0), 0).expect("prefix");
        let child = Node::new_branch(domain, zero_prefix, left_leaf.hash(), right_leaf.hash())
            .expect("child");
        let far_right = Node::new_leaf(domain, key(domain, 0xff, 0x03)).expect("leaf");
        let root =
            Node::new_branch(domain, zero_prefix, child.hash(), far_right.hash()).expect("root");
        let mut nodes = BTreeMap::new();
        for node in [left_leaf, right_leaf, child, far_right, root.clone()] {
            nodes.insert(node.hash(), Arc::new(node));
        }
        let tree = MembershipTree {
            domain,
            nodes,
            root: Some(root.hash()),
            count: 3,
            metrics: Metrics::default(),
        };
        assert!(matches!(
            tree.validate(),
            Err(MembershipError::InvalidPathCompression)
        ));
    }

    #[test]
    fn proofs_reject_wrong_roots_and_wrong_siblings() {
        let domain = Domain::SeenTransactionId;
        let tree = two_key_tree(domain);
        let present = key(domain, 0x00, 0x01);
        let proof = tree.proof(present).expect("proof");
        assert!(matches!(
            proof.verify(Hash256::from_bytes([0x42; 32])),
            Err(MembershipError::RootMismatch { .. })
        ));

        let mut tampered = proof.clone();
        if let Some(step) = tampered.steps.first_mut() {
            step.left = Hash256::from_bytes([0x44; 32]);
        }
        assert!(matches!(
            tampered.verify(tree.root_hash()),
            Err(MembershipError::RootMismatch { .. })
        ));
    }

    #[test]
    fn absence_proofs_are_exact_for_both_terminals() {
        let domain = Domain::SeenTransactionId;
        let empty = MembershipTree::new(domain);
        let empty_proof = empty.proof(key(domain, 0, 0)).expect("empty proof");
        assert_eq!(
            empty_proof.verify(empty.root_hash()).expect("verified"),
            ProofOutcome::Absent(AbsenceReason::EmptyRoot)
        );

        let tree = two_key_tree(domain);
        let absent = key(domain, 0x00, 0xff);
        let proof = tree.proof(absent).expect("absence proof");
        assert!(matches!(
            proof.verify(tree.root_hash()).expect("verified"),
            ProofOutcome::Absent(_)
        ));
    }

    #[test]
    fn load_reconstructs_the_same_authenticated_root() {
        let domain = Domain::SpentOutPoint;
        let tree = two_key_tree(domain);
        let nodes = tree
            .nodes
            .values()
            .map(|node| node.as_ref().clone())
            .collect::<Vec<_>>();
        let loaded = MembershipTree::load(domain, Some(tree.root_hash()), nodes).expect("load");
        assert_eq!(loaded.root_hash(), tree.root_hash());
        assert_eq!(loaded.len(), tree.len());
        assert_eq!(loaded.validate().expect("valid").key_count, tree.len());
    }

    #[test]
    fn load_retains_unreachable_nodes_without_changing_the_root() {
        let domain = Domain::SeenTransactionId;
        let mut tree =
            MembershipTree::from_keys(domain, [key(domain, 0x00, 1), key(domain, 0x80, 2)])
                .expect("tree");
        assert!(tree.remove(key(domain, 0x80, 2)).expect("remove"));
        let retained = tree.nodes.len();
        let reachable = tree.reachable_nodes(tree.root_hash()).expect("reachable");
        assert!(retained > reachable.len(), "removal must leave an orphan");
        assert_eq!(tree.export_nodes().len(), retained);

        let nodes = tree
            .nodes
            .values()
            .map(|node| node.as_ref().clone())
            .collect::<Vec<_>>();
        let loaded = MembershipTree::load(domain, Some(tree.root_hash()), nodes).expect("load");
        assert_eq!(loaded.root_hash(), tree.root_hash());
        assert_eq!(loaded.len(), 1);
        assert!(!loaded.contains(&key(domain, 0x80, 2)).expect("lookup"));
        assert_eq!(loaded.node_count(), retained);
        const { assert!(!RECLAMATION_ENABLED) };
    }

    #[test]
    fn a_tampered_node_encoding_never_becomes_absence() {
        let domain = Domain::SeenTransactionId;
        let tree = MembershipTree::from_keys(domain, [key(domain, 0x00, 1), key(domain, 0x80, 2)])
            .expect("tree");
        let root = tree.root_hash();
        let mut nodes = tree
            .nodes
            .values()
            .map(|node| node.as_ref().clone())
            .collect::<Vec<_>>();
        let leaf = nodes
            .iter_mut()
            .find(|node| node.is_leaf())
            .expect("leaf node");
        let mut encoded = leaf.encode();
        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;
        *leaf = Node::decode(domain, &encoded).expect("re-decoded leaf");
        assert!(matches!(
            MembershipTree::load(domain, Some(root), nodes),
            Err(MembershipError::MissingNode { .. })
        ));
    }

    #[test]
    fn a_failed_update_leaves_no_partial_mutation() {
        let domain = Domain::SeenTransactionId;
        let mut tree = MembershipTree::from_keys(
            domain,
            [
                key(domain, 0x00, 1),
                key(domain, 0x00, 2),
                key(domain, 0x80, 3),
            ],
        )
        .expect("tree");
        let root = tree.root_hash();
        let count = tree.len();
        let inner = tree
            .nodes
            .values()
            .find(|node| {
                !node.is_leaf()
                    && match &node.kind {
                        NodeKind::Branch { prefix, .. } => prefix.len > 0,
                        NodeKind::Leaf(_) => false,
                    }
            })
            .expect("inner branch")
            .hash();
        tree.nodes.remove(&inner);
        let retained = tree.nodes.len();

        assert!(matches!(
            tree.insert(key(domain, 0x00, 4)),
            Err(MembershipError::MissingNode { .. })
        ));
        assert_eq!(tree.nodes.len(), retained, "staged nodes must not install");
        assert_eq!(tree.root_hash(), root);
        assert_eq!(tree.len(), count);
    }

    /// Pins the canonical encoding. Changing any of these values changes node
    /// identities and therefore requires an explicit version bump.
    #[test]
    fn documented_encoding_vectors_are_stable() {
        assert_eq!(
            empty_root_hash(Domain::SpentOutPoint).to_hex(),
            "fe49d8356b3b3775d37392e962d9e36e5868db53f17afd827d90e47bf0f6c2e0"
        );
        assert_eq!(
            empty_root_hash(Domain::SeenTransactionId).to_hex(),
            "ef562dfca410f82d0acf5b432e624dd7455af72bb6a1af3b61498042b84e9027"
        );

        for (domain, expected) in [
            (
                Domain::SpentOutPoint,
                "4e18c26b4be9612a707b96eb7f5be40b1d78b030569c4316e0866de4324c109c",
            ),
            (
                Domain::SeenTransactionId,
                "5ab389497921daa113d5118ba32be8e80316718d8982fd82d7fe0ab74585ac59",
            ),
        ] {
            let mut keys = Vec::new();
            for (first, last) in [(0x00_u8, 0x11_u8), (0x7F, 0x22), (0x80, 0x33)] {
                let mut bytes = vec![0_u8; domain.key_bytes()];
                bytes[0] = first;
                bytes[1] = 0x01;
                let last_index = domain.key_bytes() - 1;
                bytes[last_index] = last;
                keys.push(MembershipKey::from_parts(domain, &bytes).expect("vector key"));
            }
            let tree = MembershipTree::from_keys(domain, keys).expect("vector tree");
            assert_eq!(tree.root_hash().to_hex(), expected, "{}", domain.label());
        }
    }
}
