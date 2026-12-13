//! GROUP authorization on the native transaction wire format.
mod owner;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use sha2::{Digest, Sha256};

use crate::{Hash256, NetworkParams, Transaction, TransactionError, TxOutput};

pub use owner::{Component, PublicKeys, SigningKeys, Suite};

const MARKER: &[u8; 4] = b"GRP1";
const SIGNING_DOMAIN: &[u8] = b"GENSYE-NATIVE-GROUP-SIGHASH-ALL\0\x01";
pub(crate) const MAX_GROUPS: usize = 18;
/// Virtual bytes per grouped input, in addition to its full encoded size.
/// Includes headroom for wider previous recipients and repeated state access.
pub(crate) const STATE_BYTES_PER_INPUT: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedSuite(u8),
    Malformed,
    ExceedsBounds,
    ResourceUnavailable,
    InvalidSignature { group: usize, component: Component },
    ProviderSigning,
    Native(TransactionError),
}

impl From<TransactionError> for Error {
    fn from(error: TransactionError) -> Self {
        Self::Native(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Native(error) => error.fmt(f),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
struct Group {
    keys: PublicKeys,
    members: Vec<u16>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AuthorizationPreference {
    #[default]
    Automatic,
    Ordinary,
}

pub fn is_grouped(tx: &Transaction) -> bool {
    tx.inputs.first().is_some_and(|input| {
        input.previous_output.is_some() && input.unlocking_data.starts_with(MARKER)
    })
}

/// Returns the canonical group count and weighted verification cost, when grouped.
pub fn authorization_summary(tx: &Transaction) -> Result<Option<(usize, usize)>> {
    if !is_grouped(tx) {
        return Ok(None);
    }
    let witness = Witness::decode(tx)?;
    Ok(Some((witness.groups.len(), witness.work)))
}

pub(crate) fn resource_surcharge(tx: &Transaction) -> usize {
    if is_grouped(tx) {
        tx.inputs.len().saturating_mul(STATE_BYTES_PER_INPUT)
    } else {
        0
    }
}

pub(crate) fn check_block_resources(
    block: &crate::Block,
    params: &NetworkParams,
) -> std::result::Result<(), TransactionError> {
    if params.group_active_at(block.header.height) {
        let surcharge = block
            .transactions
            .iter()
            .skip(1)
            .map(resource_surcharge)
            .fold(0_usize, usize::saturating_add);
        if surcharge != 0
            && crate::network::objects::encoded_block_len_checked(block)
                .and_then(|bytes| bytes.checked_add(surcharge))
                .is_none_or(|charged| charged > params.max_block_bytes)
        {
            return Err(TransactionError::GroupBlockResourceLimit);
        }
    }
    Ok(())
}

fn partition(keys_by_input: &[PublicKeys]) -> Result<Vec<Group>> {
    let mut group_by_owner = BTreeMap::new();
    let mut groups = reserve(keys_by_input.len().min(MAX_GROUPS))?;
    let mut work = 0;
    for (index, keys) in keys_by_input.iter().enumerate() {
        let group = *group_by_owner.entry(keys).or_insert_with(|| groups.len());
        if group == groups.len() {
            work += usize::from(keys.suite().native().verification_cost);
            if work > MAX_GROUPS {
                return Err(Error::ExceedsBounds);
            }
            groups.push(Group {
                keys: keys.clone(),
                members: Vec::new(),
            });
        }
        let members = &mut groups[group].members;
        members
            .try_reserve(1)
            .map_err(|_| Error::ResourceUnavailable)?;
        members.push(u16::try_from(index).map_err(|_| Error::ExceedsBounds)?);
    }
    Ok(groups)
}

fn validate_partition(input_count: usize, groups: &[Group]) -> Result<()> {
    let mut covered = reserve(input_count)?;
    covered.resize(input_count, false);
    let mut owners = BTreeSet::new();
    let mut last_first = None;
    for group in groups {
        let first = *group.members.first().ok_or(Error::Malformed)?;
        if last_first.is_some_and(|previous| previous >= first)
            || !group.members.windows(2).all(|pair| pair[0] < pair[1])
            || !owners.insert(&group.keys)
        {
            return Err(Error::Malformed);
        }
        last_first = Some(first);
        for &member in &group.members {
            let slot = covered
                .get_mut(usize::from(member))
                .ok_or(Error::Malformed)?;
            if std::mem::replace(slot, true) {
                return Err(Error::Malformed);
            }
        }
    }
    if covered.iter().any(|&slot| !slot) {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub(crate) struct Witness<'a> {
    groups: Vec<Group>,
    prefix: &'a [u8],
    signatures: &'a [u8],
    work: usize,
}

impl<'a> Witness<'a> {
    pub(crate) fn decode(tx: &'a Transaction) -> Result<Self> {
        let bytes = &tx.inputs.first().ok_or(Error::Malformed)?.unlocking_data;
        if tx.version != crate::PROTOCOL_VERSION
            || !is_grouped(tx)
            || tx
                .inputs
                .iter()
                .skip(1)
                .any(|input| !input.unlocking_data.is_empty())
        {
            return Err(Error::Malformed);
        }
        let mut reader = Reader(&bytes[MARKER.len()..]);
        let count = reader.count(tx.inputs.len().min(MAX_GROUPS))?;
        let mut groups = reserve(count)?;
        let mut remaining_members = tx.inputs.len();
        let mut work = 0;
        let mut signature_bytes = 0;
        for _ in 0..count {
            let suite = Suite::from_id(reader.take(1)?[0])?;
            work += usize::from(suite.native().verification_cost);
            if work > MAX_GROUPS {
                return Err(Error::ExceedsBounds);
            }
            let count = reader.count(remaining_members)?;
            remaining_members -= count;
            let mut members = reserve(count)?;
            for _ in 0..count {
                members.push(reader.u16()?);
            }
            let keys = PublicKeys::from_bytes(suite, reader.take(suite.key_bytes())?)?;
            groups.push(Group { keys, members });
            signature_bytes += suite.signature_bytes();
        }
        validate_partition(tx.inputs.len(), &groups)?;
        if reader.0.len() != signature_bytes {
            return Err(Error::Malformed);
        }
        Ok(Self {
            groups,
            prefix: &bytes[..bytes.len() - signature_bytes],
            signatures: reader.0,
            work,
        })
    }

    pub(crate) fn work(&self) -> usize {
        self.work
    }

    pub(crate) fn check_height(
        &self,
        height: u64,
        params: &NetworkParams,
    ) -> std::result::Result<(), TransactionError> {
        if !params.group_active_at(height) {
            return Err(TransactionError::GroupNotActive);
        }
        if self.work > params.max_post_quantum_inputs_at(height) {
            return Err(TransactionError::PostQuantumInputLimit);
        }
        Ok(())
    }

    pub(crate) fn verify_ownership(
        &self,
        previous: &[&TxOutput],
    ) -> std::result::Result<(), TransactionError> {
        verify_ownership(&self.groups, previous)
    }

    pub(crate) fn jobs(
        self,
        prefix: Sha256,
    ) -> impl Iterator<Item = (PublicKeys, &'a [u8], Hash256, usize)> {
        let mut signatures = self.signatures;
        self.groups
            .into_iter()
            .enumerate()
            .map(move |(ordinal, group)| {
                let (signature, rest) = signatures.split_at(group.keys.suite().signature_bytes());
                signatures = rest;
                let digest = group_digest(&prefix, ordinal);
                (group.keys, signature, digest, usize::from(group.members[0]))
            })
    }

    pub(crate) fn digest_prefix(
        &self,
        tx: &Transaction,
        previous: &[&TxOutput],
        params: &NetworkParams,
    ) -> Result<Sha256> {
        digest_prefix(tx, previous, self.prefix, params)
    }
}

fn verify_ownership(
    groups: &[Group],
    previous: &[&TxOutput],
) -> std::result::Result<(), TransactionError> {
    for group in groups {
        let owner = group.keys.ownership_condition().recipient();
        for &member in &group.members {
            let index = usize::from(member);
            if previous
                .get(index)
                .is_none_or(|output| output.recipient != owner)
            {
                return Err(TransactionError::PublicKeyHashMismatch(index));
            }
        }
    }
    Ok(())
}

fn digest_prefix(
    tx: &Transaction,
    previous: &[&TxOutput],
    descriptors: &[u8],
    params: &NetworkParams,
) -> Result<Sha256> {
    let mut prefix = Sha256::new();
    prefix.update(SIGNING_DOMAIN);
    prefix.update((params.network_id.len() as u64).to_le_bytes());
    prefix.update(params.network_id.as_bytes());
    // Bind the deterministic genesis inputs without searching for its nonce.
    // The tagged nonce option distinguishes a configured nonce from mining
    // from zero. Activation heights and ordinary chain tip are outside this
    // identity so an otherwise identical funding transaction can relocate.
    prefix.update(params.genesis_timestamp.to_le_bytes());
    prefix.update(params.pow_limit.as_bytes());
    prefix.update(params.genesis_allocation.as_base_units().to_le_bytes());
    prefix.update([u8::from(params.genesis_nonce.is_some())]);
    prefix.update(params.genesis_nonce.unwrap_or_default().to_le_bytes());
    for text in [
        params.genesis_message.as_bytes(),
        params.genesis_founder_address.unwrap_or("").as_bytes(),
    ] {
        prefix.update((text.len() as u64).to_le_bytes());
        prefix.update(text);
    }
    tx.write_signing_prefix(previous, params.magic, |part| prefix.update(part))
        .map_err(|_| TransactionError::InvalidSigningPreimage)?;
    prefix.update(descriptors);
    Ok(prefix)
}

fn group_digest(prefix: &Sha256, ordinal: usize) -> Hash256 {
    let mut first = prefix.clone();
    first.update((ordinal as u16).to_le_bytes());
    Hash256::from_bytes(Sha256::digest(first.finalize()).into())
}

/// Signs a prepared transaction. The caller is responsible for reviewing the
/// proposal and prior-output claims, and for confirming the node's schedule.
pub fn sign(
    transaction: &mut Transaction,
    previous: &[&TxOutput],
    keys: &[SigningKeys<'_>],
    height: u64,
    params: &NetworkParams,
) -> Result<()> {
    if !params.group_active_at(height) {
        return Err(TransactionError::GroupNotActive.into());
    }
    if transaction.version != crate::PROTOCOL_VERSION
        || keys.is_empty()
        || keys.len() != transaction.inputs.len()
        || keys.len() != previous.len()
        || keys.len() > params.max_transaction_inputs
        || transaction.outputs.is_empty()
        || transaction.outputs.len() > params.max_transaction_outputs
        || transaction
            .inputs
            .iter()
            .any(|input| input.previous_output.is_none() || !input.unlocking_data.is_empty())
    {
        return Err(Error::Malformed);
    }
    let public_keys = keys
        .iter()
        .map(SigningKeys::public_keys)
        .collect::<Result<Vec<_>>>()?;
    let groups = partition(&public_keys)?;
    verify_ownership(&groups, previous)?;
    let mut work = 0;
    let mut size = MARKER.len() + 2;
    for group in &groups {
        let suite = group.keys.suite();
        work += usize::from(suite.native().verification_cost);
        size += 3 + 2 * group.members.len() + suite.key_bytes() + suite.signature_bytes();
    }
    if work > params.max_post_quantum_inputs_at(height)
        || transaction
            .encoded_len_with_unlocking_lengths(|index, _| if index == 0 { size } else { 0 })
            .is_none_or(|bytes| bytes > params.max_transaction_bytes)
    {
        return Err(Error::ExceedsBounds);
    }
    let mut witness = reserve(size)?;
    witness.extend_from_slice(MARKER);
    witness.extend_from_slice(&(groups.len() as u16).to_le_bytes());
    for group in &groups {
        witness.push(group.keys.suite() as u8);
        witness.extend_from_slice(&(group.members.len() as u16).to_le_bytes());
        for member in &group.members {
            witness.extend_from_slice(&member.to_le_bytes());
        }
        witness.extend_from_slice(group.keys.bytes());
    }
    let prefix = digest_prefix(transaction, previous, &witness, params)?;
    for (ordinal, group) in groups.iter().enumerate() {
        let authority = keys[usize::from(group.members[0])];
        witness.extend_from_slice(&authority.sign(group_digest(&prefix, ordinal))?);
    }
    debug_assert_eq!(size, witness.len());
    transaction.inputs[0].unlocking_data = witness;
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (field, tail) = self.0.split_at_checked(len).ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(field)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().expect("fixed width"),
        ))
    }

    fn count(&mut self, max: usize) -> Result<usize> {
        let count = usize::from(self.u16()?);
        if !(1..=max).contains(&count) {
            return Err(Error::Malformed);
        }
        Ok(count)
    }
}

fn reserve<T>(count: usize) -> Result<Vec<T>> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| Error::ResourceUnavailable)?;
    Ok(values)
}
