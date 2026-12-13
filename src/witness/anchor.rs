use super::{Boundary, Domain, Error, Result};
use crate::{
    Blockchain, Hash256, NetworkParams, authenticated_utxo::IndexContext, hash::double_sha256,
};

pub(super) const DOMAINS: [Domain; 3] = [
    Domain::SpentOutPoint,
    Domain::SeenTransactionId,
    Domain::LiveUtxo,
];

pub(super) const fn index(domain: Domain) -> usize {
    domain.tag() as usize - 1
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Roots {
    pub live: Hash256,
    pub spent: Hash256,
    pub seen: Hash256,
}

impl Roots {
    pub(super) const fn of(boundary: Boundary) -> Self {
        Self {
            live: boundary.utxo_root,
            spent: boundary.spent_root,
            seen: boundary.seen_root,
        }
    }

    pub fn get(self, domain: Domain) -> Hash256 {
        match domain {
            Domain::LiveUtxo => self.live,
            Domain::SpentOutPoint => self.spent,
            Domain::SeenTransactionId => self.seen,
        }
    }

    pub(super) fn set(&mut self, domain: Domain, root: Hash256) {
        match domain {
            Domain::LiveUtxo => self.live = root,
            Domain::SpentOutPoint => self.spent = root,
            Domain::SeenTransactionId => self.seen = root,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustSource {
    NativeState,
    QualifiedChild(Hash256),
}

/// Provenance comes from an independently obtained native chain. The witness
/// envelope cannot create this type.
#[derive(Clone, Copy, Debug)]
pub struct TrustedBoundary {
    state: Boundary,
    // A qualified parent is reusable only under the rules that accepted it.
    // The public commitment domain itself can survive a rule change.
    validation_profile: Hash256,
    source: TrustSource,
}

pub(super) fn context(params: &NetworkParams, child_height: u64) -> IndexContext {
    IndexContext {
        network: double_sha256(params.network_id.as_bytes()),
        consensus_profile: params.commitment_profile_for_child(child_height),
    }
}

impl TrustedBoundary {
    /// Establish the tip boundary from locally replayed or qualified full
    /// state. This may initialize the native authenticated-state cache.
    pub fn from_chain(chain: &Blockchain) -> Result<Self> {
        let _work = super::reserve_work()?;
        let height = chain.height();
        let child_height = height.checked_add(1).ok_or(Error::UnavailableAnchor)?;
        Ok(Self {
            state: chain.utxos().parent_state_commitment(
                &context(chain.params(), child_height),
                chain.tip().hash(),
                height,
            ),
            validation_profile: chain.params().checkpoint_profile_at_height(height),
            source: TrustSource::NativeState,
        })
    }

    /// Authenticate the offered parent commitment using a child already
    /// validated on the supplied native active chain. Works for historical
    /// parents without reconstructing their UTXO maps again.
    pub fn from_qualified_child(chain: &Blockchain, state: Boundary) -> Result<Self> {
        let _work = super::reserve_work()?;
        let height = state
            .parent_height
            .checked_add(1)
            .ok_or(Error::UnavailableAnchor)?;
        let params = chain.params();
        if !params.state_commitment_active_at(height) {
            return Err(Error::UnavailableAnchor);
        }
        let child = usize::try_from(height)
            .ok()
            .and_then(|index| chain.blocks().get(index))
            .ok_or(Error::UnavailableAnchor)?;
        if state.context != context(params, height) {
            return Err(Error::WrongBoundary);
        }
        state
            .verify_candidate(child, true)
            .map_err(|_| Error::WrongBoundary)?;
        Ok(Self {
            state,
            validation_profile: params.checkpoint_profile_at_height(state.parent_height),
            source: TrustSource::QualifiedChild(child.hash()),
        })
    }

    pub const fn boundary(self) -> Boundary {
        self.state
    }

    pub(super) fn matches_validation_profile(self, params: &NetworkParams) -> bool {
        self.validation_profile == params.checkpoint_profile_at_height(self.state.parent_height)
    }

    pub const fn source(self) -> TrustSource {
        self.source
    }

    #[cfg(test)]
    pub(super) fn reference_vector(state: Boundary) -> Self {
        Self {
            state,
            validation_profile: state.context.consensus_profile,
            source: TrustSource::NativeState,
        }
    }
}
