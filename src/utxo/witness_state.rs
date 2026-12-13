//! Native read gates for the offline witness lane.

use super::*;
use crate::{
    membership::Node,
    witness::{self, Error, Fact, Roots, Verified},
};
use std::time::{Duration, Instant};

impl UtxoOverlay<'_> {
    pub(super) fn require_witness_read(
        &self,
        key: impl FnOnce() -> MembershipKey,
    ) -> Result<(), TransactionError> {
        if let Some(verified) = self.witness {
            let key = key();
            if !verified.authorizes(key) {
                return Err(TransactionError::InsufficientWitness(key));
            }
        }
        Ok(())
    }
}

pub(crate) struct WitnessBlock {
    pub delta: UtxoDelta,
    pub fees: Amount,
    pub changes: [Vec<MembershipChange>; 3],
    pub native_time: Duration,
    pub authorization_time: Duration,
}

impl UtxoSet {
    pub(crate) fn witness_node(&self, domain: Domain, hash: Hash256) -> witness::Result<&Node> {
        let trees = self.authenticated.get().ok_or(Error::UnavailableAnchor)?;
        let tree = match domain {
            Domain::LiveUtxo => &trees.live,
            Domain::SpentOutPoint => &trees.spent,
            Domain::SeenTransactionId => &trees.seen,
        };
        Ok(tree.witness_node(&hash)?)
    }

    pub(crate) fn matches_witness_roots(&self, roots: Roots) -> witness::Result<bool> {
        let trees = self.authenticated.get().ok_or(Error::UnavailableAnchor)?;
        Ok(trees.live.root_hash() == roots.live
            && trees.spent.root_hash() == roots.spent
            && trees.seen.root_hash() == roots.seen)
    }

    /// Materialize only authenticated present facts. Every fallthrough
    /// to the sparse base must pass the authenticated read gate.
    pub(crate) fn apply_verified_block(
        verified: &Verified<'_>,
        block: &Block,
        params: &NetworkParams,
        max_changes: usize,
    ) -> witness::Result<WitnessBlock> {
        let mut base = Self {
            issued_subsidy: verified.boundary().issued_subsidy,
            ..Self::default()
        };
        for domain in [
            Domain::SpentOutPoint,
            Domain::SeenTransactionId,
            Domain::LiveUtxo,
        ] {
            for &key in verified.keys(domain) {
                match (domain, verified.read(key)?) {
                    (_, None) => {}
                    (Domain::LiveUtxo, Some(Fact::Live(entry))) => {
                        base.entries.insert(witness::outpoint(key), entry.clone());
                    }
                    (Domain::SpentOutPoint, Some(Fact::Member)) => {
                        base.spent_outpoints.insert(witness::outpoint(key));
                    }
                    (Domain::SeenTransactionId, Some(Fact::Member)) => {
                        base.seen_transaction_ids.insert(key.transaction_id());
                    }
                    _ => return Err(Error::Invalid("authenticated fact domain")),
                }
            }
        }
        let mut overlay = UtxoOverlay::new(&base);
        overlay.witness = Some(verified);
        let started = Instant::now();
        let mut authorization_time = Duration::ZERO;
        let fees = overlay.apply_block_with_jobs(
            block,
            params,
            &mut JobSink::TimedInline(&mut authorization_time),
        )?;
        let native_time = started.elapsed();
        let records = overlay.entries.len() + overlay.spent.len() + overlay.seen.len();
        if records > max_changes {
            return Err(Error::Limit("overlay changes"));
        }
        let (live, spent, seen) = overlay.authentication_changes()?;
        Ok(WitnessBlock {
            delta: overlay.into_delta(),
            fees,
            changes: [spent, seen, live],
            native_time,
            authorization_time,
        })
    }

    pub(crate) fn project_full_witness_comparison(
        &self,
        block: &Block,
        params: &NetworkParams,
        parent: ParentStateCommitment,
    ) -> Result<(UtxoDelta, Amount, ParentStateCommitment), TransactionError> {
        let mut overlay = UtxoOverlay::new(self);
        let fees = overlay.apply_block(block, params)?;
        let projected =
            overlay.state_commitment(parent.context, parent.parent_hash, parent.parent_height)?;
        Ok((overlay.into_delta(), fees, projected))
    }
}
