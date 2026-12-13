//! Reconstruct optional proof caches only from already validated canonical state.
//! Bad lineage is never accepted. Structurally rejected caches are preserved;
//! I/O or database-open errors (including another writer) fail closed.
use crate::{
    Blockchain, Hash256, NetworkParams,
    authenticated_history::DomainMembershipIndex,
    authenticated_utxo::{AuthenticatedUtxoIndex, IndexContext, RetentionPolicy},
    membership_store::MembershipStoreError,
};
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn index_context(params: &NetworkParams, genesis: Hash256) -> IndexContext {
    let mut network = b"gensye/janus-ii/index-network/v1\0".to_vec();
    network.extend_from_slice(params.network_id.as_bytes());
    network.extend_from_slice(&params.magic);
    network.extend_from_slice(genesis.as_bytes());
    IndexContext {
        network: crate::hash::double_sha256(&network),
        // Local derived caches deliberately bind the complete compiled rule
        // schedule. They are distinct from child-authenticated historical proofs.
        consensus_profile: params.checkpoint_profile_for_proofs(),
    }
}
fn regular(path: &Path) -> Result<(), MembershipStoreError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() && !m.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(MembershipStoreError::Corrupt(
            "derived path must be a regular file",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(MembershipStoreError::Io(e)),
    }
}
fn preserve(path: &Path, error: &MembershipStoreError) -> Result<(), MembershipStoreError> {
    if matches!(
        error,
        MembershipStoreError::Io(_) | MembershipStoreError::Database(_)
    ) {
        return Err(MembershipStoreError::CorruptOwned(format!(
            "cache open failed without quarantine: {error}"
        )));
    }
    regular(path)?;
    if path.exists() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let name = path
            .file_name()
            .ok_or(MembershipStoreError::Corrupt("derived filename"))?
            .to_string_lossy();
        let saved = path.with_file_name(format!("{name}.rejected-{}-{stamp}", std::process::id()));
        // Never overwrite an earlier diagnostic cache, even on a clock collision.
        if saved.exists() {
            return Err(MembershipStoreError::Corrupt("quarantine path collision"));
        }
        fs::rename(path, &saved).map_err(MembershipStoreError::Io)?;
        eprintln!(
            "Preserved rejected derived cache {}: {error}",
            saved.display()
        );
    }
    Ok(())
}
pub fn recover_live(
    directory: &Path,
    chain: &Blockchain,
) -> Result<AuthenticatedUtxoIndex, MembershipStoreError> {
    let path = directory.join("janus-live-utxo.redb");
    regular(&path)?;
    let context = index_context(chain.params(), chain.genesis_hash());
    let open = || AuthenticatedUtxoIndex::open(&path, context, RetentionPolicy::default());
    let mut index = match open() {
        Ok(i) => i,
        Err(e) => {
            preserve(&path, &e)?;
            open()?
        }
    };
    if !index.matches_canonical(chain.tip().hash(), chain.height(), chain.utxos())? {
        index.rebuild_from_canonical(chain.tip().hash(), chain.height(), chain.utxos())?;
    }
    if !index.matches_canonical(chain.tip().hash(), chain.height(), chain.utxos())? {
        return Err(MembershipStoreError::Corrupt(
            "reconstructed live cache mismatch",
        ));
    }
    Ok(index)
}
pub fn recover_history(
    directory: &Path,
    chain: &Blockchain,
) -> Result<DomainMembershipIndex, MembershipStoreError> {
    let path = directory.join("janus-history.redb");
    regular(&path)?;
    let context = index_context(chain.params(), chain.genesis_hash());
    let open = || DomainMembershipIndex::open(&path, context, RetentionPolicy::default());
    let mut index = match open() {
        Ok(i) => i,
        Err(e) => {
            preserve(&path, &e)?;
            open()?
        }
    };
    if !index.matches_canonical(chain.tip().hash(), chain.height(), chain.utxos())? {
        index.rebuild_from_canonical(chain.tip().hash(), chain.height(), chain.utxos())?;
    }
    Ok(index)
}
