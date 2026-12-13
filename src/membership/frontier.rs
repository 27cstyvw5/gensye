//! Batch editor for authenticated bases and distinct, ordered-by-key changes.
use super::{
    BitPrefix, DeltaStats, DeltaUpdate, Domain, Hash256, MembershipChange, MembershipError,
    MembershipKey, Node, NodeKind, OperationStats, apply_membership_delta, empty_root_hash,
};
use std::sync::{Arc, OnceLock};

// Keep small batches on the replacement-path editor. The comparison mode
// also exercises FRONTIER below this threshold.
const MIN_BATCH: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Sequential,
    Batch,
    Compare,
}

fn mode() -> Mode {
    static MODE: OnceLock<Mode> = OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("GENSYE_FRONTIER_MODE").as_deref() {
        Ok("sequential") => Mode::Sequential,
        Ok("batch") => Mode::Batch,
        Ok("compare") => Mode::Compare,
        _ => Mode::Auto,
    })
}

pub(crate) fn apply_state_delta<L, E>(
    domain: Domain,
    base: Hash256,
    base_keys: usize,
    changes: &[MembershipChange],
    mut load: L,
) -> Result<DeltaUpdate, E>
where
    E: From<MembershipError>,
    L: FnMut(Hash256) -> Result<Arc<Node>, E>,
{
    let mode = mode();
    if mode == Mode::Sequential || (mode == Mode::Auto && changes.len() < MIN_BATCH) {
        return apply_membership_delta(domain, base, base_keys, changes, load);
    }

    let Some(sorted) = distinct_changes(domain, changes) else {
        return apply_membership_delta(domain, base, base_keys, changes, load);
    };
    let candidate = apply_distinct(domain, base, base_keys, &sorted, &mut load)?;
    if mode == Mode::Compare {
        let expected = apply_membership_delta(domain, base, base_keys, changes, load)?;
        if candidate.root != expected.root {
            return Err(MembershipError::RootMismatch {
                expected: expected.root,
                actual: candidate.root,
            }
            .into());
        }
        if candidate.key_count != expected.key_count
            || candidate.node_count_delta != expected.node_count_delta
            || candidate.inserted_keys != expected.inserted_keys
            || candidate.removed_keys != expected.removed_keys
        {
            return Err(MembershipError::CorruptNode(
                "FRONTIER count differs from sequential editor",
            )
            .into());
        }
    }
    Ok(candidate)
}

fn key(change: &MembershipChange) -> &MembershipKey {
    match change {
        MembershipChange::Insert(key)
        | MembershipChange::Put(key, _)
        | MembershipChange::Remove(key) => key,
    }
}

fn distinct_changes(domain: Domain, changes: &[MembershipChange]) -> Option<Vec<MembershipChange>> {
    if changes.iter().any(|change| {
        key(change).domain() != domain
            || match change {
                MembershipChange::Insert(_) => domain == Domain::LiveUtxo,
                MembershipChange::Put(_, _) => domain != Domain::LiveUtxo,
                MembershipChange::Remove(_) => false,
            }
    }) {
        return None;
    }
    let mut sorted = changes.to_vec();
    sorted.sort_unstable_by(|a, b| key(a).cmp(key(b)));
    sorted
        .windows(2)
        .all(|pair| key(&pair[0]) != key(&pair[1]))
        .then_some(sorted)
}

/// An authenticated subtree and the disjoint prefix interval it occupies
/// in this batch. The interval can be inherited directly from a trusted parent.
#[derive(Clone, Copy)]
struct Subtree {
    prefix: BitPrefix,
    hash: Hash256,
}

fn child_interval(mut prefix: BitPrefix, right: bool) -> BitPrefix {
    let split = usize::from(prefix.len);
    if right {
        prefix.bytes[split / 8] |= 0x80 >> (split % 8);
    }
    prefix.len += 1;
    prefix
}

struct BatchEditor<L> {
    domain: Domain,
    load: L,
    subtrees: Vec<Subtree>,
    nodes: Vec<Node>,
    stats: OperationStats,
    inserted: usize,
    removed: usize,
}

impl<L> BatchEditor<L> {
    fn stage(&mut self, node: Node) -> Hash256 {
        let hash = node.hash();
        self.stats.hash_operations += 1;
        self.stats.bytes_written += node.encoded_len() as u64;
        self.nodes.push(node);
        hash
    }

    fn add_leaf(
        &mut self,
        key: MembershipKey,
        value: Option<Hash256>,
    ) -> Result<(), MembershipError> {
        let hash = self.stage(Node::new_committed_leaf(self.domain, key, value)?);
        let prefix = BitPrefix {
            bytes: key.bytes,
            len: self.domain.key_bits() as u16,
        };
        self.subtrees.push(Subtree { prefix, hash });
        self.inserted += 1;
        Ok(())
    }

    fn add_absent(&mut self, changes: &[MembershipChange]) -> Result<(), MembershipError> {
        for change in changes {
            match *change {
                MembershipChange::Insert(key) => self.add_leaf(key, None)?,
                MembershipChange::Put(key, value) => self.add_leaf(key, Some(value))?,
                MembershipChange::Remove(_) => {}
            }
        }
        Ok(())
    }

    // Collect in key order. All changes outside the loaded node's interval
    // are absent from this subtree. An untouched child keeps its original
    // hash and the interval implied by its parent's split.
    fn collect<E>(
        &mut self,
        hash: Hash256,
        interval: Option<BitPrefix>,
        changes: &[MembershipChange],
        depth: usize,
    ) -> Result<bool, E>
    where
        E: From<MembershipError>,
        L: FnMut(Hash256) -> Result<Arc<Node>, E>,
    {
        if let Some(prefix) = interval
            && changes.is_empty()
        {
            self.subtrees.push(Subtree { prefix, hash });
            return Ok(false);
        }
        if depth > self.domain.key_bits() {
            return Err(MembershipError::DepthExceeded { depth }.into());
        }
        self.stats.node_reads += 1;
        self.stats.max_depth = self.stats.max_depth.max(depth as u64 + 1);
        let node = (self.load)(hash)?;
        if node.hash() != hash {
            return Err(MembershipError::NodeHashMismatch {
                requested: hash,
                actual: node.hash(),
            }
            .into());
        }
        if node.domain() != self.domain {
            return Err(MembershipError::DomainMismatch {
                expected: self.domain,
                actual: node.domain(),
            }
            .into());
        }
        let prefix = match node.kind {
            NodeKind::Leaf(key) => BitPrefix {
                bytes: key.bytes,
                len: self.domain.key_bits() as u16,
            },
            NodeKind::Branch { prefix, .. } => prefix,
        };
        if interval.is_some_and(|parent| !prefix.starts_with(&parent)) {
            return Err(MembershipError::InvalidChildPath.into());
        }
        let first = changes.partition_point(|change| key(change).bytes < prefix.bytes);
        let (before, tail) = changes.split_at(first);
        let end = tail.partition_point(|change| {
            self.stats.key_comparisons += u64::from(prefix.len);
            key(change).matches_prefix(&prefix)
        });
        let (within, after) = tail.split_at(end);
        let before_len = self.subtrees.len();
        self.add_absent(before)?;
        let old_len = self.subtrees.len();
        let changed = match (&node.kind, within) {
            (_, []) => false,
            (NodeKind::Leaf(_), [MembershipChange::Remove(_)]) => {
                self.removed += 1;
                true
            }
            (NodeKind::Leaf(_), [MembershipChange::Insert(_)]) => false,
            (NodeKind::Leaf(_), [MembershipChange::Put(key, value)]) => {
                self.removed += 1;
                if node.value_hash() == Some(*value) {
                    self.inserted += 1;
                    false
                } else {
                    self.add_leaf(*key, Some(*value))?;
                    true
                }
            }
            (NodeKind::Branch { left, right, .. }, _) => {
                let split =
                    within.partition_point(|change| !key(change).bit_at(usize::from(prefix.len)));
                let left_changed = self.collect(
                    *left,
                    Some(child_interval(prefix, false)),
                    &within[..split],
                    depth + 1,
                )?;
                let right_changed = self.collect(
                    *right,
                    Some(child_interval(prefix, true)),
                    &within[split..],
                    depth + 1,
                )?;
                left_changed || right_changed
            }
            (NodeKind::Leaf(_), _) => {
                return Err(
                    MembershipError::CorruptNode("multiple FRONTIER changes for one leaf").into(),
                );
            }
        };
        if !changed {
            self.subtrees.truncate(old_len);
            self.subtrees.push(Subtree { prefix, hash });
        }
        let after_len = self.subtrees.len();
        self.add_absent(after)?;
        Ok(changed || before_len != old_len || after_len != self.subtrees.len())
    }
}

fn merge<L>(
    editor: &mut BatchEditor<L>,
    subtrees: &[Subtree],
) -> Result<Option<Hash256>, MembershipError> {
    match subtrees {
        [] => Ok(None),
        [subtree] => Ok(Some(subtree.hash)),
        [first, .., last] => {
            let first_key = MembershipKey {
                domain: editor.domain,
                bytes: first.prefix.bytes,
            };
            let last_key = MembershipKey {
                domain: editor.domain,
                bytes: last.prefix.bytes,
            };
            let common = first_key.common_prefix_len(&last_key);
            // Disjoint ordered intervals agree on every bit before this
            // split. Each recursion consumes a new bit of the native key.
            let split = subtrees.partition_point(|subtree| !subtree.prefix.bit_at(common));
            let (left, right) = subtrees.split_at(split);
            let left = merge(editor, left)?.ok_or(MembershipError::InvalidPathCompression)?;
            let right = merge(editor, right)?.ok_or(MembershipError::InvalidPathCompression)?;
            let prefix = BitPrefix::from_key_prefix(&first_key, common)?;
            Ok(Some(editor.stage(Node::new_branch(
                editor.domain,
                prefix,
                left,
                right,
            )?)))
        }
    }
}

#[cfg(test)]
#[path = "frontier_tests.rs"]
mod tests;

fn apply_distinct<L, E>(
    domain: Domain,
    base: Hash256,
    base_keys: usize,
    changes: &[MembershipChange],
    load: L,
) -> Result<DeltaUpdate, E>
where
    E: From<MembershipError>,
    L: FnMut(Hash256) -> Result<Arc<Node>, E>,
{
    let empty = empty_root_hash(domain);
    if (base_keys == 0) != (base == empty) {
        return Err(MembershipError::KeyCountMismatch {
            expected: base_keys,
            actual: usize::from(base != empty),
        }
        .into());
    }
    let mut editor = BatchEditor {
        domain,
        load,
        subtrees: Vec::new(),
        nodes: Vec::new(),
        stats: OperationStats::default(),
        inserted: 0,
        removed: 0,
    };
    let root = if changes.is_empty() {
        base
    } else {
        if base == empty {
            editor.add_absent(changes)?;
        } else {
            editor.collect(base, None, changes, 0)?;
        }
        let subtrees = std::mem::take(&mut editor.subtrees);
        if subtrees.windows(2).any(|pair| {
            pair[0].prefix.bytes >= pair[1].prefix.bytes
                || pair[1].prefix.starts_with(&pair[0].prefix)
        }) {
            return Err(MembershipError::InvalidChildPath.into());
        }
        merge(&mut editor, &subtrees)?.unwrap_or(empty)
    };
    let key_count = base_keys
        .checked_sub(editor.removed)
        .ok_or(MembershipError::KeyCountUnderflow)?
        .checked_add(editor.inserted)
        .ok_or(MembershipError::KeyCountOverflow)?;
    if (root == empty) != (key_count == 0) {
        return Err(MembershipError::KeyCountMismatch {
            expected: key_count,
            actual: usize::from(root != empty),
        }
        .into());
    }
    // Every nonempty canonical binary trie with k leaves has 2k-1 nodes.
    let reachable = |keys: usize| {
        keys.checked_add(keys.saturating_sub(1))
            .and_then(|nodes| isize::try_from(nodes).ok())
            .ok_or(MembershipError::KeyCountOverflow)
    };
    let node_count_delta = reachable(key_count)? - reachable(base_keys)?;
    let mut nodes = editor.nodes;
    nodes.sort_unstable_by_key(Node::hash);
    for pair in nodes.windows(2) {
        if pair[0].hash() == pair[1].hash() {
            let hash = pair[0].hash();
            return Err(if pair[0] == pair[1] {
                MembershipError::CycleOrSharedNode(hash)
            } else {
                MembershipError::HashCollision(hash)
            }
            .into());
        }
    }
    let stats = editor.stats;
    Ok(DeltaUpdate {
        domain,
        base_root: base,
        root,
        base_key_count: base_keys,
        key_count,
        inserted_keys: editor.inserted,
        removed_keys: editor.removed,
        constructed_nodes: nodes.len(),
        discarded_nodes: 0,
        node_count_delta,
        stats: DeltaStats {
            changed_keys: editor.inserted + editor.removed,
            node_reads: stats.node_reads,
            node_writes: stats.hash_operations,
            node_allocations: stats.hash_operations,
            bytes_written: stats.bytes_written,
            hash_operations: stats.hash_operations,
            key_comparisons: stats.key_comparisons,
            max_depth: stats.max_depth,
        },
        new_nodes: nodes,
    })
}
