//! Shared frontier proof construction, authentication and exact reads.

use super::{
    Boundary, Domain, Error, Key, Limits, Result, Roots, TrustedBoundary,
    anchor::{DOMAINS, context, index},
    interval::{self, Span},
    reserve, reserve_work,
};
use crate::{
    Blockchain, Hash256, UtxoEntry, UtxoSet,
    aegis_state_commitment::PARENT_STATE_BYTES,
    authenticated_utxo::value_hash,
    membership::{MAX_KEY_BITS, Node, empty_root_hash},
};

#[derive(Clone, Copy, Debug, Default)]
pub struct GenerationStats {
    pub node_reads: usize,
    pub value_reads: usize,
    pub exposed_nodes: usize,
    pub encoded_bytes: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VerificationStats {
    pub exposed_nodes: usize,
    pub branch_hashes: usize,
    pub value_hashes: usize,
    pub positive_queries: usize,
    pub negative_queries: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct Atom {
    pub node: Node,
    pub value: Option<UtxoEntry>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Frontier {
    pub keys: Vec<Key>,
    pub atoms: Vec<Atom>,
}

/// Immutable, versioned proof data. Use verify with a trusted boundary
/// before treating any enclosed fact as authenticated.
#[derive(Clone, Debug)]
pub struct Witness {
    pub(crate) boundary: Boundary,
    pub(crate) frontiers: [Frontier; 3],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fact<'a> {
    Member,
    Live(&'a UtxoEntry),
}

fn grouped(queries: &[Key], limits: Limits) -> Result<[Vec<Key>; 3]> {
    if queries.len() > limits.max_queries {
        return Err(Error::Limit("witness queries"));
    }
    let mut groups: [Vec<Key>; 3] = Default::default();
    for &key in queries {
        let group = &mut groups[index(key.domain())];
        if group.len() == group.capacity() {
            reserve(group, 1)?;
        }
        group.push(key);
    }
    for group in &mut groups {
        group.sort_unstable();
        group.dedup();
    }
    Ok(groups)
}

fn charge(total: &mut usize, amount: usize, cap: usize) -> Result<()> {
    *total = total
        .checked_add(amount)
        .ok_or(Error::Limit("witness encoded bytes"))?;
    if *total > cap {
        return Err(Error::Limit("witness encoded bytes"));
    }
    Ok(())
}

pub(crate) fn prefix_bytes(previous: Option<Key>, key: Key) -> usize {
    previous.map_or(0, |prev| {
        prev.as_bytes()
            .iter()
            .zip(key.as_bytes())
            .take_while(|(a, b)| a == b)
            .count()
    })
}

pub(crate) fn needs_value(keys: &[Key], node: &Node) -> bool {
    node.domain() == Domain::LiveUtxo
        && node
            .leaf_key()
            .is_some_and(|key| keys.binary_search(&key).is_ok())
}

pub(crate) const BASE_BYTES: usize = 8 + PARENT_STATE_BYTES + 3 * 8;

struct Generator<'a> {
    source: &'a UtxoSet,
    limits: Limits,
    stats: GenerationStats,
}

#[derive(Clone, Copy)]
struct Parent {
    span: Span,
    prefix: usize,
    right: bool,
}

impl Generator<'_> {
    fn visit(
        &mut self,
        domain: Domain,
        hash: Hash256,
        keys: &[Key],
        parent: Option<Parent>,
        out: &mut Vec<Atom>,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_KEY_BITS {
            return Err(Error::Limit("witness traversal depth"));
        }
        self.stats.node_reads += 1;
        if self.stats.node_reads > 2 * self.limits.max_atoms {
            return Err(Error::Limit("witness traversal nodes"));
        }
        let node = self.source.witness_node(domain, hash)?.clone();
        if node.hash() != hash || node.domain() != domain {
            return Err(Error::Invalid("source node hash or domain"));
        }
        let span = Span::of(&node);
        if let Some(parent) = parent
            && (!parent.span.covers(span.low)
                || !parent.span.covers(span.high)
                || interval::bit(span.low, parent.prefix) != parent.right
                || interval::bit(span.high, parent.prefix) != parent.right)
        {
            return Err(Error::Invalid("source Patricia child placement"));
        }
        let begin = keys.partition_point(|&key| interval::bytes(key) < span.low);
        let end = keys.partition_point(|&key| interval::bytes(key) <= span.high);
        let relevant = &keys[begin..end];
        if let Some((left, right)) = node.children()
            && !relevant.is_empty()
        {
            let prefix = node.prefix_len().expect("branch prefix");
            let cut = relevant.partition_point(|&key| !interval::bit(interval::bytes(key), prefix));
            self.visit(
                domain,
                left,
                &relevant[..cut],
                Some(Parent {
                    span,
                    prefix,
                    right: false,
                }),
                out,
                depth + 1,
            )?;
            self.visit(
                domain,
                right,
                &relevant[cut..],
                Some(Parent {
                    span,
                    prefix,
                    right: true,
                }),
                out,
                depth + 1,
            )?;
            return Ok(());
        }
        let mut value = None;
        let mut count = 1 + node.encoded_len();
        if domain == Domain::LiveUtxo && !relevant.is_empty() {
            let key = node.leaf_key().expect("covered node is a leaf");
            self.stats.value_reads += 1;
            let source = self
                .source
                .get(&super::outpoint(key))
                .ok_or(Error::Invalid("missing native parent live value"))?;
            if Some(value_hash(source)?) != node.value_hash() {
                return Err(Error::Invalid("source live value commitment"));
            }
            count += 2 + value_len(source);
            value = Some(source.clone());
        }
        charge(&mut self.stats.encoded_bytes, count, self.limits.max_bytes)?;
        if self.stats.exposed_nodes == self.limits.max_atoms {
            return Err(Error::Limit("witness atoms"));
        }
        if out.len() == out.capacity() {
            reserve(out, 1)?;
        }
        out.push(Atom { node, value });
        self.stats.exposed_nodes += 1;
        Ok(())
    }
}

/// Generate the unique traversal frontier for the supplied ordered-state boundary
/// and exact queried keys. Duplicate requests collapse by full identity.
/// Establish the provider's local boundary with `TrustedBoundary::from_chain`
/// to initialize its native authenticated-state cache before generation.
pub fn generate(
    chain: &Blockchain,
    anchor: TrustedBoundary,
    queries: &[Key],
    limits: Limits,
) -> Result<(Witness, GenerationStats)> {
    let _work = reserve_work()?;
    let limits = limits.checked()?;
    let boundary = anchor.boundary();
    let source = chain.utxos();
    let child_height = chain.height().checked_add(1).ok_or(Error::WrongBoundary)?;
    if !anchor.matches_validation_profile(chain.params())
        || boundary.parent_hash != chain.tip().hash()
        || boundary.parent_height != chain.height()
        || boundary.context != context(chain.params(), child_height)
        || boundary.issued_subsidy != source.issued_subsidy()
        || !source.matches_witness_roots(Roots::of(boundary))?
    {
        return Err(Error::WrongBoundary);
    }
    let mut bytes = 0;
    charge(&mut bytes, BASE_BYTES, limits.max_bytes)?;
    let mut frontiers = grouped(queries, limits)?.map(|keys| Frontier {
        keys,
        atoms: Vec::new(),
    });
    let mut generator = Generator {
        source,
        limits,
        stats: GenerationStats {
            encoded_bytes: bytes,
            ..Default::default()
        },
    };
    for domain in DOMAINS {
        let frontier = &mut frontiers[index(domain)];
        let mut previous = None;
        for &key in &frontier.keys {
            charge(
                &mut generator.stats.encoded_bytes,
                1 + domain.key_bytes() - prefix_bytes(previous, key),
                limits.max_bytes,
            )?;
            previous = Some(key);
        }
        let hash = Roots::of(boundary).get(domain);
        if !frontier.keys.is_empty() && hash != empty_root_hash(domain) {
            generator.visit(domain, hash, &frontier.keys, None, &mut frontier.atoms, 0)?;
        }
    }
    Ok((
        Witness {
            boundary,
            frontiers,
        },
        generator.stats,
    ))
}

pub(super) fn value_len(value: &UtxoEntry) -> usize {
    22 + value.output.recipient.len()
}

pub(super) fn covering(frontier: &Frontier, key: Key) -> Option<&Atom> {
    let exact = interval::bytes(key);
    let at = frontier
        .atoms
        .partition_point(|atom| Span::of(&atom.node).high < exact);
    frontier
        .atoms
        .get(at)
        .filter(|atom| Span::of(&atom.node).covers(exact))
}

impl Witness {
    pub const fn boundary(&self) -> Boundary {
        self.boundary
    }
    pub fn queries(&self, domain: Domain) -> &[Key] {
        &self.frontiers[index(domain)].keys
    }
    pub fn atom_count(&self) -> usize {
        self.frontiers.iter().map(|f| f.atoms.len()).sum()
    }

    /// Check every opened node, shared path, full live value and query against
    /// independent inputs. There is no successful unknown read.
    pub fn verify(
        &self,
        anchor: TrustedBoundary,
        queries: &[Key],
        limits: Limits,
    ) -> Result<Verified<'_>> {
        let _work = reserve_work()?;
        self.verify_inner(anchor, queries, limits)
    }

    pub(super) fn verify_inner(
        &self,
        anchor: TrustedBoundary,
        queries: &[Key],
        limits: Limits,
    ) -> Result<Verified<'_>> {
        let limits = limits.checked()?;
        if self.boundary != anchor.boundary() {
            return Err(Error::WrongBoundary);
        }
        let expected = grouped(queries, limits)?;
        let mut stats = VerificationStats::default();
        let mut bytes = 0;
        charge(&mut bytes, BASE_BYTES, limits.max_bytes)?;
        for domain in DOMAINS {
            let frontier = &self.frontiers[index(domain)];
            let requested = &expected[index(domain)];
            if frontier.keys != *requested {
                if let Some(&key) = requested
                    .iter()
                    .find(|key| frontier.keys.binary_search(key).is_err())
                {
                    return Err(Error::Insufficient(key));
                }
                return Err(Error::WrongQueries);
            }
            if frontier.keys.is_empty() {
                if !frontier.atoms.is_empty() {
                    return Err(Error::Invalid("unexpected unqueried domain proof"));
                }
                continue;
            }
            let root = Roots::of(self.boundary).get(domain);
            if frontier.atoms.is_empty() && root != empty_root_hash(domain) {
                return Err(Error::MissingDomain(domain));
            }
            stats.exposed_nodes += frontier.atoms.len();
            if stats.exposed_nodes > limits.max_atoms {
                return Err(Error::Limit("witness atoms"));
            }
            let mut last = None;
            for &key in &frontier.keys {
                charge(
                    &mut bytes,
                    1 + domain.key_bytes() - prefix_bytes(last, key),
                    limits.max_bytes,
                )?;
                last = Some(key);
            }
            let mut spans = Vec::new();
            reserve(&mut spans, frontier.atoms.len())?;
            for atom in &frontier.atoms {
                let node = &atom.node;
                if node.domain() != domain {
                    return Err(Error::Invalid("witness atom domain"));
                }
                let requires_value = needs_value(&frontier.keys, node);
                let mut n = 1 + node.encoded_len();
                match (&atom.value, requires_value) {
                    (Some(value), true) => {
                        n += 2 + value_len(value);
                        stats.value_hashes += 1;
                        if node.value_hash() != Some(value_hash(value)?) {
                            return Err(Error::Invalid("prior live value commitment"));
                        }
                    }
                    (None, true) => return Err(Error::Insufficient(node.leaf_key().unwrap())),
                    (Some(_), false) => return Err(Error::Invalid("unexpected prior live value")),
                    (None, false) => {}
                }
                charge(&mut bytes, n, limits.max_bytes)?;
                spans.push(Span::of(node));
            }
            let (computed, hashes) = interval::fold(domain, &spans)?;
            stats.branch_hashes += hashes;
            if computed != root {
                return Err(Error::WrongRoot(domain));
            }
            let mut intervals = spans.iter().zip(&frontier.atoms).peekable();
            for &key in &frontier.keys {
                let exact = interval::bytes(key);
                while intervals.peek().is_some_and(|(span, _)| span.high < exact) {
                    intervals.next();
                }
                match intervals.peek() {
                    Some((span, atom)) if span.covers(exact) => {
                        if atom.node.leaf_key() != Some(key) {
                            return Err(Error::Insufficient(key));
                        }
                        stats.positive_queries += 1;
                    }
                    _ => stats.negative_queries += 1,
                }
            }
        }
        Ok(Verified {
            witness: self,
            stats,
        })
    }
}

/// A verified immutable partial view. Its lifetime keeps the proof material available.
pub struct Verified<'a> {
    pub(crate) witness: &'a Witness,
    stats: VerificationStats,
}

impl<'a> Verified<'a> {
    pub const fn boundary(&self) -> Boundary {
        self.witness.boundary
    }
    pub const fn stats(&self) -> VerificationStats {
        self.stats
    }

    pub(crate) fn keys(&self, domain: Domain) -> &[Key] {
        self.witness.queries(domain)
    }

    pub(crate) fn authorizes(&self, key: Key) -> bool {
        self.witness
            .queries(key.domain())
            .binary_search(&key)
            .is_ok()
    }

    pub fn read(&self, key: Key) -> Result<Option<Fact<'a>>> {
        if !self.authorizes(key) {
            return Err(Error::Insufficient(key));
        }
        let frontier = &self.witness.frontiers[index(key.domain())];
        Ok(covering(frontier, key).map(|atom| match &atom.value {
            Some(value) => Fact::Live(value),
            None => Fact::Member,
        }))
    }
}
