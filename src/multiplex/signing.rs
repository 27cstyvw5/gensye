use super::{
    Error, Funding, Manifest, PendingSpends, Resources, Result, SearchLimits, Suite, decode_hex,
    hex,
    planner::{Batch, MAX_BATCH_SIGNED_BYTES, Prepared, plan},
    snapshot::{check_coin, spend_height},
};
use crate::{
    Amount, Blockchain, Hash256, KeyPair, NetworkParams, PqWallet, PublicKeyHash, Transaction,
    Wallet, hash::double_sha256, network::decode_transaction, post_quantum::PqOutputCondition,
    suite_wallet::SuiteWallet,
};
use std::{collections::BTreeMap, fmt::Write, io};

pub const MAX_EXPORT_BYTES: usize = 2 * MAX_BATCH_SIGNED_BYTES + super::MAX_COINS;

#[derive(Default)]
pub struct WalletSigners<'a> {
    pub classical: Option<&'a Wallet>,
    pub pq: Option<&'a PqWallet>,
    pub suites: &'a [SuiteWallet],
}

impl WalletSigners<'_> {
    fn resolve<'a>(
        &'a self,
        params: &NetworkParams,
        classical_keys: &[KeyPair],
        recipients: impl Iterator<Item = &'a [u8]>,
    ) -> Result<BTreeMap<&'a [u8], Signer<'a>>> {
        if self.suites.len() > 32 {
            return Err(Error::Resource("suite wallets"));
        }
        if self
            .classical
            .is_some_and(|wallet| !wallet.matches_params(params))
            || self.pq.is_some_and(|wallet| !wallet.matches_params(params))
            || self
                .suites
                .iter()
                .any(|wallet| !wallet.matches_params(params))
        {
            return Err(Error::Network);
        }
        let suites: BTreeMap<_, _> = self
            .suites
            .iter()
            .map(|wallet| (wallet.condition().recipient(), wallet))
            .collect();
        let mut owners = BTreeMap::new();
        for recipient in recipients {
            if owners.contains_key(recipient) {
                continue;
            }
            let signer = if let Some(wallet) = suites.get(recipient) {
                Signer::Suite(wallet)
            } else if let Ok(condition) = PqOutputCondition::decode(recipient) {
                let wallet = self
                    .pq
                    .filter(|wallet| wallet.can_sign_condition(&condition, classical_keys))
                    .ok_or(Error::Ownership)?;
                Signer::Pq(wallet)
            } else {
                let hash =
                    PublicKeyHash::from_recipient_bytes(recipient).map_err(|_| Error::Ownership)?;
                Signer::Classical(
                    self.classical
                        .filter(|wallet| wallet.owns(hash))
                        .ok_or(Error::Ownership)?,
                )
            };
            owners.insert(recipient, signer);
        }
        Ok(owners)
    }
}

enum Signer<'a> {
    Classical(&'a Wallet),
    Pq(&'a PqWallet),
    Suite(&'a SuiteWallet),
}

impl Signer<'_> {
    fn witness(
        &self,
        recipient: &[u8],
        keys: &[KeyPair],
        params: &NetworkParams,
        index: usize,
        digest: Hash256,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Classical(wallet) => wallet
                .sign_input(recipient, digest)
                .map_err(|error| Error::Signing(error.to_string())),
            Self::Pq(wallet) => wallet
                .sign_input(recipient, keys, params, index, digest)
                .map_err(|error| Error::Signing(error.to_string())),
            Self::Suite(wallet) => wallet
                .sign_input(params.magic, index, digest)
                .map_err(|error| Error::Signing(error.to_string())),
        }
    }
}

/// Immutable native plan. Restoring a review requires the independently
/// approved commitment and reproduces the identical deterministic plan.
pub struct ReviewedPlan {
    batch: Batch,
    manifest: Manifest,
    funding: Funding,
    approval: Hash256,
    genesis: Hash256,
    profile: Hash256,
    maturity: u64,
    selected: u64,
    intended: u64,
}

impl ReviewedPlan {
    pub fn review(
        manifest: Manifest,
        funding: Funding,
        chain: &Blockchain,
        pool: &PendingSpends,
    ) -> Result<Self> {
        funding.check(chain.params())?;
        funding.check_boundary(chain)?;
        for coin in &funding.coins {
            check_coin(chain, pool, &coin.point, &coin.entry, None)?;
        }
        Self::build(manifest, funding, chain)
    }

    pub fn restore(
        manifest: Manifest,
        funding: Funding,
        chain: &Blockchain,
        approved: Hash256,
    ) -> Result<Self> {
        let plan = Self::build(manifest, funding, chain)?;
        if plan.approval != approved {
            return Err(Error::Approval);
        }
        Ok(plan)
    }

    fn build(manifest: Manifest, funding: Funding, chain: &Blockchain) -> Result<Self> {
        let batch = plan(&manifest, &funding, chain.params(), SearchLimits::default())?;
        let money = chain.params().max_money.as_base_units();
        let selected = batch
            .transactions
            .iter()
            .flat_map(|part| &part.previous)
            .try_fold(0, |sum, entry| {
                super::total(sum, entry.output.value.as_base_units(), money)
            })?;
        let intended = manifest.payments.iter().try_fold(0, |sum, payment| {
            super::total(sum, payment.output.value.as_base_units(), money)
        })?;
        let profile = chain.params().checkpoint_profile_at_height(batch.height);
        let genesis = chain.genesis_hash();
        let mut plan = Self {
            batch,
            manifest,
            funding,
            approval: Hash256::ZERO,
            genesis,
            profile,
            maturity: chain.params().coinbase_maturity,
            selected,
            intended,
        };
        // The document grammars are domain tags and each ends with LF.
        let review = plan.review_body();
        let mut preimage = format!(
            "GENSYE-MULTIPLEX-APPROVAL-V1\ngenesis {}\nprofile {}\n",
            genesis, profile,
        );
        preimage.push_str(&plan.manifest.canonical());
        preimage.push_str(&plan.funding.canonical());
        preimage.push_str(&review);
        plan.approval = double_sha256(preimage.as_bytes());
        Ok(plan)
    }

    pub fn approval(&self) -> Hash256 {
        self.approval
    }

    fn review_body(&self) -> String {
        let mut out = self.batch.review(&self.manifest);
        writeln!(
            out,
            "genesis {}\nprofile {}\ncoinbase-maturity {}",
            self.genesis, self.profile, self.maturity
        )
        .unwrap();
        writeln!(
            out,
            "total-payments {}\ntotal-funding {}\npartitions {}",
            self.intended,
            self.selected,
            self.batch.transactions.len()
        )
        .unwrap();
        writeln!(
            out,
            "fee-policy {} {} {} {}\nchange-owner h:{}\nrecipient-limit {}\nsearch {} {}",
            self.manifest.fee.per_transaction,
            self.manifest.fee.per_1000_bytes,
            self.manifest.fee.max_total,
            self.manifest.fee.max_no_change_excess,
            hex(&self.manifest.change),
            self.manifest.recipient_limit,
            self.batch.search_evaluations,
            if self.batch.used_heuristic {
                "bounded"
            } else {
                "exact-slices"
            }
        )
        .unwrap();
        out
    }

    pub fn display(&self) -> String {
        let mut review = self.review_body();
        writeln!(review, "approval {}", self.approval).unwrap();
        review
    }

    pub fn sign(
        &self,
        approved: Hash256,
        signers: &WalletSigners<'_>,
        chain: &Blockchain,
        pool: &PendingSpends,
    ) -> Result<FinalBatch> {
        if approved != self.approval {
            return Err(Error::Approval);
        }
        self.check_signable(chain, pool)?;
        let keys = signers
            .classical
            .map_or_else(Vec::new, Wallet::classical_key_pairs);
        let recipients = self
            .batch
            .transactions
            .iter()
            .flat_map(|p| &p.previous)
            .map(|coin| coin.output.recipient.as_slice())
            .chain(std::iter::once(self.manifest.change.as_slice()));
        let owners = signers.resolve(chain.params(), &keys, recipients)?;
        let mut signed = Vec::with_capacity(self.batch.transactions.len());
        for part in &self.batch.transactions {
            let prior: Vec<_> = part.previous.iter().map(|entry| &entry.output).collect();
            let mut digests = part
                .transaction
                .signing_digests(&prior, chain.params().magic);
            let mut transaction = part.transaction.clone();
            for (index, (input, previous)) in transaction.inputs.iter_mut().zip(&prior).enumerate()
            {
                let digest = digests.digest(index).map_err(|_| Error::Signature(index))?;
                let recipient = previous.recipient.as_slice();
                input.unlocking_data =
                    owners[recipient].witness(recipient, &keys, chain.params(), index, digest)?;
            }
            signed.push(transaction);
        }
        let finalized = self.finalize(signed, chain.params())?;
        self.verify(&finalized, chain, pool)?;
        Ok(finalized)
    }

    /// Decode and bind an external signed export to its reviewed plan. Call
    /// verify or verify_partition against native state before using the bytes.
    pub fn read_signed(&self, text: &str, params: &NetworkParams) -> Result<FinalBatch> {
        if text.len() > MAX_EXPORT_BYTES || !text.is_ascii() {
            return Err(Error::Resource("signed export bytes"));
        }
        let mut signed = Vec::with_capacity(self.batch.transactions.len());
        let mut lines = text.lines();
        for part in &self.batch.transactions {
            let line = lines.next().ok_or(Error::Approval)?;
            if line.len() != 2 * part.resources.bytes {
                return Err(Error::Approval);
            }
            let bytes = decode_hex(line, params.max_transaction_bytes)?;
            let tx = decode_transaction(&bytes, params)
                .map_err(|_| Error::Format("native transaction"))?;
            if tx.consensus_encode() != bytes {
                return Err(Error::Format("canonical transaction bytes"));
            }
            signed.push(tx);
        }
        if lines.next().is_some() {
            return Err(Error::Approval);
        }
        self.finalize(signed, params)
    }

    fn finalize(&self, signed: Vec<Transaction>, params: &NetworkParams) -> Result<FinalBatch> {
        let mut transactions = Vec::with_capacity(signed.len());
        for (part, transaction) in self.batch.transactions.iter().zip(signed) {
            let expected = &part.transaction;
            if transaction.version != expected.version
                || transaction.lock_time != expected.lock_time
                || transaction.outputs != expected.outputs
                || transaction.inputs.len() != expected.inputs.len()
            {
                return Err(Error::Approval);
            }
            for (i, ((input, expected), entry)) in transaction
                .inputs
                .iter()
                .zip(&expected.inputs)
                .zip(&part.previous)
                .enumerate()
            {
                if input.previous_output != expected.previous_output
                    || input.sequence != expected.sequence
                {
                    return Err(Error::Approval);
                }
                if input.unlocking_data.len()
                    != Suite::from_recipient(&entry.output.recipient)?.unlocking_bytes()
                {
                    return Err(Error::Signature(i));
                }
            }
            let bytes = transaction.consensus_encode();
            if bytes.len() != part.resources.bytes
                || decode_transaction(&bytes, params).ok().as_ref() != Some(&transaction)
            {
                return Err(Error::Resource("canonical signed size"));
            }
            if part.fee < self.manifest.fee.minimum(bytes.len())? {
                return Err(Error::Money("final fee"));
            }
            transactions.push(FinalTransaction {
                txid: transaction.txid(),
                bytes,
                transaction,
                fee: part.fee,
                change: part.change,
                resources: part.resources,
            });
        }
        Ok(FinalBatch {
            approval: self.approval,
            transactions,
        })
    }

    fn check_context(&self, chain: &Blockchain) -> Result<()> {
        if self.genesis != chain.genesis_hash()
            || self.profile
                != chain
                    .params()
                    .checkpoint_profile_at_height(spend_height(chain)?)
            || self.batch.network != chain.params().network_id
            || self.batch.magic != chain.params().magic
        {
            return Err(Error::Network);
        }
        let parent = usize::try_from(self.batch.height - 1)
            .ok()
            .and_then(|height| chain.blocks().get(height));
        if parent.is_none_or(|block| block.hash() != self.batch.tip) {
            return Err(Error::Stale(
                "the reviewed block is no longer on the active chain",
            ));
        }
        Ok(())
    }

    pub fn check_signable(&self, chain: &Blockchain, pool: &PendingSpends) -> Result<()> {
        self.funding.check_boundary(chain)?;
        self.check_context(chain)?;
        for part in &self.batch.transactions {
            self.check_funding(part, chain, pool, None)?;
        }
        Ok(())
    }

    fn check_funding(
        &self,
        part: &Prepared,
        chain: &Blockchain,
        pool: &PendingSpends,
        same: Option<Hash256>,
    ) -> Result<()> {
        for (input, previous) in part.transaction.inputs.iter().zip(&part.previous) {
            check_coin(
                chain,
                pool,
                input.previous_output.as_ref().expect("ordinary input"),
                previous,
                same,
            )?;
        }
        Ok(())
    }

    pub fn verify(
        &self,
        signed: &FinalBatch,
        chain: &Blockchain,
        pool: &PendingSpends,
    ) -> Result<()> {
        for index in 0..self.batch.transactions.len() {
            self.verify_partition(signed, index, chain, pool)?;
        }
        Ok(())
    }

    pub fn verify_partition(
        &self,
        signed: &FinalBatch,
        index: usize,
        chain: &Blockchain,
        pool: &PendingSpends,
    ) -> Result<()> {
        if signed.approval != self.approval {
            return Err(Error::Approval);
        }
        self.check_context(chain)?;
        let part = self
            .batch
            .transactions
            .get(index)
            .ok_or(Error::Format("partition index"))?;
        let tx = &signed.transactions[index];
        self.check_funding(part, chain, pool, Some(tx.txid))?;
        let actual = chain
            .utxos()
            .transaction_fee(&tx.transaction, spend_height(chain)?, chain.params())
            .map_err(Error::Native)?;
        if actual != Amount::from_base_units(part.fee) {
            return Err(Error::Money("native fee mismatch"));
        }
        Ok(())
    }

    pub fn payment_locations(
        &self,
        signed: &FinalBatch,
    ) -> Result<impl Iterator<Item = (usize, Hash256, usize)>> {
        if signed.approval != self.approval {
            return Err(Error::Approval);
        }
        Ok(self
            .batch
            .transactions
            .iter()
            .zip(&signed.transactions)
            .flat_map(|(part, tx)| {
                part.payments
                    .clone()
                    .enumerate()
                    .map(move |(ordinal, payment)| (payment, tx.txid, ordinal))
            }))
    }
}

pub struct FinalBatch {
    approval: Hash256,
    transactions: Vec<FinalTransaction>,
}

impl FinalBatch {
    pub fn transactions(&self) -> &[FinalTransaction] {
        &self.transactions
    }

    pub fn export(&self, mut out: impl io::Write) -> io::Result<()> {
        for tx in &self.transactions {
            writeln!(out, "{}", hex(&tx.bytes))?;
        }
        Ok(())
    }
}

pub struct FinalTransaction {
    txid: Hash256,
    bytes: Vec<u8>,
    transaction: Transaction,
    fee: u64,
    change: u64,
    resources: Resources,
}

impl FinalTransaction {
    pub fn txid(&self) -> Hash256 {
        self.txid
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }
    pub fn fee(&self) -> u64 {
        self.fee
    }
    pub fn change(&self) -> u64 {
        self.change
    }
    pub fn resources(&self) -> Resources {
        self.resources
    }
}
