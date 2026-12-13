use super::{load_chain_from_rpc, loopback, read_passphrase, write_new};
use gensye_chain::{
    Blockchain, EncryptedPqWalletStore, EncryptedWalletStore, Hash256, NetworkParams, OutPoint,
    multiplex::{
        self, Funding, FundingStatus, Manifest, PendingSpends, ReviewedPlan, WalletSigners,
    },
    network::decode_transaction,
    platform_fs::create_new_private,
    rpc_call,
    suite_wallet::{MAX_BACKUP_BYTES, SuiteWallet},
};
use std::{collections::BTreeSet, fs::File, io::Read, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "usage: gensye-cli wallet [NETWORK OPTIONS] multiplex\n\
    funding OUT (a:ADDRESS|h:RECIPIENT_HEX)...\n\
    funding-status TXID INDEX\n\
    review MANIFEST FUNDING REVIEW_OUT\n\
    sign MANIFEST FUNDING REVIEW_FILE APPROVAL SIGNED_OUT (pq|classical|suite FILE)...\n\
    verify MANIFEST FUNDING APPROVAL SIGNED_FILE\n\
    submit MANIFEST FUNDING APPROVAL SIGNED_FILE PARTITION_INDEX";

pub(super) async fn run(
    directory: &Path,
    port: u16,
    params: &NetworkParams,
    args: &[&str],
) -> Result<()> {
    let [command, ..] = args else {
        return Err(USAGE.into());
    };
    if matches!(*command, "help" | "--help") {
        println!("{USAGE}");
        return Ok(());
    }

    match args {
        ["funding", out, owners @ ..]
            if !owners.is_empty() && owners.len() <= multiplex::MAX_COINS =>
        {
            let owners = owners
                .iter()
                .map(|owner| multiplex::decode_recipient(owner, params))
                .collect::<multiplex::Result<BTreeSet<_>>>()?;
            let (chain, pool) = snapshot(port, params).await?;
            let funding = Funding::from_chain(&chain, &pool, owners)?;
            write_new(out, &funding.canonical())?;
            println!(
                "funding_file={out} eligible={} tip={} spend_height={}",
                funding.coins.len(),
                funding.tip,
                funding.spend_height
            );
        }
        ["funding-status", txid, index] => {
            let point = OutPoint {
                txid: Hash256::from_hex(txid)?,
                output_index: index.parse()?,
            };
            let (chain, pool) = snapshot(port, params).await?;
            println!("{:?}", FundingStatus::at(&chain, &pool, &point)?);
        }
        ["review", manifest, funding, out] => {
            let (manifest, funding) = documents(manifest, funding, params)?;
            let (chain, pool) = snapshot(port, params).await?;
            let plan = ReviewedPlan::review(manifest, funding, &chain, &pool)?;
            write_new(out, &plan.display())?;
            println!("review_file={out} approval={}", plan.approval());
            println!(
                "Review every payment, fee and change owner before approving. Batching publicly links recipients and change. Partitions can confirm or fail independently."
            );
        }
        [
            "sign",
            manifest,
            funding,
            reviewed,
            approval,
            out,
            custody @ ..,
        ] if !custody.is_empty() => {
            let approved = Hash256::from_hex(approval)?;
            let (manifest, funding) = documents(manifest, funding, params)?;
            let (chain, pool) = snapshot(port, params).await?;
            let plan = ReviewedPlan::restore(manifest, funding, &chain, approved)?;
            const MAX_REVIEW_BYTES: usize = 8 * 1024 * 1024;
            if read_text(reviewed, MAX_REVIEW_BYTES)? != plan.display() {
                return Err("review file differs from the approved native plan".into());
            }
            plan.check_signable(&chain, &pool)?;
            let (classical, pq, suites) = unlock(directory, params, custody)?;
            let signers = WalletSigners {
                classical: classical.as_ref(),
                pq: pq.as_ref(),
                suites: &suites,
            };
            let signed = plan.sign(approved, &signers, &chain, &pool)?;
            check_tip(port, &chain).await?;
            publish_signed(Path::new(out), &signed)?;
            println!(
                "signed_file={out} partitions={}",
                signed.transactions().len()
            );
            for (payment, txid, index) in plan.payment_locations(&signed)? {
                println!("payment={payment} txid={txid} output={index}");
            }
        }
        ["verify", manifest, funding, approval, signed] => {
            let (manifest, funding) = documents(manifest, funding, params)?;
            let (chain, pool) = snapshot(port, params).await?;
            let plan =
                ReviewedPlan::restore(manifest, funding, &chain, Hash256::from_hex(approval)?)?;
            let signed =
                plan.read_signed(&read_text(signed, multiplex::MAX_EXPORT_BYTES)?, params)?;
            plan.verify(&signed, &chain, &pool)?;
            for (index, transaction) in signed.transactions().iter().enumerate() {
                println!(
                    "partition={index} txid={} fee={} bytes={}",
                    transaction.txid(),
                    transaction.fee(),
                    transaction.bytes().len()
                );
            }
        }
        ["submit", manifest, funding, approval, signed, index] => {
            let index: usize = index.parse()?;
            let (manifest, funding) = documents(manifest, funding, params)?;
            let (chain, pool) = snapshot(port, params).await?;
            let plan =
                ReviewedPlan::restore(manifest, funding, &chain, Hash256::from_hex(approval)?)?;
            let signed =
                plan.read_signed(&read_text(signed, multiplex::MAX_EXPORT_BYTES)?, params)?;
            let transaction = signed
                .transactions()
                .get(index)
                .ok_or("invalid partition index")?;
            let txid = transaction.txid();
            let state = if chain.utxos().has_seen_transaction(&txid) {
                "confirmed"
            } else if pool.contains(&txid) {
                "pending"
            } else {
                plan.verify_partition(&signed, index, &chain, &pool)?;
                check_tip(port, &chain).await?;
                let response = rpc_call(
                    loopback(port),
                    &format!("submittransaction {}", multiplex::hex(transaction.bytes())),
                )
                .await;
                match response {
                    Ok(id) if id == txid.to_string() => "submitted",
                    Ok(_) => return Err("node returned a different transaction identity".into()),
                    Err(error) => {
                        // A response can be lost after admission, or a second
                        // process can submit these exact bytes concurrently.
                        if !pending_ids(port).await?.contains(&txid) {
                            return Err(format!("partition={index} txid={txid}: {error}").into());
                        }
                        "pending"
                    }
                }
            };
            println!("partition={index} txid={txid} status={state}");
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn publish_signed(path: &Path, batch: &multiplex::FinalBatch) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging = tempfile::Builder::new()
        .prefix(".multiplex-")
        .tempdir_in(parent)?;
    let stage = staging.path().join("signed");
    let mut file = create_new_private(&stage)?;
    batch.export(&mut file)?;
    file.sync_all()?;
    drop(file);
    // Same filesystem. A hard link makes the complete contents visible
    // atomically and fails if the destination already exists.
    std::fs::hard_link(&stage, path)?;
    Ok(())
}

fn documents(manifest: &str, funding: &str, params: &NetworkParams) -> Result<(Manifest, Funding)> {
    Ok((
        Manifest::parse(&read_text(manifest, multiplex::MAX_FILE_BYTES)?, params)?,
        Funding::parse(&read_text(funding, multiplex::MAX_FILE_BYTES)?, params)?,
    ))
}

fn read_bytes(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("MULTIPLEX input must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("MULTIPLEX file exceeds its byte limit".into());
    }
    Ok(bytes)
}

fn read_text(path: &str, limit: usize) -> Result<String> {
    Ok(String::from_utf8(read_bytes(Path::new(path), limit)?)?)
}

async fn snapshot(port: u16, params: &NetworkParams) -> Result<(Blockchain, PendingSpends)> {
    let info = rpc_call(loopback(port), "getinfo").await?;
    let field = |key: &str| {
        info.split_ascii_whitespace()
            .filter_map(|item| item.split_once('='))
            .find_map(|(name, value)| (name == key).then_some(value))
    };
    let pq = params
        .post_quantum_consensus_profile()
        .map_or_else(|| "none".into(), |hash| hash.to_string());
    if field("network_id") != Some(params.network_id)
        || field("network_magic") != Some(&multiplex::hex(&params.magic))
        || field("pq_consensus_profile") != Some(pq.as_str())
    {
        return Err("node and wallet network or PQ profile differ".into());
    }
    let chain = load_chain_from_rpc(port, params).await?;
    let before = pending_ids(port).await?;
    let mut transactions = Vec::with_capacity(before.len());
    let mut bytes = 0_usize;
    for txid in &before {
        let encoded = rpc_call(loopback(port), &format!("gettransaction {txid}")).await?;
        let canonical = multiplex::decode_hex(&encoded, params.max_transaction_bytes)?;
        bytes = bytes
            .checked_add(canonical.len())
            .filter(|&size| size <= PendingSpends::MAX_BYTES)
            .ok_or("pending transaction bytes exceed the wallet observation limit")?;
        let tx = decode_transaction(&canonical, params)?;
        if tx.txid() != *txid || tx.consensus_encode() != canonical {
            return Err("node returned inconsistent pending bytes".into());
        }
        transactions.push(tx);
    }
    if pending_ids(port).await? != before {
        return Err("node mempool changed during observation; repeat the command".into());
    }
    check_tip(port, &chain).await?;
    Ok((chain, PendingSpends::from_transactions(&transactions)?))
}

async fn pending_ids(port: u16) -> Result<BTreeSet<Hash256>> {
    let ids = rpc_call(loopback(port), "getrawmempool").await?;
    let mut parsed = BTreeSet::new();
    for id in ids.split(',').filter(|id| !id.is_empty()) {
        if parsed.len() >= PendingSpends::MAX_TRANSACTIONS || !parsed.insert(Hash256::from_hex(id)?)
        {
            return Err(
                "node mempool exceeds the wallet observation limit or repeats an identity".into(),
            );
        }
    }
    Ok(parsed)
}

async fn check_tip(port: u16, chain: &Blockchain) -> Result<()> {
    if rpc_call(loopback(port), "getbestblockhash").await? != chain.tip().hash().to_string() {
        return Err("active tip changed during observation; repeat the command".into());
    }
    Ok(())
}

type Custody = (
    Option<gensye_chain::Wallet>,
    Option<gensye_chain::PqWallet>,
    Vec<SuiteWallet>,
);

fn unlock(directory: &Path, params: &NetworkParams, mut args: &[&str]) -> Result<Custody> {
    let mut classical = None;
    let mut pq = None;
    let mut suites = Vec::new();
    while !args.is_empty() {
        match args {
            ["classical", rest @ ..] if classical.is_none() => {
                let passphrase = read_passphrase("Classical wallet passphrase: ")?;
                classical = Some(
                    EncryptedWalletStore::new(directory, params.clone())
                        .open_unlocked(passphrase.as_str())?,
                );
                args = rest;
            }
            ["pq", rest @ ..] if pq.is_none() => {
                let passphrase = read_passphrase("PQ wallet passphrase: ")?;
                pq = Some(
                    EncryptedPqWalletStore::new(directory, params.clone())
                        .open_unlocked(passphrase.as_str())?,
                );
                args = rest;
            }
            ["suite", path, rest @ ..] if suites.len() < 32 => {
                let encrypted = read_bytes(Path::new(path), MAX_BACKUP_BYTES)?;
                let passphrase = read_passphrase("Suite wallet passphrase: ")?;
                suites.push(SuiteWallet::decrypt(
                    &encrypted,
                    passphrase.as_bytes(),
                    params,
                )?);
                args = rest;
            }
            _ => return Err(USAGE.into()),
        }
    }
    Ok((classical, pq, suites))
}
