use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
};

use gensye_chain::{
    Address, Amount, Blockchain, DEFAULT_DEVNET_FEE, EncryptedPqWalletStore, EncryptedWalletStore,
    Hash256, HybridAddress, KeyPair, MigrationPreflight, MigrationPreflightStatus, Network,
    NetworkParams, Payment, PqAddress, PqOwnershipKind, UtxoSet, Wallet, classify_output_ownership,
    network::decode_block,
    platform_fs::create_new_private,
    rpc::{hex_decode, hex_encode},
    rpc_call, run_transfer_demo,
};
use zeroize::Zeroizing;

#[cfg(feature = "multiplex")]
#[path = "gensye-cli/multiplex.rs"]
mod multiplex;

type WalletOptions = (PathBuf, u16, NetworkParams, Vec<String>);

const USAGE: &str = "usage: gensye-cli [--mainnet] [--rpc-port PORT] <status|getinfo|getblockchaininfo|getpeerinfo|getmempoolinfo|...> | dev <getblockchaininfo|wallet create|demo-transfer>";

fn main() -> ExitCode {
    // ML-DSA-65 key generation and PQ backup encryption have large stack frames
    // in unoptimized builds. The Windows process main thread receives a 1 MiB
    // stack by default, which is not enough margin for a custody operation. Run
    // the whole CLI on a dedicated, bounded, generous stack so `pq create` and
    // `pq new-address` cannot abort with a stack overflow.
    match std::thread::Builder::new()
        .name("gensye-cli".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(run_main)
    {
        Ok(handle) => match handle.join() {
            Ok(code) => code,
            Err(_) => {
                eprintln!("error: CLI worker thread terminated unexpectedly");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("error: failed to start CLI worker thread: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_main() -> ExitCode {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(async_main()),
        Err(error) => {
            eprintln!("error: failed to start async runtime: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn async_main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if matches!(args.first().map(String::as_str), Some("--help" | "-h")) {
        println!("{USAGE}");
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("--version") {
        println!("{}", gensye_chain::release::version_line("gensye-cli"));
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("release-info") {
        print!(
            "{}",
            gensye_chain::release::mainnet_release_info_json("gensye-cli")
        );
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("verify-release-signature") {
        let [_, signed_path, public_key_path, signature_path] = args else {
            return Err("usage: gensye-cli verify-release-signature SIGNED-FILE TRUSTED-PUBLIC-KEY SIGNATURE-DER".into());
        };
        let signed = fs::read(signed_path)?;
        let public_key = fs::read(public_key_path)?;
        let signature = fs::read(signature_path)?;
        gensye_chain::release::verify_detached_signature(&public_key, &signed, &signature)?;
        println!("VERIFY OK algorithm=ECDSA-secp256k1-SHA256 signed_file={signed_path}");
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("wallet") {
        return run_wallet(&args[1..]).await;
    }
    if args.first().map(String::as_str) == Some("verify-history-proof") {
        use gensye_chain::{
            authenticated_history::{HistoryCommitment, HistoryProof},
            membership::{MembershipKey, ProofOutcome},
        };
        let (trusted, key, encoded) = match args {
            [_, trusted, domain, txid, index, encoded] if domain == "spent" => (
                trusted, MembershipKey::spent_outpoint(&gensye_chain::OutPoint {
                    txid: Hash256::from_hex(txid)?, output_index: index.parse()?,
                }), encoded),
            [_, trusted, domain, txid, encoded] if domain == "seen" => (
                trusted, MembershipKey::seen_transaction(Hash256::from_hex(txid)?), encoded),
            _ => return Err("usage: gensye-cli verify-history-proof TRUSTED-COMMITMENT-HEX spent TXID INDEX PROOF-HEX | verify-history-proof TRUSTED-COMMITMENT-HEX seen TXID PROOF-HEX".into()),
        };
        if trusted.len() != 338
            || encoded.len() > 2 * (1 + 169 + 4 + gensye_chain::membership::MAX_PROOF_BYTES)
        {
            return Err("invalid history commitment/proof envelope size".into());
        }
        let anchor = HistoryCommitment::decode(&hex_decode(trusted)?)?;
        let proof = HistoryProof::decode(&hex_decode(encoded)?)?;
        let result = proof.verify_for(&anchor, key.domain(), key)?;
        println!(
            "VERIFY OK tip={} height={} included={} header_committed=false",
            anchor.tip,
            anchor.height,
            matches!(result, ProofOutcome::Included)
        );
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("verify-state-proof") {
        use gensye_chain::{
            consensus_state_proof::{ConsensusStateProof, MAX_STATE_PROOF_BYTES},
            membership::MembershipKey,
        };
        let (child,parent,key,path)=match args {
            [_,child,parent,domain,txid,index,path] if domain=="utxo" || domain=="spent" => {
                let point=gensye_chain::OutPoint {txid:Hash256::from_hex(txid)?,output_index:index.parse()?};
                (child,parent,if domain=="utxo" {MembershipKey::live_utxo(&point)} else {MembershipKey::spent_outpoint(&point)},path)
            },
            [_,child,parent,domain,txid,path] if domain=="seen" => (child,parent,MembershipKey::seen_transaction(Hash256::from_hex(txid)?),path),
            _=>return Err("verify-state-proof TRUSTED-CHILD TRUSTED-PARENT <utxo TXID INDEX|spent TXID INDEX|seen TXID> BINARY-PROOF-FILE".into()),
        };
        if fs::metadata(path)?.len() > MAX_STATE_PROOF_BYTES as u64 {
            return Err("proof too large".into());
        }
        let params = NetworkParams::mainnet_candidate();
        let proof = ConsensusStateProof::decode(&fs::read(path)?, &params)?;
        let result = proof.verify(
            Hash256::from_hex(child)?,
            Hash256::from_hex(parent)?,
            key,
            &params,
        )?;
        println!(
            "VERIFY OK child={} parent={} parent_height={} outcome={:?} header_committed=true",
            child, parent, proof.commitment.parent_height, result
        );
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("verify-utxo-proof") {
        let [_, trusted_commitment, txid, index, encoded_proof] = args else {
            return Err(
                "usage: gensye-cli verify-utxo-proof TRUSTED-COMMITMENT-HEX EXPECTED-TXID EXPECTED-INDEX PROOF-HEX".into(),
            );
        };
        if trusted_commitment.len() != 274
            || encoded_proof.len()
                > 2 * (1 + 137 + 36 + 4 + 22 + 4096 + 4 + gensye_chain::membership::MAX_PROOF_BYTES)
        {
            return Err("invalid commitment/proof envelope size".into());
        }
        let anchor = gensye_chain::authenticated_utxo::StateCommitment::decode(&hex_decode(
            trusted_commitment,
        )?)?;
        let proof =
            gensye_chain::authenticated_utxo::UtxoProof::decode(&hex_decode(encoded_proof)?)?;
        let expected = gensye_chain::OutPoint {
            txid: Hash256::from_hex(txid)?,
            output_index: index.parse()?,
        };
        if proof.outpoint != expected {
            return Err("proof outpoint differs from the requested outpoint".into());
        }
        let value = proof.verify(&anchor)?;
        println!(
            "VERIFY OK tip={} height={} root={} txid={} output_index={} included={} value_base_units={} creation_height={} coinbase={} header_committed=false",
            anchor.tip,
            anchor.height,
            anchor.utxo_root,
            proof.outpoint.txid,
            proof.outpoint.output_index,
            value.is_some(),
            value.as_ref().map_or_else(
                || "none".to_owned(),
                |v| v.output.value.as_base_units().to_string()
            ),
            value
                .as_ref()
                .map_or_else(|| "none".to_owned(), |v| v.block_height.to_string()),
            value
                .as_ref()
                .map_or_else(|| "none".to_owned(), |v| v.is_coinbase.to_string()),
        );
        return Ok(());
    }
    if !matches!(args.first().map(String::as_str), Some("dev")) {
        let mut port = NetworkParams::devnet().default_rpc_port;
        let mut command_start = 0;
        if args.first().map(String::as_str) == Some("--mainnet") {
            port = NetworkParams::mainnet_candidate().default_rpc_port;
            command_start = 1;
        }
        if args.get(command_start).map(String::as_str) == Some("--rpc-port") {
            port = args
                .get(command_start + 1)
                .ok_or("missing RPC port")?
                .parse::<u16>()?;
            command_start += 2;
        }
        if command_start >= args.len() {
            return Err("missing RPC command".into());
        }
        let command = args[command_start..].join(" ");
        let response = rpc_call(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            &command,
        )
        .await?;
        println!("{response}");
        return Ok(());
    }
    match args {
        [network, command] if network == "dev" && command == "getblockchaininfo" => {
            let chain = Blockchain::new(NetworkParams::devnet());
            println!("network={}", chain.params().network);
            println!("height={}", chain.height());
            println!("bestblockhash={}", chain.tip().hash());
            println!("genesis={}", chain.genesis_hash());
            Ok(())
        }
        [network, wallet, command]
            if network == "dev" && wallet == "wallet" && command == "create" =>
        {
            let params = NetworkParams::devnet();
            let wallet = Wallet::create(&params)?;
            println!("Gensye DEVNET in-memory wallet created");
            println!("Address: {}", wallet.primary_address()?);
            println!("Private key is held in memory and is not displayed or persisted.");
            Ok(())
        }
        [network, command] if network == "dev" && command == "demo-transfer" => {
            let result = run_transfer_demo()?;
            let units = NetworkParams::devnet().base_units_per_gen;
            println!("Gensye Chain DEVNET transfer demonstration");
            println!("WARNING: deterministic public test keys; never use on a live network.");
            println!("Wallet A: {}", result.wallet_a_address);
            println!("Wallet B: {}", result.wallet_b_address);
            println!(
                "Wallet A before: {}",
                result
                    .wallet_a_before
                    .format_as_gen(units)
                    .expect("valid units")
            );
            println!(
                "Wallet B before: {}",
                result
                    .wallet_b_before
                    .format_as_gen(units)
                    .expect("valid units")
            );
            println!("Transaction: {}", result.transaction_id);
            println!(
                "Fee: {}",
                result.fee.format_as_gen(units).expect("valid units")
            );
            println!("Containing block: {}", result.containing_block_hash);
            println!(
                "Wallet A after: {}",
                result
                    .wallet_a_after
                    .format_as_gen(units)
                    .expect("valid units")
            );
            println!(
                "Wallet B after: {}",
                result
                    .wallet_b_after
                    .format_as_gen(units)
                    .expect("valid units")
            );
            println!("Double-spend rejected: {}", result.double_spend_error);
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

async fn run_wallet(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (data_dir, rpc_port, params, rest) = parse_wallet_options(args)?;
    let mut rest = rest.iter().map(String::as_str).collect::<Vec<_>>();
    #[cfg(feature = "multiplex")]
    if rest.first() == Some(&"multiplex") {
        return multiplex::run(&data_dir, rpc_port, &params, &rest[1..]).await;
    }
    if rest.first() == Some(&"suite") {
        return run_suite_wallet(&data_dir, rpc_port, &params, &rest[1..]).await;
    }
    if rest.first() == Some(&"founder-migration") {
        return run_founder_migration(&data_dir, rpc_port, &params, &rest[1..]).await;
    }
    if rest.first() == Some(&"hybrid") {
        return run_hybrid_wallet(&data_dir, &params, &rest[1..]);
    }
    if rest.first() == Some(&"pq") {
        return run_pq_wallet(&data_dir, rpc_port, &params, &rest[1..]).await;
    }
    if rest.first() == Some(&"classical") {
        rest.remove(0);
    } else if params.network == Network::Mainnet {
        return run_pq_wallet(&data_dir, rpc_port, &params, &rest).await;
    }
    let store = EncryptedWalletStore::new(&data_dir, params.clone());
    match rest.as_slice() {
        ["create"] => {
            let passphrase = read_passphrase("New wallet passphrase: ")?;
            let address = store.create(passphrase.as_str())?;
            println!("created {address}");
        }
        ["open"] | ["unlock"] => {
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            println!(
                "verified addresses={}; keys are held only for this command",
                wallet.addresses().count()
            );
        }
        ["lock"] => println!("locked; the CLI has no persistent unlocked session"),
        ["status"] => {
            let status = store.status()?;
            println!(
                "exists={} locked=true unverified_address_count={}",
                status.exists,
                status.addresses.len()
            );
        }
        ["addresses"] => {
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            for address in wallet.addresses() {
                println!("{address}");
            }
        }
        ["new-address"] => {
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let address = store.new_address(passphrase.as_str())?;
            println!("{address}");
        }
        ["backup", destination] => {
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            store.backup_verified(destination, passphrase.as_str())?;
            println!("verified encrypted backup={destination}");
        }
        ["restore", backup] => {
            let passphrase = read_passphrase("Backup passphrase: ")?;
            EncryptedWalletStore::restore_verified(
                &data_dir,
                backup,
                params.clone(),
                false,
                passphrase.as_str(),
            )?;
            println!("verified and restored");
        }
        ["restore", backup, "--force"] => {
            let passphrase = read_passphrase("Backup passphrase: ")?;
            EncryptedWalletStore::restore_verified(
                &data_dir,
                backup,
                params.clone(),
                true,
                passphrase.as_str(),
            )?;
            println!("verified and restored");
        }
        ["balance"] | ["utxos"] => {
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            let chain = load_chain_from_rpc(rpc_port, &params).await?;
            let owned = wallet.owned_utxos(chain.utxos());
            write_classical_holdings(
                io::stdout().lock(),
                &owned,
                chain.height(),
                &params,
                rest.as_slice() == ["utxos"],
            )?;
        }
        ["prepare", destination, amount, fee, output] => {
            let addresses = store.status()?.addresses;
            let chain = load_chain_from_rpc(rpc_port, &params).await?;
            let destination = Address::decode(destination, params.address_prefix)?;
            let amount = Amount::parse_gen(amount)?;
            let fee = Amount::parse_gen(fee)?;
            let payment = Payment::prepare(&addresses, &destination, amount, fee, &chain)?;
            write_new(output, &payment.encode())?;
            print_payment(&payment, &params)?;
            println!("unsigned_file={output}");
        }
        ["sign", input, destination, amount, maximum_fee, output] => {
            let mut payment = read_payment(input, &params)?;
            let destination = Address::decode(destination, params.address_prefix)?;
            let amount = Amount::parse_gen(amount)?;
            let maximum_fee = Amount::parse_gen(maximum_fee)?;
            print_payment(&payment, &params)?;
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            payment.sign(&wallet, &destination, amount, maximum_fee, &params)?;
            write_new(output, &payment.encode())?;
            print_payment(&payment, &params)?;
            println!("signed_file={output} txid={}", payment.transaction.txid());
        }
        ["verify", input] => {
            let payment = read_payment(input, &params)?;
            payment.verify_signed(&params)?;
            print_payment(&payment, &params)?;
            println!("verified_txid={}", payment.transaction.txid());
        }
        ["broadcast", input] => {
            let payment = read_payment(input, &params)?;
            let expected_fee = payment.verify_signed(&params)?;
            let chain = load_chain_from_rpc(rpc_port, &params).await?;
            for (input, reference) in payment.transaction.inputs.iter().zip(&payment.references) {
                let outpoint = input
                    .previous_output
                    .as_ref()
                    .ok_or("missing transaction input")?;
                if chain.utxos().get(outpoint) != Some(reference) {
                    return Err(
                        "referenced output is missing or changed on the active chain".into(),
                    );
                }
            }
            let actual_fee = chain.utxos().transaction_fee(
                &payment.transaction,
                chain
                    .height()
                    .checked_add(1)
                    .ok_or("chain height overflow")?,
                &params,
            )?;
            if actual_fee != expected_fee {
                return Err("chain fee differs from reviewed fee".into());
            }
            let txid = payment.transaction.txid();
            let response = rpc_call(
                loopback(rpc_port),
                &format!(
                    "submittransaction {}",
                    hex_encode(&payment.transaction.consensus_encode())
                ),
            )
            .await?;
            if response != txid.to_string() {
                return Err("node returned an unexpected transaction id".into());
            }
            println!("submitted_txid={txid} confirmation=pending");
        }
        ["confirm", id] => {
            let id = Hash256::from_hex(id)?;
            let chain = load_chain_from_rpc(rpc_port, &params).await?;
            if let Some(height) = chain
                .blocks()
                .iter()
                .find(|block| block.transactions.iter().any(|tx| tx.txid() == id))
                .map(|block| block.header.height)
            {
                println!(
                    "txid={id} status=confirmed height={height} confirmations={}",
                    chain.height() - height + 1
                );
            } else {
                let pending = rpc_call(loopback(rpc_port), "getrawmempool")
                    .await?
                    .split(',')
                    .any(|candidate| candidate == id.to_string());
                println!(
                    "txid={id} status={}",
                    if pending { "pending" } else { "not_found" }
                );
            }
        }
        ["send", destination, amount] => {
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            let chain = load_chain_from_rpc(rpc_port, &params).await?;
            let destination = Address::decode(destination, params.address_prefix)?;
            let amount = Amount::parse_gen(amount)?;
            let mut payment = Payment::prepare(
                &wallet.addresses().cloned().collect::<Vec<_>>(),
                &destination,
                amount,
                gensye_chain::DEFAULT_DEVNET_FEE,
                &chain,
            )?;
            print_payment(&payment, &params)?;
            print!("Broadcast this transaction? Type YES: ");
            io::stdout().flush()?;
            let mut approval = String::new();
            io::stdin().read_line(&mut approval)?;
            if approval.trim() != "YES" {
                return Err("broadcast cancelled".into());
            }
            let fee = payment.validate(&params)?;
            payment.sign(&wallet, &destination, amount, fee, &params)?;
            let transaction = &payment.transaction;
            let txid = rpc_call(
                loopback(rpc_port),
                &format!(
                    "submittransaction {}",
                    hex_encode(&transaction.consensus_encode())
                ),
            )
            .await?;
            if txid != transaction.txid().to_string() {
                return Err("node returned an unexpected transaction id".into());
            }
            println!("submitted_txid={txid} confirmation=pending");
        }
        _ => {
            return Err("usage: gensye-cli wallet [--mainnet|--dev|--pq-dev] [--datadir PATH] [--rpc-port PORT] <create|open|unlock|lock|status|addresses|new-address|balance|utxos|backup DEST|restore SRC [--force]|prepare DEST AMOUNT FEE FILE|sign FILE DEST AMOUNT MAX_FEE OUT|verify FILE|broadcast FILE|confirm TXID|send DEST AMOUNT> | pq <create|status|addresses|new-address|backup DEST|restore SRC [--force]|balance|migrate [AMOUNT] [--to PQADDR] [--fee FEE] [--broadcast]|send PQADDR AMOUNT [--fee FEE] [--broadcast]|upgrade|upgrade-backup SRC DEST>".into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ClassicalOutputStatus {
    Immature,
    RestrictedByStateD,
    Spendable,
}

impl ClassicalOutputStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Immature => "immature",
            Self::RestrictedByStateD => "restricted-by-state-d",
            Self::Spendable => "spendable",
        }
    }
}

fn write_classical_holdings(
    mut output: impl Write,
    owned: &[gensye_chain::OwnedUtxo],
    height: u64,
    params: &NetworkParams,
    include_utxos: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let spend_height = height.checked_add(1).ok_or("chain height overflow")?;
    let state_d = params.post_quantum_mandatory_spending_active_at(spend_height);
    let entries = owned.iter().map(|owned| {
        let entry = &owned.entry;
        let maturity = entry.block_height.checked_add(params.coinbase_maturity);
        let status = if entry.is_coinbase && maturity.is_none_or(|h| spend_height < h) {
            ClassicalOutputStatus::Immature
        } else if state_d {
            ClassicalOutputStatus::RestrictedByStateD
        } else {
            ClassicalOutputStatus::Spendable
        };
        (owned, status)
    });

    let mut confirmed = Amount::ZERO;
    let mut spendable = Amount::ZERO;
    let mut immature = Amount::ZERO;
    let mut restricted = Amount::ZERO;
    for (owned, status) in entries.clone() {
        let value = owned.entry.output.value;
        confirmed = confirmed.checked_add(value).ok_or("balance overflow")?;
        let total = match status {
            ClassicalOutputStatus::Immature => &mut immature,
            ClassicalOutputStatus::RestrictedByStateD => &mut restricted,
            ClassicalOutputStatus::Spendable => &mut spendable,
        };
        *total = total.checked_add(value).ok_or("balance overflow")?;
    }
    write!(
        output,
        "height={height} confirmed={confirmed} spendable={spendable} immature={immature}",
    )?;
    if state_d {
        write!(output, " restricted_by_state_d={restricted}")?;
    }
    writeln!(output)?;
    if include_utxos {
        for (owned, status) in entries {
            writeln!(
                output,
                "{}:{} value={} height={} coinbase={} status={}",
                owned.outpoint.txid,
                owned.outpoint.output_index,
                owned.entry.output.value,
                owned.entry.block_height,
                owned.entry.is_coinbase,
                status.label(),
            )?;
        }
    }
    Ok(())
}

fn write_new(path: &str, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = create_new_private(PathBuf::from(path).as_path())?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn read_payment(path: &str, params: &NetworkParams) -> Result<Payment, Box<dyn std::error::Error>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > 512 * 1024 {
        return Err("payment file is too large".into());
    }
    Ok(Payment::decode(&fs::read_to_string(path)?, params)?)
}

fn print_payment(
    payment: &Payment,
    params: &NetworkParams,
) -> Result<(), Box<dyn std::error::Error>> {
    let fee = payment.validate(params)?;
    if let Some((groups, verification_units)) =
        gensye_chain::group::authorization_summary(&payment.transaction)?
    {
        println!("authorization=GROUP groups={groups} verification_units={verification_units}");
    }
    let destination =
        match gensye_chain::PqOutputCondition::decode(&payment.transaction.outputs[0].recipient) {
            Ok(gensye_chain::PqOutputCondition::Hybrid {
                algorithm: algorithm @ gensye_chain::PqAlgorithm::MlDsa65,
                public_key_commitment,
                classical_public_key_hash,
            }) => HybridAddress::new(
                params.address_prefix,
                algorithm,
                public_key_commitment,
                classical_public_key_hash,
            )
            .encode(),
            Ok(condition) => gensye_chain::post_quantum::SuiteAddress {
                network_prefix: params.address_prefix,
                condition,
            }
            .encode(),
            _ => Address::new(
                params.address_prefix,
                gensye_chain::PublicKeyHash::from_recipient_bytes(
                    &payment.transaction.outputs[0].recipient,
                )?,
            )
            .encode(),
        };
    println!(
        "network={} source_tip={} spend_height={} destination={} amount={} fee={} inputs={}",
        payment.network_id,
        payment.tip,
        payment.spend_height,
        destination,
        payment.transaction.outputs[0].value,
        fee,
        payment.transaction.inputs.len()
    );
    if let Some(change) = payment.transaction.outputs.get(1) {
        println!(
            "change_condition={} change={}",
            hex_encode(&change.recipient),
            change.value
        );
    }
    println!(
        "Referenced outputs in an offline file are claims from its preparer; verify the source."
    );
    Ok(())
}

fn parse_wallet_options(args: &[String]) -> Result<WalletOptions, Box<dyn std::error::Error>> {
    let mut data_dir = PathBuf::from("data");
    let mut selector: Option<Network> = None;
    let mut pq_dev = false;
    let mut pq_activation_height = None;
    let mut pq_new_output_activation_height = None;
    let mut pq_mandatory_spending_activation_height = None;
    let mut explicit_rpc_port = None;
    let mut rest = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--mainnet" => {
                selector = Some(Network::Mainnet);
                pq_dev = false;
            }
            "--dev" => {
                selector = Some(Network::Devnet);
                pq_dev = false;
            }
            // The isolated PQ development network is the only network whose
            // shared parameters leave State C and State D opt-in. The override
            // flags therefore mirror the node CLI and are accepted only here.
            "--pq-dev" => {
                selector = Some(Network::Devnet);
                pq_dev = true;
            }
            "--pq-activation-height" => {
                index += 1;
                pq_activation_height = Some(parse_height(args, index, "--pq-activation-height")?);
            }
            "--pq-new-output-activation-height" => {
                index += 1;
                pq_new_output_activation_height = Some(parse_height(
                    args,
                    index,
                    "--pq-new-output-activation-height",
                )?);
            }
            "--pq-mandatory-spending-activation-height" => {
                index += 1;
                pq_mandatory_spending_activation_height = Some(parse_height(
                    args,
                    index,
                    "--pq-mandatory-spending-activation-height",
                )?);
            }
            "--datadir" => {
                index += 1;
                data_dir = PathBuf::from(args.get(index).ok_or("missing data directory")?);
            }
            "--rpc-port" => {
                index += 1;
                explicit_rpc_port = Some(args.get(index).ok_or("missing RPC port")?.parse()?);
            }
            other => rest.push(other.to_owned()),
        }
        index += 1;
    }
    let mut params = match selector {
        Some(Network::Mainnet) => NetworkParams::for_network(Network::Mainnet)?,
        None | Some(Network::Devnet) => NetworkParams::devnet(),
        Some(Network::Testnet) => return Err("testnet is intentionally not activated".into()),
    };
    if pq_dev {
        params = NetworkParams::post_quantum_devnet();
        if let Some(height) = pq_activation_height {
            params.post_quantum_activation_height = Some(height);
        }
        if let Some(height) = pq_new_output_activation_height {
            params.post_quantum_new_output_activation_height = Some(height);
        }
        if let Some(height) = pq_mandatory_spending_activation_height {
            params.post_quantum_mandatory_spending_activation_height = Some(height);
        }
        if !params.post_quantum_configuration_is_valid() {
            return Err("invalid --pq-dev activation schedule: State B must precede State C and State C must precede State D".into());
        }
    } else if pq_activation_height.is_some()
        || pq_new_output_activation_height.is_some()
        || pq_mandatory_spending_activation_height.is_some()
    {
        return Err("--pq-*-activation-height flags are restricted to --pq-dev".into());
    }
    let rpc_port = explicit_rpc_port.unwrap_or(params.default_rpc_port);
    Ok((data_dir, rpc_port, params, rest))
}

fn parse_height(
    args: &[String],
    index: usize,
    flag: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    args.get(index)
        .ok_or_else(|| format!("missing {flag} height"))?
        .parse::<u64>()
        .map_err(|_| format!("invalid {flag} height").into())
}

fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    if let Ok(value) = env::var("GENSYE_WALLET_PASSPHRASE") {
        return Ok(Zeroizing::new(value));
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

async fn load_chain_from_rpc(
    port: u16,
    params: &NetworkParams,
) -> Result<Blockchain, Box<dyn std::error::Error>> {
    let height = rpc_call(loopback(port), "getblockcount")
        .await?
        .parse::<u64>()?;
    let mut blocks = Vec::new();
    for height in 0..=height {
        let hash = rpc_call(loopback(port), &format!("getblockhash {height}")).await?;
        let block_hex = rpc_call(loopback(port), &format!("getblock {hash}")).await?;
        blocks.push(decode_block(
            &hex_decode(&block_hex)?,
            params,
            &gensye_chain::DevnetPolicy::for_network(params),
        )?);
    }
    Ok(Blockchain::validated_from_blocks(params.clone(), blocks)?)
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Creates two independently encrypted key stores; both are needed for
/// spending hybrid outputs. Partial creation never deletes custody material.
fn run_hybrid_wallet(
    data_dir: &std::path::Path,
    params: &NetworkParams,
    args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let pq_store = EncryptedPqWalletStore::new(data_dir, params.clone());
    let classical_store = EncryptedWalletStore::new(data_dir, params.clone());
    match args {
        ["create"] => {
            if pq_store.exists() || classical_store.exists() {
                return Err("hybrid create requires an empty wallet directory; existing keys are never replaced".into());
            }
            let passphrase = read_new_passphrase("New hybrid wallet passphrase: ")?;
            classical_store.create(passphrase.as_str())?;
            if let Err(error) = pq_store.create(passphrase.as_str()) {
                return Err(format!("PQ creation failed ({error}); the unfunded encrypted classical store was retained. Create the PQ store explicitly, then use hybrid address").into());
            }
            let pq = pq_store.open_unlocked(passphrase.as_str())?;
            let classical = classical_store.open_unlocked(passphrase.as_str())?;
            println!(
                "created {}",
                hybrid_primary_address(params, pq.primary_address()?, classical.primary_address()?)
            );
            println!("hybrid_requires=ECDSA_AND_MLDSA65 backup_required=pq-wallet.dat+wallet.redb");
        }
        ["address", "--classical-address", original] => {
            let original = Address::decode(original, params.address_prefix)?;
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let pq = pq_store.open_unlocked(passphrase.as_str())?;
            println!(
                "{}",
                hybrid_primary_address(params, pq.primary_address()?, &original)
            );
        }
        ["address"] | ["addresses"] => {
            let pq_passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let pq = pq_store.open_unlocked(pq_passphrase.as_str())?;
            let classical_passphrase = read_passphrase("Classical wallet passphrase: ")?;
            let classical = classical_store.open_unlocked(classical_passphrase.as_str())?;
            println!(
                "{}",
                hybrid_primary_address(params, pq.primary_address()?, classical.primary_address()?)
            );
        }
        _ => {
            return Err(
                "usage: gensye-cli wallet [network options] hybrid <create|address>".into(),
            );
        }
    }
    Ok(())
}

fn hybrid_primary_address(
    params: &NetworkParams,
    pq: &PqAddress,
    classical: &Address,
) -> HybridAddress {
    HybridAddress::new(
        params.address_prefix,
        pq.algorithm(),
        pq.public_key_commitment(),
        *classical.public_key_hash().as_bytes(),
    )
}

async fn run_founder_migration(
    data_dir: &std::path::Path,
    rpc_port: u16,
    params: &NetworkParams,
    args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let rule = params
        .founder_migration
        .as_ref()
        .ok_or("founder migration is unavailable for this network")?;
    match args {
        ["import-custody", historical_dir] => {
            let historical = NetworkParams::for_historical_mainnet_replay();
            let source = EncryptedWalletStore::new(historical_dir, historical);
            let original_pass = read_passphrase("Historical founder wallet passphrase: ")?;
            let new_pass = read_new_passphrase("New Mainnet classical custody passphrase: ")?;
            let target = EncryptedWalletStore::new(data_dir, params.clone());
            let address = target.import_founder_custody(&source, original_pass.as_str(), new_pass.as_str())?;
            println!("imported_same_owner={address} original_wallet_unchanged=true broadcast=false");
        }
        ["prepare", destination, fee, output] => {
            let destination = HybridAddress::decode(destination, params.address_prefix)?;
            let fee = Amount::parse_gen(fee)?;
            let chain = load_chain_from_rpc(rpc_port, params).await?;
            let payment = Payment::prepare_founder_migration(&destination, fee, &chain)?;
            write_new(output, &payment.encode())?;
            print_payment(&payment, params)?;
            println!("unsigned_file={output} founder_allocation={} migration_height={} broadcast=false", print_amount(rule.allocation, params), rule.height);
        }
        ["sign", input, destination, maximum_fee, output, "--recovered-pq-dir", recovery_dir] => {
            let mut payment = read_payment(input, params)?;
            let destination = HybridAddress::decode(destination, params.address_prefix)?;
            let maximum_fee = Amount::parse_gen(maximum_fee)?;
            print_payment(&payment, params)?;
            let recovered_pass = read_passphrase("Recovered PQ backup passphrase: ")?;
            let recovered = EncryptedPqWalletStore::new(recovery_dir, params.clone())
                .open_unlocked(recovered_pass.as_str())?;
            let committed = match destination.condition() {
                gensye_chain::PqOutputCondition::Hybrid { public_key_commitment, .. } => public_key_commitment,
                _ => unreachable!(),
            };
            if !recovered.addresses().any(|address| address.public_key_commitment() == committed) {
                return Err("recovered PQ custody does not control the reviewed hybrid destination".into());
            }
            // Deliberate read-only compatibility path. Historical custody is
            // authenticated under its original network; only in-memory keys
            // are rebound to the JANUS signing domain. No wallet is rewritten.
            let historical = NetworkParams::for_historical_mainnet_replay();
            let store = EncryptedWalletStore::new(data_dir, historical);
            let passphrase = read_passphrase("Historical founder wallet passphrase: ")?;
            let original = store.open_unlocked(passphrase.as_str())?;
            let wallet = Wallet::from_key_pairs(params, original.classical_key_pairs());
            payment.sign_founder_migration(&wallet, &destination, maximum_fee, params)?;
            write_new(output, &payment.encode())?;
            println!("signed_file={output} txid={} broadcast=false", payment.transaction.txid());
        }
        ["verify", input] => {
            let payment = read_payment(input, params)?;
            payment.verify_signed(params)?;
            print_payment(&payment, params)?;
            println!("verified_txid={}", payment.transaction.txid());
        }
        ["broadcast", input] => {
            let payment = read_payment(input, params)?;
            let expected_fee = payment.verify_signed(params)?;
            let chain = load_chain_from_rpc(rpc_port, params).await?;
            if chain.height().checked_add(1) != Some(rule.height) { return Err("founder migration may be broadcast only for its exact source-bound height".into()); }
            if chain.utxos().get(&rule.outpoint) != payment.references.first() { return Err("founder reference is missing or differs from the active chain".into()); }
            if chain.utxos().transaction_fee(&payment.transaction, rule.height, params)? != expected_fee { return Err("reviewed fee differs from chain validation".into()); }
            print_payment(&payment, params)?;
            confirm_broadcast("Broadcast the reviewed founder migration? Type YES: ", false)?;
            broadcast_transaction(rpc_port, &payment.transaction, &chain).await?;
        }
        _ => return Err("usage: gensye-cli wallet --mainnet [--datadir HISTORICAL-WALLET] founder-migration <prepare HYBRID-ADDRESS FEE OUT|sign FILE HYBRID-ADDRESS MAX-FEE OUT --recovered-pq-dir DIR|import-custody HISTORICAL-DIR|verify FILE|broadcast FILE>".into()),
    }
    Ok(())
}

/// Post-quantum custody workflow. These commands are additive: the classical
/// wallet commands above are unchanged and independent.
async fn run_pq_wallet(
    data_dir: &std::path::Path,
    rpc_port: u16,
    params: &NetworkParams,
    args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let store = EncryptedPqWalletStore::new(data_dir, params.clone());
    match args {
        ["prepare", source, destination, amount, fee, output] => {
            // Watch-only preparation deliberately needs no wallet/passphrase.
            let source = payment_pq_condition(source, params)?;
            let destination = payment_pq_condition(destination, params)?;
            let chain = load_chain_from_rpc(rpc_port, params).await?;
            let payment = Payment::prepare_post_quantum(
                &[source],
                &destination,
                Amount::parse_gen(amount)?,
                Amount::parse_gen(fee)?,
                &chain,
            )?;
            print_payment(&payment, params)?;
            write_new(output, &payment.encode())?;
            println!("unsigned_file={output} settlement=unconfirmed");
        }
        ["sign", input, destination, amount, maximum_fee, output, mode @ ..]
            if mode.is_empty() || mode == ["--ordinary-auth"] =>
        {
            let mut payment = read_payment(input, params)?;
            let destination = payment_pq_condition(destination, params)?;
            print_payment(&payment, params)?;
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            let hybrid = payment.references.iter().any(|entry| {
                matches!(
                    gensye_chain::PqOutputCondition::decode(&entry.output.recipient),
                    Ok(gensye_chain::PqOutputCondition::Hybrid { .. })
                )
            });
            let classical_keys = if hybrid {
                let passphrase = read_passphrase("Hybrid classical wallet passphrase: ")?;
                EncryptedWalletStore::new(data_dir, params.clone())
                    .open_unlocked(passphrase.as_str())?
                    .classical_key_pairs()
            } else {
                Vec::new()
            };
            payment.sign_post_quantum_with_preference(
                &wallet,
                &classical_keys,
                &destination,
                Amount::parse_gen(amount)?,
                Amount::parse_gen(maximum_fee)?,
                params,
                authorization_preference(mode),
            )?;
            write_new(output, &payment.encode())?;
            println!(
                "signed_file={output} txid={} settlement=unconfirmed",
                payment.transaction.txid()
            );
        }
        ["review", input] => {
            print_payment(&read_payment(input, params)?, params)?;
        }
        ["verify", input] => {
            let payment = read_payment(input, params)?;
            payment.verify_signed(params)?;
            print_payment(&payment, params)?;
            println!(
                "verified_txid={} settlement=unconfirmed",
                payment.transaction.txid()
            );
        }
        ["broadcast", input] => {
            let payment = read_payment(input, params)?;
            let expected_fee = payment.verify_signed(params)?;
            let chain = load_chain_from_rpc(rpc_port, params).await?;
            for (input, reference) in payment.transaction.inputs.iter().zip(&payment.references) {
                if !matches_reviewed_input(
                    &payment.transaction,
                    chain.utxos().get(input.previous_output.as_ref().ok_or("missing input")?),
                    reference,
                ) {
                    return Err(
                        "referenced output is missing or changed on the active chain".into(),
                    );
                }
            }
            if chain.utxos().transaction_fee(
                &payment.transaction,
                chain.height().checked_add(1).ok_or("height overflow")?,
                params,
            )? != expected_fee
            {
                return Err("chain fee differs from reviewed fee".into());
            }
            let txid = payment.transaction.txid();
            let response = rpc_call(
                loopback(rpc_port),
                &format!(
                    "submittransaction {}",
                    hex_encode(&payment.transaction.consensus_encode())
                ),
            )
            .await?;
            if response != txid.to_string() {
                return Err("node returned an unexpected transaction id".into());
            }
            println!("submitted_txid={txid} confirmation=pending");
        }
        ["create"] => {
            let passphrase = read_new_passphrase("New PQ wallet passphrase: ")?;
            let address = store.create(passphrase.as_str())?;
            println!("created {address}");
            println!(
                "encrypted_pq_wallet={} network={} addresses=1",
                store.path().display(),
                params.network
            );
            println!(
                "IMPORTANT: create and verify an encrypted backup before funding this address:"
            );
            println!(
                "  gensye-cli wallet {network_flags} --datadir {datadir} pq backup PQ-BACKUP.dat",
                network_flags = network_selector(params),
                datadir = data_dir.display()
            );
        }
        ["open"] | ["unlock"] => {
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            println!(
                "verified PQ addresses={}; keys are held only for this command",
                wallet.addresses().count()
            );
        }
        ["lock"] => println!("locked; the CLI has no persistent unlocked session"),
        ["status"] => {
            let status = store.status()?;
            if !status.exists {
                println!(
                    "exists=false encrypted_pq_wallet={} (create it with: gensye-cli wallet pq create)",
                    store.path().display()
                );
            } else {
                println!(
                    "exists=true encrypted=true file_bytes={} format_version={} kdf_profile={} network_id={} addresses=passphrase-required",
                    status.file_bytes,
                    status
                        .format_version
                        .map(|version| format!("v{version}"))
                        .unwrap_or_else(|| "unknown".to_owned()),
                    status
                        .kdf_profile_version
                        .map(|version| format!("profile-{version}"))
                        .unwrap_or_else(|| "legacy".to_owned()),
                    status.network_id.as_deref().unwrap_or("unknown")
                );
            }
        }
        ["addresses"] => {
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            for address in wallet.addresses() {
                println!("{address}");
            }
        }
        ["new-address"] => {
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let address = store.new_address(passphrase.as_str())?;
            println!("{address}");
        }
        ["backup", destination] => {
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            store.backup_verified(destination, passphrase.as_str())?;
            println!("verified encrypted PQ backup={destination}");
        }
        ["restore", backup] => {
            let passphrase = read_passphrase("PQ backup passphrase: ")?;
            store.restore_verified(backup, false, passphrase.as_str())?;
            print_restored_pq_wallet(&store, passphrase.as_str())?;
        }
        ["restore", backup, "--force"] => {
            let passphrase = read_passphrase("PQ backup passphrase: ")?;
            store.restore_verified(backup, true, passphrase.as_str())?;
            print_restored_pq_wallet(&store, passphrase.as_str())?;
        }
        ["upgrade"] => {
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let migration = store.migrate_to_current_format(passphrase.as_str())?;
            println!(
                "from_format=v{} to_format=v{} already_current={} addresses={}",
                migration.from_version,
                migration.to_version,
                migration.already_current,
                migration.addresses.len()
            );
            for address in &migration.addresses {
                println!("address={address}");
            }
        }
        ["upgrade-backup", rest @ ..] => {
            let [source, destination] = rest else {
                return Err(
                    "usage: gensye-cli wallet [network options] pq upgrade-backup SRC DEST".into(),
                );
            };
            let passphrase = read_passphrase("PQ backup passphrase: ")?;
            let upgrade = gensye_chain::reencrypt_pq_backup_to_current(
                source,
                destination,
                params,
                passphrase.as_str(),
            )?;
            println!(
                "upgraded_backup_from_format=v{} to_format=v{} addresses={}",
                upgrade.from_version,
                upgrade.to_version,
                upgrade.addresses.len()
            );
            for address in &upgrade.addresses {
                println!("address={address}");
            }
            println!("verified encrypted PQ backup={destination}");
        }
        ["balance"] | ["utxos"] => {
            let passphrase = read_passphrase("PQ wallet passphrase: ")?;
            let wallet = store.open_unlocked(passphrase.as_str())?;
            let chain = load_chain_from_rpc(rpc_port, params).await?;
            let spend_height = chain
                .height()
                .checked_add(1)
                .ok_or("chain height overflow")?;
            let (confirmed_pq_only, confirmed_hybrid) = wallet.owned_values(chain.utxos())?;
            let confirmed = confirmed_pq_only
                .checked_add(confirmed_hybrid)
                .ok_or("PQ balance overflow")?;
            let owned = wallet.owned_pq_utxos(chain.utxos());
            let mut spendable_pq_only = Amount::ZERO;
            let mut spendable_hybrid = Amount::ZERO;
            let mut immature = Amount::ZERO;
            for entry in &owned {
                let mature = !entry.entry.is_coinbase
                    || entry
                        .entry
                        .block_height
                        .checked_add(params.coinbase_maturity)
                        .is_some_and(|height| spend_height >= height);
                if !mature {
                    immature = immature
                        .checked_add(entry.entry.output.value)
                        .ok_or("PQ balance overflow")?;
                    continue;
                }
                let total = match entry.ownership {
                    PqOwnershipKind::PqOnly => &mut spendable_pq_only,
                    PqOwnershipKind::Hybrid => &mut spendable_hybrid,
                };
                *total = total
                    .checked_add(entry.entry.output.value)
                    .ok_or("PQ balance overflow")?;
            }
            let classical_store = EncryptedWalletStore::new(data_dir, params.clone());
            println!(
                "network={} height={} confirmed={} spendable_pq_only={} hybrid_requires_classical_key={} immature={}",
                params.network,
                chain.height(),
                print_amount(confirmed, params),
                print_amount(spendable_pq_only, params),
                print_amount(spendable_hybrid, params),
                print_amount(immature, params)
            );
            if confirmed_hybrid > Amount::ZERO {
                println!(
                    "hybrid_note=hybrid outputs require the matching classical key; classical_wallet_present={} (pq send opens it when present)",
                    classical_store.exists()
                );
            }
            if args.len() == 1 && args[0] == "utxos" {
                for entry in &owned {
                    let maturity = entry
                        .entry
                        .block_height
                        .checked_add(params.coinbase_maturity);
                    let mature = !entry.entry.is_coinbase
                        || maturity.is_some_and(|height| spend_height >= height);
                    let status = if !mature {
                        "immature"
                    } else if entry.requires_classical_key() {
                        "requires-classical-key"
                    } else {
                        "spendable"
                    };
                    let ownership = match entry.ownership {
                        PqOwnershipKind::PqOnly => "PqOnly",
                        PqOwnershipKind::Hybrid => "Hybrid",
                    };
                    println!(
                        "{}:{} value={} height={} coinbase={} status={} ownership={} requires_classical_key={}",
                        entry.outpoint.txid,
                        entry.outpoint.output_index,
                        print_amount(entry.entry.output.value, params),
                        entry.entry.block_height,
                        entry.entry.is_coinbase,
                        status,
                        ownership,
                        entry.requires_classical_key()
                    );
                }
            }
        }
        ["confirm", id] => {
            let id = Hash256::from_hex(id)?;
            let chain = load_chain_from_rpc(rpc_port, params).await?;
            if let Some(height) = chain
                .blocks()
                .iter()
                .find(|block| block.transactions.iter().any(|tx| tx.txid() == id))
                .map(|block| block.header.height)
            {
                println!(
                    "txid={id} status=confirmed height={height} confirmations={}",
                    chain.height() - height + 1
                );
            } else {
                let pending = rpc_call(loopback(rpc_port), "getrawmempool")
                    .await?
                    .split(',')
                    .any(|candidate| candidate == id.to_string());
                println!(
                    "txid={id} status={}",
                    if pending { "pending" } else { "not_found" }
                );
            }
        }
        ["migrate", rest @ ..] => {
            run_pq_migrate(data_dir, rpc_port, params, rest).await?;
        }
        ["send", rest @ ..] => {
            run_pq_send(data_dir, rpc_port, params, rest).await?;
        }
        _ => {
            return Err("usage: gensye-cli wallet [--mainnet|--dev|--pq-dev] [--datadir PATH] [--rpc-port PORT] pq <create|open|unlock|lock|status|addresses|new-address|balance|utxos|backup DEST|restore SRC [--force]|migrate [AMOUNT] [--to PQADDR] [--fee FEE] [--broadcast]|send PQADDR AMOUNT [--fee FEE] [--broadcast]|upgrade|upgrade-backup SRC DEST>".into());
        }
    }
    Ok(())
}

fn payment_pq_condition(
    text: &str,
    params: &NetworkParams,
) -> Result<gensye_chain::PqOutputCondition, Box<dyn std::error::Error>> {
    Ok(gensye_chain::post_quantum::decode_receiver(
        text,
        params.address_prefix,
    )?)
}

fn print_restored_pq_wallet(
    store: &EncryptedPqWalletStore,
    passphrase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let wallet = store.open_unlocked(passphrase)?;
    println!("verified and restored");
    for address in wallet.addresses() {
        println!("address={address}");
    }
    Ok(())
}

/// Classical-to-PQ migration: assess with a read-only preflight, re-assess and
/// construct with the execution boundary, then optionally submit the exact
/// locally validated transaction to the node.
async fn run_pq_migrate(
    data_dir: &std::path::Path,
    rpc_port: u16,
    params: &NetworkParams,
    args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut amount_arg = None;
    let mut fee = DEFAULT_DEVNET_FEE;
    let mut destination_arg = None;
    let mut broadcast = false;
    let mut assume_yes = false;
    let mut index = 0;
    while index < args.len() {
        match args[index] {
            "--fee" => {
                index += 1;
                fee = Amount::parse_gen(args.get(index).ok_or("missing migration fee")?)?;
            }
            "--to" => {
                index += 1;
                destination_arg = Some(*args.get(index).ok_or("missing PQ destination address")?);
            }
            "--broadcast" => broadcast = true,
            "--yes" => assume_yes = true,
            other if other.starts_with("--") => {
                return Err(format!("unknown pq migrate option: {other}").into());
            }
            other => {
                if amount_arg.is_some() {
                    return Err("pq migrate accepts at most one amount".into());
                }
                amount_arg = Some(Amount::parse_gen(other)?);
            }
        }
        index += 1;
    }

    if !params.post_quantum_configuration_is_valid() {
        return Err("post-quantum configuration is invalid for the selected network".into());
    }
    let classical_store = EncryptedWalletStore::new(data_dir, params.clone());
    if !classical_store.exists() {
        return Err(format!(
            "classical wallet not found in data directory {}; migration moves classical funds into PQ custody",
            data_dir.display()
        )
        .into());
    }
    let pq_store = EncryptedPqWalletStore::new(data_dir, params.clone());
    if !pq_store.exists() {
        return Err(format!(
            "PQ wallet not found at {}; create it first with: gensye-cli wallet {} --datadir {} pq create",
            pq_store.path().display(),
            network_selector(params),
            data_dir.display()
        )
        .into());
    }

    let classical_passphrase = read_passphrase("Classical wallet passphrase: ")?;
    let pq_passphrase = read_passphrase("PQ wallet passphrase: ")?;
    let classical = classical_store.open_unlocked(classical_passphrase.as_str())?;
    let pq_wallet = pq_store.open_unlocked(pq_passphrase.as_str())?;
    let chain = load_chain_from_rpc(rpc_port, params).await?;
    let spend_height = chain
        .height()
        .checked_add(1)
        .ok_or("chain height overflow")?;

    // State guards are reported before any construction so an operator gets a
    // workflow error, not a generic consensus rejection.
    if !params.post_quantum_active_at(spend_height) {
        return Err(match params.post_quantum_activation_height {
            Some(activation) if spend_height < activation => format!(
                "migration is pre-State-B: post-quantum ownership activates at height {activation} and the next spend height is {spend_height}; wait for State B and retry. Classical funds are not yet migratable."
            ),
            _ => format!(
                "migration is unavailable on network {}: post-quantum ownership (State B) is not scheduled, so a classical-to-PQ output cannot be created",
                params.network
            ),
        }
        .into());
    }
    if params.post_quantum_mandatory_spending_active_at(spend_height) {
        return Err(format!(
            "migration is blocked by State D: mandatory PQ spending activates at height {} and the next spend height is {spend_height}; classical UTXOs can no longer be spent. Migrate before State D.",
            params
                .post_quantum_mandatory_spending_activation_height
                .unwrap_or(spend_height)
        )
        .into());
    }

    let destination = match destination_arg {
        Some(encoded) => PqAddress::decode(encoded, params.address_prefix)
            .map_err(|error| format!("invalid PQ destination address: {error}"))?,
        None => pq_wallet.primary_address()?.clone(),
    };
    let destination_wallet = pq_wallet.owns_address(&destination).then_some(&pq_wallet);

    let spendable = classical.spendable_balance(chain.utxos(), spend_height, params)?;
    let amount = match amount_arg {
        Some(amount) => amount,
        None => spendable.checked_sub(fee).ok_or_else(|| {
            format!(
                "classical spendable balance {} does not cover the requested fee {}; fund the classical wallet or lower --fee",
                print_amount(spendable, params),
                print_amount(fee, params)
            )
        })?,
    };
    if amount == Amount::ZERO {
        return Err("migration amount must be greater than zero".into());
    }
    if destination_wallet.is_none() {
        println!(
            "WARNING: destination {destination} is not owned by this PQ wallet; migrated value will be controlled by an external PQ address"
        );
    }
    if amount_arg.is_some()
        && !params.post_quantum_new_outputs_required_at(spend_height)
        && spendable
            .checked_sub(amount.checked_add(fee).ok_or("migration amount overflow")?)
            .is_some_and(|change| change >= gensye_chain::DEVNET_DUST_LIMIT)
    {
        println!(
            "WARNING: State C is not active at height {spend_height}; partial-migration change will be a classical output. A later spend of that change fails after State D, so prefer a full sweep."
        );
    }

    let preflight = classical.preflight_post_quantum_migration(
        &destination,
        destination_wallet,
        Some(&pq_wallet),
        amount,
        fee,
        chain.utxos(),
        spend_height,
        params,
    );
    print_migration_preflight(&preflight, params);
    if preflight.status != MigrationPreflightStatus::Ready {
        let blockers = preflight
            .blockers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "migration preflight blocked at height {spend_height}: status={} blockers=[{blockers}]; no transaction was signed or submitted",
            preflight.status
        )
        .into());
    }

    let created = classical.execute_post_quantum_migration(
        &destination,
        destination_wallet,
        Some(&pq_wallet),
        amount,
        fee,
        chain.utxos(),
        spend_height,
        params,
    )?;
    verify_created_transaction(&created.transaction, chain.utxos(), spend_height, params)?;
    let txid = created.transaction.txid();
    println!(
        "network={} tip={} spend_height={}",
        params.network,
        chain.height(),
        spend_height
    );
    println!(
        "destination={destination} destination_owned_by_pq_wallet={}",
        destination_wallet.is_some()
    );
    println!(
        "amount={} fee={}",
        print_amount(amount, params),
        print_amount(created.fee, params)
    );
    println!(
        "inputs={} outputs={}",
        created.transaction.inputs.len(),
        created.transaction.outputs.len()
    );
    print_transaction_outputs(&created.transaction, params);
    println!("utxo_validation=accepted");
    println!("txid={txid}");
    println!(
        "serialized_tx={}",
        hex_encode(&created.transaction.consensus_encode())
    );

    if broadcast {
        confirm_broadcast(
            "Broadcast this migration transaction? Type YES: ",
            assume_yes,
        )?;
        broadcast_transaction(rpc_port, &created.transaction, &chain).await?;
    }
    Ok(())
}

/// PQ spend from the encrypted PQ custody wallet.
///
/// PQ-only outputs always spend. Hybrid (ECDSA AND ML-DSA-65) outputs are
/// spendable when the matching classical wallet is present in the same data
/// directory: the classical passphrase is requested, its signing keys are used
/// for the mandatory ECDSA half, and every hybrid input is signed with the full
/// AND witness. Hybrid outputs whose classical key is unavailable are reported
/// as owned-but-unspendable instead of being folded into a PQ-only balance.
async fn run_pq_send(
    data_dir: &std::path::Path,
    rpc_port: u16,
    params: &NetworkParams,
    args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut positional = Vec::new();
    let mut fee = DEFAULT_DEVNET_FEE;
    let mut broadcast = false;
    let mut assume_yes = false;
    let mut preference = gensye_chain::group::AuthorizationPreference::Automatic;
    let mut index = 0;
    while index < args.len() {
        match args[index] {
            "--fee" => {
                index += 1;
                fee = Amount::parse_gen(args.get(index).ok_or("missing PQ send fee")?)?;
            }
            "--ordinary-auth" => preference = gensye_chain::group::AuthorizationPreference::Ordinary,
            "--broadcast" => broadcast = true,
            "--yes" => assume_yes = true,
            other if other.starts_with("--") => {
                return Err(format!("unknown pq send option: {other}").into());
            }
            other => positional.push(other),
        }
        index += 1;
    }
    let [destination, amount] = positional.as_slice() else {
        return Err("usage: gensye-cli wallet [network options] pq send PQ-ADDRESS AMOUNT [--fee FEE] [--ordinary-auth] [--broadcast]".into());
    };
    let destination = *destination;
    let amount = *amount;
    let receiver = gensye_chain::post_quantum::SuiteAddress {
        network_prefix: params.address_prefix,
        condition: payment_pq_condition(destination, params)?,
    };
    let amount = Amount::parse_gen(amount)?;
    if amount == Amount::ZERO {
        return Err("send amount must be greater than zero".into());
    }

    let store = EncryptedPqWalletStore::new(data_dir, params.clone());
    if !store.exists() {
        return Err(format!(
            "PQ wallet not found at {}; create it with: gensye-cli wallet {} --datadir {} pq create",
            store.path().display(),
            network_selector(params),
            data_dir.display()
        )
        .into());
    }
    let passphrase = read_passphrase("PQ wallet passphrase: ")?;
    let wallet = store.open_unlocked(passphrase.as_str())?;
    let chain = load_chain_from_rpc(rpc_port, params).await?;
    let spend_height = chain
        .height()
        .checked_add(1)
        .ok_or("chain height overflow")?;

    // Classify owned outputs before selection. A hybrid output is owned by the
    // PQ key but additionally needs its committed conventional key, so it can
    // never be treated as freely spendable PQ-only funds.
    let owned = wallet.owned_pq_utxos(chain.utxos());
    let hybrid_owned = owned
        .iter()
        .filter(|entry| entry.requires_classical_key())
        .count();
    let ownership_by_outpoint = owned
        .iter()
        .map(|entry| (entry.outpoint.clone(), entry.ownership))
        .collect::<BTreeMap<_, _>>();
    let mut classical_keys: Vec<KeyPair> = Vec::new();
    let mut classical_wallet_present = false;
    if hybrid_owned > 0 {
        let classical_store = EncryptedWalletStore::new(data_dir, params.clone());
        classical_wallet_present = classical_store.exists();
        if classical_wallet_present {
            let classical_passphrase =
                read_passphrase("Classical wallet passphrase (needed for hybrid PQ inputs): ")?;
            let classical = classical_store.open_unlocked(classical_passphrase.as_str())?;
            classical_keys = classical.classical_key_pairs();
        } else {
            println!(
                "note: {hybrid_owned} hybrid-owned output(s) exist but no classical wallet is present in {}; hybrid inputs cannot be signed",
                data_dir.display()
            );
        }
    }

    let result = wallet.create_suite_transaction_with_preference(
        &receiver,
        amount,
        fee,
        chain.utxos(),
        spend_height,
        params,
        &classical_keys,
        preference,
    );
    let created = match result {
        Ok(created) => created,
        Err(gensye_chain::WalletError::InsufficientFunds {
            available,
            required,
        }) => {
            let mut message = format!(
                "insufficient spendable PQ funds: {} available, {} required at height {spend_height}",
                print_amount(available, params),
                print_amount(required, params)
            );
            if hybrid_owned > 0 {
                message.push_str(&format!(
                    "; {hybrid_owned} hybrid-owned output(s) exist but require the matching classical key"
                ));
                if !classical_wallet_present {
                    message.push_str(" (no classical wallet is present in the data directory)");
                } else if classical_keys.is_empty() {
                    message.push_str(" (the opened classical wallet holds no signing keys)");
                }
            }
            return Err(message.into());
        }
        Err(error) => return Err(error.into()),
    };
    verify_created_transaction(&created.transaction, chain.utxos(), spend_height, params)?;
    let mut pq_only_inputs = 0_usize;
    let mut hybrid_inputs = 0_usize;
    for input in &created.transaction.inputs {
        let Some(outpoint) = input.previous_output.as_ref() else {
            continue;
        };
        match ownership_by_outpoint.get(outpoint) {
            Some(PqOwnershipKind::Hybrid) => hybrid_inputs += 1,
            _ => pq_only_inputs += 1,
        }
    }
    let txid = created.transaction.txid();
    println!(
        "network={} tip={} spend_height={}",
        params.network,
        chain.height(),
        spend_height
    );
    println!("destination={destination}");
    println!(
        "amount={} fee={}",
        print_amount(amount, params),
        print_amount(created.fee, params)
    );
    println!(
        "inputs={} pq_only_inputs={pq_only_inputs} hybrid_inputs={hybrid_inputs}",
        created.transaction.inputs.len()
    );
    print_transaction_outputs(&created.transaction, params);
    if hybrid_owned > 0 && classical_keys.is_empty() {
        println!(
            "note: {hybrid_owned} hybrid-owned output(s) were not spendable without the matching classical key"
        );
    }
    println!("utxo_validation=accepted");
    println!("txid={txid}");
    println!(
        "serialized_tx={}",
        hex_encode(&created.transaction.consensus_encode())
    );

    if broadcast {
        confirm_broadcast("Broadcast this PQ transaction? Type YES: ", assume_yes)?;
        broadcast_transaction(rpc_port, &created.transaction, &chain).await?;
    }
    Ok(())
}

fn verify_created_transaction(
    transaction: &gensye_chain::Transaction,
    utxos: &UtxoSet,
    spend_height: u64,
    params: &NetworkParams,
) -> Result<(), Box<dyn std::error::Error>> {
    // Independently re-run the production UTXO validation engine on a clone of
    // the confirmed set before the operator is invited to broadcast.
    let mut validation_state = utxos.clone();
    let fee = validation_state.apply_transaction(transaction, spend_height, params)?;
    println!("validated_fee={}", print_amount(fee, params));
    Ok(())
}

fn print_transaction_outputs(transaction: &gensye_chain::Transaction, params: &NetworkParams) {
    for (index, output) in transaction.outputs.iter().enumerate() {
        let ownership = classify_output_ownership(&output.recipient)
            .map(|ownership| format!("{ownership:?}"))
            .unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "output[{index}] value={} ownership={ownership}",
            print_amount(output.value, params)
        );
    }
}

fn print_migration_preflight(preflight: &MigrationPreflight, params: &NetworkParams) {
    let blockers = if preflight.blockers.is_empty() {
        "none".to_owned()
    } else {
        preflight
            .blockers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!(
        "preflight status={} blockers=[{blockers}] candidate_height={} destination_owned={} change_owned={} backup_recovery_verified={}",
        preflight.status,
        preflight.candidate_height,
        preflight.destination_is_owner_controlled,
        preflight.change_destination_is_owner_controlled,
        preflight.pq_backup_recovery_verified
    );
    println!(
        "preflight classical_confirmed={} classical_spendable={} classical_immature={} required={} selected={} recipient={} change={} fee={}",
        print_amount(preflight.classical_confirmed_value, params),
        print_amount(preflight.classical_spendable_value, params),
        print_amount(preflight.classical_immature_value, params),
        print_amount(preflight.required_value, params),
        print_amount(preflight.selected_value, params),
        print_amount(preflight.recipient_value, params),
        preflight
            .change_value
            .map(|change| print_amount(change, params))
            .unwrap_or_else(|| "none".to_owned()),
        preflight
            .actual_fee
            .map(|fee| print_amount(fee, params))
            .unwrap_or_else(|| "unknown".to_owned())
    );
    if let Some(height) = preflight.activation_boundary_risk_height {
        println!(
            "WARNING: this migration shape would become invalid at the next activation boundary height {height}; include it before then"
        );
    }
}

async fn broadcast_transaction(
    rpc_port: u16,
    transaction: &gensye_chain::Transaction,
    chain: &Blockchain,
) -> Result<(), Box<dyn std::error::Error>> {
    let expected_tip = chain.tip().hash();
    let latest_tip = Hash256::from_hex(&rpc_call(loopback(rpc_port), "getbestblockhash").await?)?;
    if latest_tip != expected_tip {
        return Err(format!(
            "chain tip moved during transaction construction (built on {expected_tip}, node tip is now {latest_tip}); nothing was broadcast. Re-run the command against the current chain"
        )
        .into());
    }
    let txid = transaction.txid();
    let response = rpc_call(
        loopback(rpc_port),
        &format!(
            "submittransaction {}",
            hex_encode(&transaction.consensus_encode())
        ),
    )
    .await?;
    if response != txid.to_string() {
        return Err("node returned an unexpected transaction id".into());
    }
    println!("submitted_txid={txid} confirmation=pending");
    Ok(())
}

fn confirm_broadcast(prompt: &str, assume_yes: bool) -> Result<(), Box<dyn std::error::Error>> {
    if assume_yes {
        println!("WARNING: --yes supplied; broadcasting without an interactive confirmation");
        return Ok(());
    }
    print!("{prompt}");
    io::stdout().flush()?;
    let mut approval = String::new();
    io::stdin().read_line(&mut approval)?;
    if approval.trim() != "YES" {
        return Err("broadcast cancelled".into());
    }
    Ok(())
}

fn print_amount(amount: Amount, params: &NetworkParams) -> String {
    match amount.format_as_gen(params.base_units_per_gen) {
        Some(formatted) => format!("{amount} ({formatted})"),
        None => format!("{amount}"),
    }
}

fn network_selector(params: &NetworkParams) -> &'static str {
    match (params.network, params.network_id) {
        (_, "gensye-pq-devnet-v1") => "--pq-dev",
        (Network::Mainnet, _) => "--mainnet",
        _ => "--dev",
    }
}

/// Prompts twice and rejects an empty or mistyped new passphrase. The
/// `GENSYE_WALLET_PASSPHRASE` override is intended for isolated automation and
/// intentionally skips the confirmation prompt.
fn read_new_passphrase(prompt: &str) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    if let Ok(value) = env::var("GENSYE_WALLET_PASSPHRASE") {
        if value.is_empty() {
            return Err("GENSYE_WALLET_PASSPHRASE must not be empty".into());
        }
        return Ok(Zeroizing::new(value));
    }
    let first = Zeroizing::new(rpassword::prompt_password(prompt)?);
    if first.is_empty() {
        return Err("PQ wallet passphrase must not be empty".into());
    }
    let second = Zeroizing::new(rpassword::prompt_password(
        "Confirm PQ wallet passphrase: ",
    )?);
    if first.as_str() != second.as_str() {
        return Err("PQ wallet passphrases do not match".into());
    }
    Ok(first)
}

fn authorization_preference(options: &[&str]) -> gensye_chain::group::AuthorizationPreference {
    if options.contains(&"--ordinary-auth") {
        gensye_chain::group::AuthorizationPreference::Ordinary
    } else {
        gensye_chain::group::AuthorizationPreference::Automatic
    }
}

fn matches_reviewed_input(
    transaction: &gensye_chain::Transaction,
    actual: Option<&gensye_chain::UtxoEntry>,
    reviewed: &gensye_chain::UtxoEntry,
) -> bool {
    if gensye_chain::group::is_grouped(transaction) {
        actual.is_some_and(|entry| entry.output == reviewed.output && entry.is_coinbase == reviewed.is_coinbase)
    } else {
        actual == Some(reviewed)
    }
}

async fn run_suite_wallet(
    data_dir: &std::path::Path,
    rpc_port: u16,
    params: &NetworkParams,
    args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    use gensye_chain::{
        post_quantum::{SuiteAddress, decode_receiver},
        suite_wallet::SuiteWallet,
    };
    let path = data_dir.join("suite.wallet");
    let address = |text: &str| -> Result<SuiteAddress, Box<dyn std::error::Error>> {
        Ok(SuiteAddress {
            network_prefix: params.address_prefix,
            condition: decode_receiver(text, params.address_prefix)?,
        })
    };
    let load = || -> Result<SuiteWallet, Box<dyn std::error::Error>> {
        if fs::metadata(&path)?.len() > gensye_chain::suite_wallet::MAX_BACKUP_BYTES as u64 {
            return Err("wallet too large".into());
        }
        let password = read_passphrase("Suite wallet passphrase: ")?;
        SuiteWallet::decrypt(&fs::read(&path)?, password.as_bytes(), params)
    };
    match args {
        ["create",suite] => {
            fs::create_dir_all(data_dir)?;
            let wallet=SuiteWallet::generate(suite,params)?;
            let password=read_passphrase("New suite wallet passphrase: ")?;
            let bytes=wallet.encrypt(password.as_bytes())?;
            let mut file=create_new_private(&path)?;file.write_all(&bytes)?;file.sync_all()?;
            println!("created {}",wallet.address().encode());
        }
        ["address"] => println!("{}",load()?.address().encode()),
        ["backup",output] => {
            let wallet=load()?;let password=read_passphrase("Backup passphrase: ")?;
            let mut f=create_new_private(std::path::Path::new(output))?;f.write_all(&wallet.encrypt(password.as_bytes())?)?;f.sync_all()?;
            println!("backup created; verify restoration in a separate directory");
        }
        ["restore",input] => {
            if fs::metadata(input)?.len()>gensye_chain::suite_wallet::MAX_BACKUP_BYTES as u64 {return Err("backup too large".into());}
            let password=read_passphrase("Backup passphrase: ")?;
            let wallet=SuiteWallet::decrypt(&fs::read(input)?,password.as_bytes(),params)?;
            fs::create_dir_all(data_dir)?;let mut f=create_new_private(&path)?;f.write_all(&wallet.encrypt(password.as_bytes())?)?;f.sync_all()?;
            println!("restored {}",wallet.address().encode());
        }
        ["prepare",owner,destination,amount,fee,output] => {
            let owner=address(owner)?;let destination=address(destination)?;
            let chain=load_chain_from_rpc(rpc_port,params).await?;
            let payment=Payment::prepare_post_quantum(&[owner.condition],&destination.condition,Amount::parse_gen(amount)?,Amount::parse_gen(fee)?,&chain)?;
            write_new(output,&payment.encode())?;print_payment(&payment,params)?;
        }
        ["sign", input, output, destination, amount, max_fee, mode @ ..]
            if mode.is_empty() || mode == ["--ordinary-auth"] =>
        {
            let preference = authorization_preference(mode);
            let wallet = load()?;
            let mut payment = read_payment(input, params)?;
            print_payment(&payment, params)?;
            wallet.sign_payment_with_preference(
                &mut payment, &address(destination)?, Amount::parse_gen(amount)?,
                Amount::parse_gen(max_fee)?, params, preference,
            )?;
            write_new(output, &payment.encode())?;
            println!("signed txid={}", payment.transaction.txid());
        }
        ["verify",input] => {let payment=read_payment(input,params)?;payment.verify_signed(params)?;print_payment(&payment,params)?;}
        ["balance",owner] => {
            let owner=address(owner)?;let chain=load_chain_from_rpc(rpc_port,params).await?;
            let mut total=Amount::ZERO;for (_,entry) in chain.utxos().iter().filter(|(_,e)|e.output.recipient==owner.condition.recipient()) {
                total=total.checked_add(entry.output.value).ok_or("balance overflow")?;
            } println!("confirmed={} address={}",total,owner.encode());
        }
        ["broadcast",input] => {
            let payment=read_payment(input,params)?;let reviewed=payment.verify_signed(params)?;
            let chain=load_chain_from_rpc(rpc_port,params).await?;
            for (input,reference) in payment.transaction.inputs.iter().zip(&payment.references) {
                if !matches_reviewed_input(
                    &payment.transaction,
                    chain.utxos().get(input.previous_output.as_ref().ok_or("missing outpoint")?),
                    reference,
                ) {
                    return Err("stale or mismatched input".into());
                }
            }
            if chain.utxos().transaction_fee(&payment.transaction,chain.height()+1,params)?!=reviewed {return Err("fee mismatch".into());}
            let txid=payment.transaction.txid();
            let response=rpc_call(loopback(rpc_port),&format!("submittransaction {}",hex_encode(&payment.transaction.consensus_encode()))).await?;
            if response!=txid.to_string() {return Err("node returned unexpected txid".into());}
            println!("submitted_txid={txid} confirmation=pending");
        }
        _=>return Err("wallet [--mainnet] [--datadir DIR] suite <create SUITE|address|backup FILE|restore FILE|prepare OWNER DEST AMOUNT FEE FILE|sign INPUT OUTPUT DEST AMOUNT MAX_FEE [--ordinary-auth]|verify FILE|balance ADDRESS|broadcast FILE>".into()),
    }
    Ok(())
}

#[cfg(test)]
mod broadcast_tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        time::timeout,
    };

    #[test]
    fn classical_holdings_distinguish_state_d_restriction_from_maturity() {
        let mut params = NetworkParams::post_quantum_devnet();
        params.post_quantum_new_output_activation_height = Some(5);
        params.post_quantum_mandatory_spending_activation_height = Some(10);
        params.coinbase_maturity = 3;
        let owned = [(7, false), (2, true)].map(|(value, is_coinbase)| gensye_chain::OwnedUtxo {
            outpoint: gensye_chain::OutPoint {
                txid: Hash256::ZERO,
                output_index: u32::from(is_coinbase),
            },
            entry: gensye_chain::UtxoEntry {
                output: gensye_chain::TxOutput {
                    value: Amount::from_base_units(value),
                    recipient: vec![0; 20],
                },
                block_height: 8,
                is_coinbase,
            },
        });

        for (height, summary, statuses) in [
            (8, "confirmed=9 base units spendable=7 base units immature=2 base units", ["spendable", "immature"]),
            (9, "confirmed=9 base units spendable=0 base units immature=2 base units restricted_by_state_d=7 base units", ["restricted-by-state-d", "immature"]),
            (10, "confirmed=9 base units spendable=0 base units immature=0 base units restricted_by_state_d=9 base units", ["restricted-by-state-d", "restricted-by-state-d"]),
        ] {
            let mut output = Vec::new();
            write_classical_holdings(&mut output, &owned, height, &params, true).unwrap();
            let text = String::from_utf8(output).unwrap();
            let mut lines = text.lines();
            assert_eq!(lines.next().unwrap(), format!("height={height} {summary}"));
            for expected in statuses {
                assert!(lines.next().unwrap().ends_with(&format!("status={expected}")));
            }
            assert_eq!(lines.next(), None);
        }
    }

    #[tokio::test]
    async fn requires_the_reviewed_block_hash_before_submission() {
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0xff; 32]);
        let mut reviewed = Blockchain::new(params.clone());
        let mut replacement = Blockchain::new(params);
        reviewed
            .mine_to(gensye_chain::PublicKeyHash::from_bytes([1; 20]))
            .unwrap();
        replacement
            .mine_to(gensye_chain::PublicKeyHash::from_bytes([2; 20]))
            .unwrap();
        assert_eq!(reviewed.height(), replacement.height());
        assert_ne!(reviewed.tip().hash(), replacement.tip().hash());

        // The local stub only records whether this client reached submission.
        let transaction = reviewed.tip().transactions[0].clone();
        let txid = transaction.txid();
        for (tip, expected_submissions) in [(replacement.tip(), 0), (reviewed.tip(), 1)] {
            let height = tip.header.height;
            let best = tip.hash();
            let listener = TcpListener::bind(loopback(0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let submissions = Arc::new(AtomicUsize::new(0));
            let received = Arc::clone(&submissions);
            let server = tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut request = String::new();
                    stream.read_line(&mut request).await.unwrap();
                    let response = match request.trim_end() {
                        "getblockcount" => format!("OK {height}\n"),
                        "getbestblockhash" => format!("OK {best}\n"),
                        command if command.starts_with("submittransaction ") => {
                            received.fetch_add(1, Ordering::Relaxed);
                            format!("OK {txid}\n")
                        }
                        other => panic!("unexpected RPC request: {other}"),
                    };
                    stream.get_mut().write_all(response.as_bytes()).await.unwrap();
                }
            });

            let result = timeout(
                Duration::from_secs(5),
                broadcast_transaction(port, &transaction, &reviewed),
            )
            .await
            .expect("wallet broadcast preflight completed");
            server.abort();
            assert_eq!(submissions.load(Ordering::Relaxed), expected_submissions);
            if expected_submissions == 0 {
                assert!(result.unwrap_err().to_string().contains("chain tip moved"));
            } else {
                result.unwrap();
            }
        }
    }
}
