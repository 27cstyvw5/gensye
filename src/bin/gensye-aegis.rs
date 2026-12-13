//! Explicit-path offline release tooling. It never loads an ownership wallet.
use gensye_chain::{
    aegis_crypto::{
        AegisPublicKey, AegisSignature, AegisSigningKey, MAX_MESSAGE_BYTES, SignatureSuite,
        SigningPurpose, read_bounded, write_new_private,
    },
    aegis_release::{ReleaseManifest, ReleaseTrust, verify_release},
};
use std::{path::Path, process::ExitCode};
use zeroize::Zeroizing;

const HELP: &str = "gensye-aegis offline release authentication (no default keys)\n\nkeygen SUITE ENCRYPTED-KEY PUBLIC-KEY\npublic ENCRYPTED-KEY PUBLIC-KEY\nmanifest ROOT VERSION PLATFORM SEQUENCE COMMIT TREE OUTPUT FILE...\nsign ENCRYPTED-KEY MANIFEST SIGNATURE\nverify ROOT MANIFEST MIN-SEQUENCE PLATFORM ML-PUBLIC ML-SIGNATURE [SLH-PUBLIC SLH-SIGNATURE]\n\nSUITE: ml-dsa-65 or slh-dsa-sha2-128s\nKey generation requires explicit operator invocation; use keys separate from ownership.\nVerification trusts only supplied public keys and minimum sequence; provision these independently.\n";

fn password(confirm: bool) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let pass = Zeroizing::new(rpassword::prompt_password("Release key passphrase: ")?);
    if confirm && pass.len() < 12 {
        return Err("use a passphrase of at least 12 bytes".into());
    }
    if confirm {
        let again = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
        if *pass != *again {
            return Err("passphrases differ".into());
        }
    }
    Ok(pass)
}
fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args == ["--version"] {
        println!("{}", gensye_chain::release::version_line("gensye-aegis"));
        return Ok(());
    }
    if args == ["release-info"] {
        print!(
            "{}",
            gensye_chain::release::mainnet_release_info_json("gensye-aegis")
        );
        return Ok(());
    }
    match args.first().map(String::as_str) {
        None | Some("--help" | "help") => print!("{HELP}"),
        Some("keygen") if args.len() == 4 => {
            // Both paths must be new before expensive generation. create_new
            // remains authoritative if another process races this preflight.
            if Path::new(&args[2]).exists() || Path::new(&args[3]).exists() {
                return Err("output path already exists".into());
            }
            let suite = SignatureSuite::parse(&args[1])?;
            let pass = password(true)?;
            let key = AegisSigningKey::generate(suite)?;
            key.save_new(Path::new(&args[2]), pass.as_bytes())?;
            write_new_private(Path::new(&args[3]), &key.public_key().encode())?;
            println!(
                "Created separate encrypted release key and public key; retain encrypted backups offline."
            );
        }
        Some("public") if args.len() == 3 => {
            let pass = password(false)?;
            let key = AegisSigningKey::load(Path::new(&args[1]), pass.as_bytes())?;
            write_new_private(Path::new(&args[2]), &key.public_key().encode())?;
        }
        Some("manifest") if args.len() >= 9 => {
            let mut manifest = ReleaseManifest {
                sequence: args[4].parse()?,
                version: args[2].clone(),
                platform: args[3].clone(),
                source_commit: args[5].clone(),
                source_tree: args[6].clone(),
                artifacts: Vec::new(),
            };
            for path in &args[8..] {
                manifest.artifacts.push(ReleaseManifest::inspect_artifact(
                    Path::new(&args[1]),
                    path,
                )?);
            }
            manifest.artifacts.sort_by(|a, b| a.path.cmp(&b.path));
            write_new_private(Path::new(&args[7]), &manifest.encode()?)?;
        }
        Some("sign") if args.len() == 4 => {
            let manifest = read_bounded(Path::new(&args[2]), MAX_MESSAGE_BYTES)?;
            ReleaseManifest::decode(&manifest)?;
            let pass = password(false)?;
            let key = AegisSigningKey::load(Path::new(&args[1]), pass.as_bytes())?;
            write_new_private(
                Path::new(&args[3]),
                &key.sign(SigningPurpose::Release, &manifest)?.encode(),
            )?;
        }
        Some("verify") if args.len() == 7 || args.len() == 9 => {
            let bytes = read_bounded(Path::new(&args[2]), MAX_MESSAGE_BYTES)?;
            let ml = AegisPublicKey::decode(&read_bounded(Path::new(&args[5]), 4096)?)?;
            let mut signatures = vec![AegisSignature::decode(&read_bounded(
                Path::new(&args[6]),
                16384,
            )?)?];
            let slh = if args.len() == 9 {
                signatures.push(AegisSignature::decode(&read_bounded(
                    Path::new(&args[8]),
                    16384,
                )?)?);
                Some(AegisPublicKey::decode(&read_bounded(
                    Path::new(&args[7]),
                    4096,
                )?)?)
            } else {
                None
            };
            let trust = ReleaseTrust {
                ml_dsa_key: &ml,
                slh_dsa_key: slh.as_ref(),
                minimum_sequence: args[3].parse()?,
                expected_platform: &args[4],
                revoked_key_ids: &[],
            };
            let manifest = verify_release(&bytes, &signatures, &trust)?;
            manifest.verify_artifacts(Path::new(&args[1]))?;
            println!(
                "Verified release sequence {} version {} platform {} and {} artifact hashes. Persist the accepted sequence in independently protected local policy.",
                manifest.sequence,
                manifest.version,
                manifest.platform,
                manifest.artifacts.len()
            );
        }
        _ => return Err(format!("invalid arguments\n{HELP}").into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
