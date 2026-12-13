//! Offline release signing and verification. No financial wallet access.
use gensye_chain::{
    aegis_crypto::{
        AegisPublicKey, AegisSignature, AegisSigningKey, SignatureSuite, SigningPurpose,
    },
    aegis_release::{ReleaseManifest, ReleaseTrust, verify_release},
    platform_fs::create_new_private,
};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn read(path: &str, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err("file exceeds size bound".into());
    }
    Ok(bytes)
}
fn write(path: &str, bytes: &[u8]) -> Result<()> {
    let mut f = create_new_private(Path::new(path))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let a: Vec<_> = args.iter().map(String::as_str).collect();
    if a.as_slice() == ["--version"] {
        println!(
            "{}",
            gensye_chain::release::version_line("gensye-release-auth")
        );
        return Ok(());
    }
    if a.as_slice() == ["release-info"] {
        print!(
            "{}",
            gensye_chain::release::mainnet_release_info_json("gensye-release-auth")
        );
        return Ok(());
    }
    match a.as_slice() {
        ["keygen", suite, secret, public] => {
            let password = Zeroizing::new(rpassword::prompt_password(
                "New independent release-key passphrase: ",
            )?);
            let key = AegisSigningKey::generate(SignatureSuite::parse(suite)?)?;
            key.save_new(Path::new(secret), password.as_bytes())?;
            write(public, &key.public_key().encode())?;
            println!(
                "created separate release key; distribute the public key through independently authenticated channels"
            );
        }
        ["sign", manifest, secret, signature] => {
            let bytes = read(manifest, 1024 * 1024)?;
            let parsed = ReleaseManifest::decode(&bytes)?;
            println!(
                "signing version={} sequence={} platform={} source_commit={} source_tree={}",
                parsed.version,
                parsed.sequence,
                parsed.platform,
                parsed.source_commit,
                parsed.source_tree
            );
            let password = Zeroizing::new(rpassword::prompt_password("Release-key passphrase: ")?);
            let key = AegisSigningKey::load(Path::new(secret), password.as_bytes())?;
            write(
                signature,
                &key.sign(SigningPurpose::Release, &bytes)?.encode(),
            )?;
        }
        ["verify-detached", manifest, public, signature] => {
            let bytes = read(manifest, 1024 * 1024)?;
            ReleaseManifest::decode(&bytes)?;
            AegisPublicKey::decode(&read(public, 4096)?)?.verify(
                SigningPurpose::Release,
                &bytes,
                &AegisSignature::decode(&read(signature, 16384)?)?,
            )?;
            println!("signature valid; artifact and rollback policy require the verify command");
        }
        [
            "verify",
            manifest,
            root,
            platform,
            minimum,
            revoked,
            ml_public,
            ml_signature,
            rest @ ..,
        ] if rest.len() == 0 || rest.len() == 2 => {
            let bytes = read(manifest, 1024 * 1024)?;
            let ml = AegisPublicKey::decode(&read(ml_public, 4096)?)?;
            let slh = if rest.is_empty() {
                None
            } else {
                Some(AegisPublicKey::decode(&read(rest[0], 4096)?)?)
            };
            let mut signatures = vec![AegisSignature::decode(&read(ml_signature, 16384)?)?];
            if !rest.is_empty() {
                signatures.push(AegisSignature::decode(&read(rest[1], 16384)?)?);
            }
            let revoked = String::from_utf8(read(revoked, 65536)?)?
                .lines()
                .map(|line| -> Result<[u8; 32]> {
                    Ok(gensye_chain::rpc::hex_decode(line)?
                        .try_into()
                        .map_err(|_| "revocation key ID must be 32 bytes")?)
                })
                .collect::<Result<Vec<_>>>()?;
            let trust = ReleaseTrust {
                ml_dsa_key: &ml,
                slh_dsa_key: slh.as_ref(),
                minimum_sequence: minimum.parse()?,
                expected_platform: platform,
                revoked_key_ids: &revoked,
            };
            let manifest = verify_release(&bytes, &signatures, &trust)?;
            manifest.verify_artifacts(Path::new(root))?;
            println!(
                "VERIFY OK version={} sequence={} source_commit={} artifacts={}",
                manifest.version,
                manifest.sequence,
                manifest.source_commit,
                manifest.artifacts.len()
            );
        }
        [] | ["--help"] => println!(
            "gensye-release-auth keygen <ml-dsa-65|slh-dsa-sha2-128s> ENCRYPTED-KEY PUBLIC-KEY\ngensye-release-auth sign MANIFEST ENCRYPTED-KEY SIGNATURE\ngensye-release-auth verify-detached MANIFEST TRUSTED-PUBLIC-KEY SIGNATURE\ngensye-release-auth verify MANIFEST ARTIFACT-ROOT PLATFORM MINIMUM-SEQUENCE TRUSTED-REVOCATIONS ML-PUBLIC ML-SIGNATURE [SLH-PUBLIC SLH-SIGNATURE]\nRevocations are newline-separated key IDs; an empty trusted file means none. Configure both keys to require AND signatures. Rotation requires independently distributing the replacement public keys and sequence floor."
        ),
        _ => {
            return Err(
                "invalid release-authentication command or argument count; use --help".into(),
            );
        }
    }
    Ok(())
}
fn main() {
    let result = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .expect("release worker")
        .join();
    if !matches!(result, Ok(Ok(()))) {
        if let Ok(Err(error)) = result {
            eprintln!("error: {error}");
        }
        std::process::exit(1);
    }
}
