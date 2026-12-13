//! Separate optional bridge; never starts/stops a node or opens a wallet.
use gensye_chain::aegis_transport as transport;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use zeroize::Zeroizing;
fn bounded(path: &str, max: u64) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        return Err("DER file too large".into());
    }
    Ok(b)
}
fn transport_passphrase(
    prompt: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(path) = std::env::var_os("GENSYE_TRANSPORT_PASSPHRASE_FILE") {
        let path = path.to_str().ok_or("credential path encoding")?;
        let mut password = Zeroizing::new(String::from_utf8(bounded(path, 4096)?)?);
        while password.ends_with(['\r', '\n']) {
            password.pop();
        }
        return Ok(password);
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.as_slice() == ["--version"] {
        println!(
            "{}",
            gensye_chain::release::version_line("gensye-pq-tunnel")
        );
        return Ok(());
    }
    if args.as_slice() == ["release-info"] {
        print!(
            "{}",
            gensye_chain::release::mainnet_release_info_json("gensye-pq-tunnel")
        );
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("keygen") {
        let [_, secret, public] = args.as_slice() else {
            return Err("keygen ENCRYPTED-KEY PUBLIC-KEY".into());
        };
        let password = transport_passphrase("New transport passphrase: ")?;
        let key = transport::TransportPeerKey::generate()?;
        key.save_new(std::path::Path::new(secret), password.as_bytes())?;
        let mut output =
            gensye_chain::platform_fs::create_new_private(std::path::Path::new(public))?;
        std::io::Write::write_all(&mut output, &key.public_key_bytes())?;
        output.sync_all()?;
        println!(
            "created independent ML-DSA transport key; exchange the public file over an authenticated channel"
        );
        return Ok(());
    }
    let kex = if let Some(position) = args.iter().position(|a| a == "--kem") {
        let value = args
            .get(position + 1)
            .ok_or("--kem requires a group")?
            .clone();
        args.drain(position..=position + 1);
        transport::TransportKex::parse(&value)?
    } else {
        transport::TransportKex::X25519MlKem768
    };
    let peer_auth = if args
        .first()
        .is_some_and(|m| m == "serve-auth" || m == "connect-auth")
    {
        let expected_length = if args[0] == "serve-auth" { 8 } else { 9 };
        if args.len() != expected_length {
            return Err("invalid authenticated transport arguments; use --help".into());
        }
        let expected = args.pop().ok_or("missing expected peer public-key file")?;
        let secret = args.pop().ok_or("missing encrypted transport key")?;
        args[0] = args[0].trim_end_matches("-auth").to_owned();
        let password = transport_passphrase("Transport passphrase: ")?;
        let our_key =
            transport::TransportPeerKey::load(std::path::Path::new(&secret), password.as_bytes())?;
        let expected_peer = bounded(&expected, 1952)?
            .try_into()
            .map_err(|_| "expected raw ML-DSA-65 public key")?;
        Some(transport::PeerAuthConfig {
            our_key,
            expected_peer,
        })
    } else {
        None
    };
    if args.iter().any(|a| a == "--help") || args.is_empty() {
        println!(
            "gensye-pq-tunnel keygen ENCRYPTED-KEY PUBLIC-KEY\ngensye-pq-tunnel serve-auth BIND LOOPBACK_P2P CERT.der KEY.pk8 CA.der ENCRYPTED-KEY EXPECTED-PEER-PUBLIC\ngensye-pq-tunnel connect-auth LOOPBACK_BIND REMOTE DNS_NAME CERT.der KEY.pk8 CA.der ENCRYPTED-KEY EXPECTED-PEER-PUBLIC\ngensye-pq-tunnel serve BIND LOOPBACK_P2P CERT.der KEY.pk8 CA.der\ngensye-pq-tunnel connect LOOPBACK_BIND REMOTE DNS_NAME CERT.der KEY.pk8 CA.der\nTLS1.3; default X25519MLKEM768; --kem ml-kem-1024 explicitly selects pure MLKEM1024; mutual transport certificates; no plaintext fallback.\nUse separate transport keys; never ownership keys. No anonymity guarantee."
        );
        return Ok(());
    }
    let (mode, bind, remote, name, cert, key, ca) = match args.as_slice() {
        [m, b, r, c, k, a] if m == "serve" => (m, b, r, None, c, k, a),
        [m, b, r, n, c, k, a] if m == "connect" => (m, b, r, Some(n), c, k, a),
        _ => return Err("invalid arguments; use --help".into()),
    };
    let cert = CertificateDer::from(bounded(cert, 64 * 1024)?);
    let secret = Zeroizing::new(bounded(key, 32 * 1024)?);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(secret.to_vec()));
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(bounded(ca, 64 * 1024)?))?;
    eprintln!(
        "transport: TLS1.3 group={kex:?}; ML-DSA peer authentication={}",
        peer_auth.is_some()
    );
    if mode == "serve" {
        transport::serve(
            bind.parse()?,
            remote.parse()?,
            transport::server_config_with_kex(roots, vec![cert], key, kex)?,
            peer_auth,
        )
        .await
    } else {
        transport::connect(
            bind.parse()?,
            remote.parse()?,
            ServerName::try_from(name.unwrap().to_string())?,
            transport::client_config_with_kex(roots, vec![cert], key, kex)?,
            peer_auth,
        )
        .await
    }
}
