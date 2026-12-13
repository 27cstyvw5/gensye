//! Optional, explicit TLS 1.3 hybrid P2P tunnel. No native P2P wire changes.
//! Hybrid TLS with explicit, session-bound ML-DSA peer identities.
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer, Verifier},
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{Instant, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

pub const AUTH_ALPN: &[u8] = b"gensye/gjan/p2p/pq-auth-2";
pub const ALPN: &[u8] = b"gensye/gjan/p2p/aegis-1";
pub const MAX_CONNECTIONS: usize = 8;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(1800);
pub const SESSION_BYTES: u64 = 1024 * 1024 * 1024;
pub type TransportResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}

/// Converts a static error message into a boxed `dyn Error + Send + Sync`
/// suitable for `TransportResult`. Keeps error construction sites concise.
fn transport_error(message: &'static str) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(io::Error::new(io::ErrorKind::Other, message))
}

/// A single allowed group ensures failure on classical-only peers. There is
/// no downgrade to plaintext and no TLS 1.2 or 0-RTT/resumption traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportKex {
    X25519MlKem768,
    MlKem1024,
}
impl TransportKex {
    pub fn parse(name: &str) -> TransportResult<Self> {
        match name {
            "x25519-ml-kem-768" => Ok(Self::X25519MlKem768),
            "ml-kem-1024" => Ok(Self::MlKem1024),
            _ => Err(invalid("unknown transport KEM group").into()),
        }
    }
    pub fn provider(self) -> Arc<CryptoProvider> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![match self {
            Self::X25519MlKem768 => aws_lc_rs::kx_group::X25519MLKEM768,
            Self::MlKem1024 => aws_lc_rs::kx_group::MLKEM1024,
        }];
        Arc::new(provider)
    }
}
pub fn hybrid_provider() -> Arc<CryptoProvider> {
    TransportKex::X25519MlKem768.provider()
}
pub fn client_config(
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> TransportResult<Arc<ClientConfig>> {
    client_config_with_kex(roots, chain, key, TransportKex::X25519MlKem768)
}
pub fn client_config_with_kex(
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    kex: TransportKex,
) -> TransportResult<Arc<ClientConfig>> {
    let mut c = ClientConfig::builder_with_provider(kex.provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)?;
    c.alpn_protocols = vec![ALPN.to_vec()];
    c.enable_early_data = false;
    c.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(c))
}
pub fn server_config(
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> TransportResult<Arc<ServerConfig>> {
    server_config_with_kex(roots, chain, key, TransportKex::X25519MlKem768)
}
pub fn server_config_with_kex(
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    kex: TransportKex,
) -> TransportResult<Arc<ServerConfig>> {
    let provider = kex.provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()?;
    let mut c = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    c.alpn_protocols = vec![ALPN.to_vec()];
    c.max_early_data_size = 0;
    c.send_tls13_tickets = 0;
    Ok(Arc::new(c))
}
pub fn negotiated_secure(state: &rustls::CommonState) -> bool {
    state.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
        && matches!(state.alpn_protocol(), Some(p) if p == ALPN || p == AUTH_ALPN)
        && state.negotiated_key_exchange_group().is_some_and(|g| {
            g.name() == aws_lc_rs::kx_group::X25519MLKEM768.name()
                || g.name() == aws_lc_rs::kx_group::MLKEM1024.name()
        })
        && state.peer_certificates().is_some_and(|p| !p.is_empty())
}

/// Optional ML-DSA peer authentication configuration. When `Some`, the local
/// transport key signs nonces issued by the remote peer and the remote peer's
/// signatures over locally issued nonces are verified against `expected_peer`.
/// When `None`, the TLS session proceeds without ML-DSA peer authentication
/// (classical certificate authentication only). This preserves backward
/// compatibility and permissionless network participation.
pub struct PeerAuthConfig {
    pub our_key: TransportPeerKey,
    pub expected_peer: [u8; ml_dsa_65::PK_LEN],
}

/// Public secure listener, forwarding only after mutual TLS authentication.
/// Upstream must be the same host's P2P port, never the administrative RPC.
/// When `peer_auth` is `Some`, ML-DSA challenge-response authentication is
/// performed over the TLS session before any data is relayed; a peer that
/// cannot authenticate is disconnected. When `None`, TLS-only operation is
/// preserved for mixed-version interoperability.
pub async fn serve(
    bind: SocketAddr,
    upstream: SocketAddr,
    config: Arc<ServerConfig>,
    peer_auth: Option<PeerAuthConfig>,
) -> TransportResult<()> {
    if !upstream.ip().is_loopback() || upstream.port() != crate::params::MAINNET_P2P_PORT {
        return Err(invalid("TLS upstream must be loopback JANUS P2P port 8336").into());
    }
    let peer_auth = peer_auth.map(Arc::new);
    let mut config = (*config).clone();
    config.alpn_protocols = vec![if peer_auth.is_some() { AUTH_ALPN } else { ALPN }.to_vec()];
    let config = Arc::new(config);
    let listener = TcpListener::bind(bind).await?;
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let acceptor = TlsAcceptor::from(config);
    let mut next_accept = Instant::now();
    loop {
        let (socket, _) = listener.accept().await?;
        // Global admission bound, including invalid handshakes. No per-peer
        // state map can grow under a spoofed-source/address churn attack.
        let now = Instant::now();
        if now < next_accept {
            continue;
        }
        next_accept = now + Duration::from_millis(100);
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let peer_auth = peer_auth.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result: TransportResult<()> = async {
                socket.set_nodelay(true)?;
                let tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket)).await??;
                if !negotiated_secure(tls.get_ref().1) {
                    return Err(invalid("secure negotiation failed").into());
                }
                let mut tls: TlsStream<TcpStream> = tls.into();
                if let Some(auth) = peer_auth {
                    timeout(
                        HANDSHAKE_TIMEOUT,
                        authenticate_peer(&mut tls, &auth.our_key, &auth.expected_peer),
                    )
                    .await??;
                }
                let plain = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(upstream)).await??;
                relay(tls, plain).await
            }
            .await;
            if let Err(e) = result {
                eprintln!("TLS peer closed: {e}");
            }
        });
    }
}
/// Local plaintext bridge for an explicitly selected secure remote. The local
/// bind must be loopback; a failed authenticated connection is never retried in
/// plaintext. Native JANUS negotiation still checks network/profile/genesis.
/// When `peer_auth` is `Some`, ML-DSA challenge-response authentication is
/// performed over the TLS session before any data is relayed; a peer that
/// cannot authenticate is disconnected. When `None`, TLS-only operation is
/// preserved for mixed-version interoperability.
pub async fn connect(
    bind: SocketAddr,
    remote: SocketAddr,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    peer_auth: Option<PeerAuthConfig>,
) -> TransportResult<()> {
    if !bind.ip().is_loopback() {
        return Err(invalid("TLS client bridge must bind loopback").into());
    }
    let peer_auth = peer_auth.map(Arc::new);
    let mut config = (*config).clone();
    config.alpn_protocols = vec![if peer_auth.is_some() { AUTH_ALPN } else { ALPN }.to_vec()];
    let config = Arc::new(config);
    let listener = TcpListener::bind(bind).await?;
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let connector = TlsConnector::from(config);
    loop {
        let (plain, _) = listener.accept().await?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let connector = connector.clone();
        let name = name.clone();
        let peer_auth = peer_auth.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result: TransportResult<()> = async {
                let remote = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(remote)).await??;
                remote.set_nodelay(true)?;
                let tls = timeout(HANDSHAKE_TIMEOUT, connector.connect(name, remote)).await??;
                if !negotiated_secure(tls.get_ref().1) {
                    return Err(invalid("secure negotiation failed").into());
                }
                let mut tls: TlsStream<TcpStream> = tls.into();
                if let Some(auth) = peer_auth {
                    timeout(
                        HANDSHAKE_TIMEOUT,
                        authenticate_peer(&mut tls, &auth.our_key, &auth.expected_peer),
                    )
                    .await??;
                }
                relay(tls, plain).await
            }
            .await;
            if let Err(e) = result {
                eprintln!("TLS connection closed: {e}");
            }
        });
    }
}

/// One bounded allocation per direction. KeyUpdate follows RFC 8446 every
/// 64 MiB/10 minutes; session lifetime and byte caps force a fresh KEM handshake.
pub async fn relay(mut tls: TlsStream<TcpStream>, mut plain: TcpStream) -> TransportResult<()> {
    if !negotiated_secure(tls.get_ref().1) {
        return Err(invalid("unverified TLS session").into());
    }
    let start = Instant::now();
    let mut rekey_at = start + Duration::from_secs(600);
    let mut bytes = 0u64;
    let mut rekey_bytes = 64 * 1024 * 1024u64;
    let mut a = [0; 8192];
    let mut b = [0; 8192];
    loop {
        if start.elapsed() >= SESSION_TIMEOUT || bytes >= SESSION_BYTES {
            break;
        }
        if Instant::now() >= rekey_at || bytes >= rekey_bytes {
            match &mut tls {
                TlsStream::Client(s) => s.get_mut().1.refresh_traffic_keys()?,
                TlsStream::Server(s) => s.get_mut().1.refresh_traffic_keys()?,
            };
            rekey_at = Instant::now() + Duration::from_secs(600);
            rekey_bytes = bytes + 64 * 1024 * 1024;
        }
        let deadline = IDLE_TIMEOUT.min(SESSION_TIMEOUT.saturating_sub(start.elapsed()));
        let remaining = (SESSION_BYTES - bytes).min(a.len() as u64) as usize;
        let (from_plain,n) = timeout(deadline,async {
            tokio::select! { n = plain.read(&mut a[..remaining]) => n.map(|n| (true,n)), n = tls.read(&mut b[..remaining]) => n.map(|n| (false,n)) }
        }).await??;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        let write_deadline = HANDSHAKE_TIMEOUT.min(SESSION_TIMEOUT.saturating_sub(start.elapsed()));
        if from_plain {
            timeout(write_deadline, tls.write_all(&a[..n])).await??;
        } else {
            timeout(write_deadline, plain.write_all(&b[..n])).await??;
        }
    }
    let _ = timeout(Duration::from_secs(1), tls.shutdown()).await;
    let _ = plain.shutdown().await;
    Ok(())
}

/// Domain for ML-DSA peer-authentication challenge signatures. Keeps transport
/// authentication signatures distinct from transaction and release signatures.
pub const PEER_AUTH_DOMAIN: &[u8] = b"GENSYE-PQ-PEER-AUTH-V2";
pub const PEER_AUTH_CONTEXT: &[u8] = b"GENSYE-PQ-PEER-AUTH-V2";
pub const PEER_AUTH_NONCE_LEN: usize = 32;
/// Max peer-auth message frame size (public key, nonce or signature).
pub const PEER_AUTH_FRAME_MAX: usize = 1 + 2 + ml_dsa_65::SIG_LEN;

/// An ML-DSA-65 identity used solely to authenticate a PQ transport peer.
/// Transport keys are separate from financial ownership keys and from release
/// keys; compromising one does not compromise the others.
#[derive(Clone)]
pub struct TransportPeerKey {
    signing_key: ml_dsa_65::PrivateKey,
    public_key: [u8; ml_dsa_65::PK_LEN],
}

impl TransportPeerKey {
    pub fn save_new(&self, path: &std::path::Path, password: &[u8]) -> TransportResult<()> {
        if password.len() < 12 {
            return Err(invalid("transport passphrase must contain at least 12 bytes").into());
        }
        let mut scoped = zeroize::Zeroizing::new(b"GENSYE-TRANSPORT-KEY-V2\0".to_vec());
        scoped.extend_from_slice(password);
        let encrypted =
            crate::aegis_crypto::AegisSigningKey::from_ml_provider(self.signing_key.clone())
                .encrypt(&scoped)?;
        let mut file = crate::platform_fs::create_new_private(path)?;
        std::io::Write::write_all(&mut file, b"GTKEY002")?;
        std::io::Write::write_all(&mut file, &encrypted)?;
        file.sync_all()?;
        Ok(())
    }
    pub fn load(path: &std::path::Path, password: &[u8]) -> TransportResult<Self> {
        let file = std::fs::File::open(path)?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, 8201), &mut bytes)?;
        if bytes.len() > 8200 || bytes.get(..8) != Some(b"GTKEY002") {
            return Err(
                invalid("invalid transport key envelope; use a separate transport key").into(),
            );
        }
        let mut scoped = zeroize::Zeroizing::new(b"GENSYE-TRANSPORT-KEY-V2\0".to_vec());
        scoped.extend_from_slice(password);
        let signing_key = crate::aegis_crypto::AegisSigningKey::decrypt(&bytes[8..], &scoped)?
            .into_ml_provider()?;
        let public_key = signing_key.get_public_key().into_bytes();
        Ok(Self {
            signing_key,
            public_key,
        })
    }
    pub fn generate() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (public_key, signing_key) =
            ml_dsa_65::try_keygen().map_err(|_| transport_error("peer keygen entropy failed"))?;
        Ok(Self {
            signing_key,
            public_key: public_key.into_bytes(),
        })
    }

    pub fn public_key_bytes(&self) -> [u8; ml_dsa_65::PK_LEN] {
        self.public_key
    }

    pub fn sign_challenge(
        &self,
        transcript: &[u8],
    ) -> Result<[u8; ml_dsa_65::SIG_LEN], Box<dyn std::error::Error + Send + Sync>> {
        let mut message = PEER_AUTH_DOMAIN.to_vec();
        message.extend_from_slice(transcript);
        self.signing_key
            .try_sign(&message, PEER_AUTH_CONTEXT)
            .map_err(|_| transport_error("ML-DSA peer auth signing failed"))
    }

    pub fn verify_challenge(
        public_key: &[u8; ml_dsa_65::PK_LEN],
        transcript: &[u8],
        signature: &[u8; ml_dsa_65::SIG_LEN],
    ) -> bool {
        let mut message = PEER_AUTH_DOMAIN.to_vec();
        message.extend_from_slice(transcript);
        let key = match ml_dsa_65::PublicKey::try_from_bytes(*public_key) {
            Ok(key) => key,
            Err(_) => return false,
        };
        key.verify(&message, signature, PEER_AUTH_CONTEXT)
    }
}

/// Length-prefixed peer-auth message frame.
async fn write_frame<T: tokio::io::AsyncWriteExt + Unpin>(
    stream: &mut T,
    payload: &[u8],
) -> TransportResult<()> {
    if payload.len() > u16::MAX as usize {
        return Err(invalid("peer-auth frame too large").into());
    }
    let mut header = [0u8; 2];
    header[0..2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    stream.write_all(&header).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame<T: tokio::io::AsyncReadExt + Unpin>(
    stream: &mut T,
) -> TransportResult<Vec<u8>> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let len = u16::from_le_bytes(header) as usize;
    if len > PEER_AUTH_FRAME_MAX {
        return Err(invalid("peer-auth frame exceeds maximum").into());
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Mutual ML-DSA peer authentication over an established TLS session.
/// Each side proves possession of its transport key by signing a fresh nonce
/// issued by the other side. No certificates, founder approval or central
/// registration are involved; peer public keys are exchanged directly.
pub async fn authenticate_peer(
    tls: &mut TlsStream<TcpStream>,
    our_key: &TransportPeerKey,
    expected_peer_public_key: &[u8; ml_dsa_65::PK_LEN],
) -> TransportResult<()> {
    if tls.get_ref().1.alpn_protocol() != Some(AUTH_ALPN) {
        return Err(invalid("PQ authentication ALPN required").into());
    }
    // The TLS exporter is bound to this handshake and its transcript. Opposite
    // roles sign distinct messages, even if both operators use the same key.
    let (binding, is_server) = match tls {
        TlsStream::Client(s) => (
            s.get_ref()
                .1
                .export_keying_material([0u8; 32], PEER_AUTH_DOMAIN, Some(b"GJAN"))?,
            false,
        ),
        TlsStream::Server(s) => (
            s.get_ref()
                .1
                .export_keying_material([0u8; 32], PEER_AUTH_DOMAIN, Some(b"GJAN"))?,
            true,
        ),
    };
    write_frame(tls, &our_key.public_key_bytes()).await?;
    let peer = read_frame(tls).await?;
    if peer.as_slice() != expected_peer_public_key.as_slice() {
        return Err(invalid("peer public key mismatch").into());
    }
    let mut nonce = [0u8; PEER_AUTH_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| transport_error("peer auth entropy failed"))?;
    write_frame(tls, &nonce).await?;
    let other_nonce = read_frame(tls).await?;
    if other_nonce.len() != PEER_AUTH_NONCE_LEN {
        return Err(invalid("peer auth nonce length mismatch").into());
    }
    let our_public = our_key.public_key_bytes();
    let (client_key, server_key, client_nonce, server_nonce) = if is_server {
        (
            peer.as_slice(),
            our_public.as_slice(),
            other_nonce.as_slice(),
            nonce.as_slice(),
        )
    } else {
        (
            our_public.as_slice(),
            peer.as_slice(),
            nonce.as_slice(),
            other_nonce.as_slice(),
        )
    };
    let transcript = |server: bool| {
        let mut message = binding.to_vec();
        message.push(u8::from(server));
        message.extend_from_slice(client_key);
        message.extend_from_slice(server_key);
        message.extend_from_slice(client_nonce);
        message.extend_from_slice(server_nonce);
        message
    };
    write_frame(tls, &our_key.sign_challenge(&transcript(is_server))?).await?;
    let signature = read_frame(tls).await?;
    let signature = signature
        .try_into()
        .map_err(|_| invalid("peer auth signature length"))?;
    if !TransportPeerKey::verify_challenge(
        expected_peer_public_key,
        &transcript(!is_server),
        &signature,
    ) {
        return Err(invalid("ML-DSA peer authentication failed").into());
    }
    Ok(())
}
