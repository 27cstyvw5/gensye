//! Offline software release authentication, independent of consensus authority.
use crate::aegis_crypto::{
    AegisCryptoError, AegisPublicKey, AegisSignature, MAX_MESSAGE_BYTES, SignatureSuite,
    SigningPurpose,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, io::Read, path::Path};

const HEADER: &str = "GENSYE-AEGIS-RELEASE-V1";
pub const MAX_ARTIFACTS: usize = 256;
pub const GENESIS: &str = "000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a";
pub const NETWORK: &str = "gensye-mainnet-janus-ii-v1";
pub fn consensus_profile() -> String {
    crate::NetworkParams::mainnet_candidate().post_quantum_consensus_profile().expect("mainnet profile").to_hex()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseArtifact {
    pub path: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseManifest {
    /// Strictly increasing distribution sequence; independent of semver sorting.
    pub sequence: u64,
    pub version: String,
    pub platform: String,
    pub source_commit: String,
    /// Git tree ID, not a dirty-worktree flag.
    pub source_tree: String,
    pub artifacts: Vec<ReleaseArtifact>,
}

fn fail(message: &str) -> AegisCryptoError {
    AegisCryptoError(message.into())
}
fn token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}
fn git_id(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_path(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 240
        && text.split('/').all(|part| {
            let stem = part.split('.').next().unwrap_or("").to_ascii_lowercase();
            let reserved = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
                || (stem.len() == 4
                    && (stem.starts_with("com") || stem.starts_with("lpt"))
                    && matches!(stem.as_bytes()[3], b'1'..=b'9'));
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.ends_with('.')
                && !reserved
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        })
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex32(text: &str) -> Result<[u8; 32], AegisCryptoError> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(fail("noncanonical digest"));
    }
    let mut hash = [0; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| fail("digest"))?;
    }
    Ok(hash)
}

impl ReleaseManifest {
    pub fn validate(&self) -> Result<(), AegisCryptoError> {
        if self.sequence == 0
            || !token(&self.version)
            || !token(&self.platform)
            || !git_id(&self.source_commit)
            || !git_id(&self.source_tree)
            || self.artifacts.is_empty()
            || self.artifacts.len() > MAX_ARTIFACTS
        {
            return Err(fail("invalid release manifest identity or artifact count"));
        }
        let mut previous: Option<&str> = None;
        let mut insensitive = BTreeSet::new();
        for artifact in &self.artifacts {
            if !valid_path(&artifact.path)
                || previous.is_some_and(|p| p >= artifact.path.as_str())
                || !insensitive.insert(artifact.path.to_ascii_lowercase())
            {
                return Err(fail(
                    "artifact paths must be unique, portable, relative and sorted",
                ));
            }
            previous = Some(&artifact.path);
        }
        Ok(())
    }
    /// LF-only, exact order, exact lower-case hashes, no optional fields.
    pub fn encode(&self) -> Result<Vec<u8>, AegisCryptoError> {
        self.validate()?;
        let profile = consensus_profile();
        let mut out = format!(
            "{HEADER}\nnetwork={NETWORK}\ngenesis={GENESIS}\nconsensus_profile={profile}\nsequence={}\nversion={}\nplatform={}\nsource_commit={}\nsource_tree={}\n",
            self.sequence, self.version, self.platform, self.source_commit, self.source_tree
        );
        for artifact in &self.artifacts {
            out.push_str(&format!(
                "artifact={}\t{}\t{}\n",
                artifact.path,
                artifact.size,
                hex(&artifact.sha256)
            ));
        }
        if out.len() > MAX_MESSAGE_BYTES {
            return Err(fail("manifest too large"));
        }
        Ok(out.into_bytes())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, AegisCryptoError> {
        if bytes.len() > MAX_MESSAGE_BYTES || !bytes.ends_with(b"\n") {
            return Err(fail("manifest bound or final newline"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| fail("manifest UTF-8"))?;
        let lines: Vec<_> = text.lines().collect();
        if lines.len() < 10
            || lines.len() > 9 + MAX_ARTIFACTS
            || lines[0] != HEADER
            || lines[1] != format!("network={NETWORK}")
            || lines[2] != format!("genesis={GENESIS}")
            || lines[3] != format!("consensus_profile={}", consensus_profile())
        {
            return Err(fail("manifest version/network/genesis mismatch"));
        }
        fn field(line: &str, prefix: &str) -> Result<String, AegisCryptoError> {
            Ok(line
                .strip_prefix(prefix)
                .ok_or_else(|| fail("manifest field order"))?
                .to_owned())
        }
        let mut manifest = Self {
            sequence: field(lines[4], "sequence=")?
                .parse()
                .map_err(|_| fail("release sequence"))?,
            version: field(lines[5], "version=")?,
            platform: field(lines[6], "platform=")?,
            source_commit: field(lines[7], "source_commit=")?,
            source_tree: field(lines[8], "source_tree=")?,
            artifacts: Vec::new(),
        };
        for line in &lines[9..] {
            let line = line
                .strip_prefix("artifact=")
                .ok_or_else(|| fail("artifact field"))?;
            let parts: Vec<_> = line.split('\t').collect();
            if parts.len() != 3 {
                return Err(fail("artifact fields"));
            }
            manifest.artifacts.push(ReleaseArtifact {
                path: parts[0].into(),
                size: parts[1].parse().map_err(|_| fail("artifact size"))?,
                sha256: unhex32(parts[2])?,
            });
        }
        if manifest.encode()? != bytes {
            return Err(fail("noncanonical manifest"));
        }
        Ok(manifest)
    }
    pub fn inspect_artifact(
        root: &Path,
        relative_path: &str,
    ) -> Result<ReleaseArtifact, AegisCryptoError> {
        if !valid_path(relative_path) {
            return Err(fail("invalid artifact path"));
        }
        let root = root.canonicalize()?;
        let target = root.join(relative_path).canonicalize()?;
        if !target.starts_with(&root) || !fs::metadata(&target)?.is_file() {
            return Err(fail("artifact escapes release root or is not a file"));
        }
        let mut file = fs::File::open(target)?;
        let size = file.metadata()?.len();
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        let mut counted = 0u64;
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            counted = counted
                .checked_add(read as u64)
                .ok_or_else(|| fail("artifact size overflow"))?;
            hash.update(&buffer[..read]);
        }
        if size != counted {
            return Err(fail("artifact changed while hashing"));
        }
        Ok(ReleaseArtifact {
            path: relative_path.into(),
            size,
            sha256: hash.finalize().into(),
        })
    }
    /// Verifies only listed files. Callers must never execute unlisted files.
    pub fn verify_artifacts(&self, root: &Path) -> Result<(), AegisCryptoError> {
        self.validate()?;
        for artifact in &self.artifacts {
            if Self::inspect_artifact(root, &artifact.path)? != *artifact {
                return Err(fail("release artifact size/hash mismatch"));
            }
        }
        Ok(())
    }
}

/// Explicit locally provisioned release trust. Revocation and sequence floor
/// are supplied from independently trusted operator state, never the download.
pub struct ReleaseTrust<'a> {
    pub ml_dsa_key: &'a AegisPublicKey,
    pub slh_dsa_key: Option<&'a AegisPublicKey>,
    pub minimum_sequence: u64,
    pub expected_platform: &'a str,
    pub revoked_key_ids: &'a [[u8; 32]],
}

pub fn verify_release(
    manifest_bytes: &[u8],
    signatures: &[AegisSignature],
    trust: &ReleaseTrust<'_>,
) -> Result<ReleaseManifest, AegisCryptoError> {
    let manifest = ReleaseManifest::decode(manifest_bytes)?;
    if manifest.sequence < trust.minimum_sequence
        || manifest.platform != trust.expected_platform
        || trust.ml_dsa_key.suite != SignatureSuite::MlDsa65
        || trust
            .slh_dsa_key
            .is_some_and(|key| key.suite != SignatureSuite::SlhDsaSha2_128s)
    {
        return Err(fail("release rollback/platform/trust-suite mismatch"));
    }
    let expected = 1 + usize::from(trust.slh_dsa_key.is_some());
    if signatures.len() != expected {
        return Err(fail("required release signature count mismatch"));
    }
    let mut verified = BTreeSet::new();
    for signature in signatures {
        let key = match signature.suite {
            SignatureSuite::MlDsa65 => trust.ml_dsa_key,
            SignatureSuite::SlhDsaSha2_128s => trust
                .slh_dsa_key
                .ok_or_else(|| fail("untrusted optional release suite"))?,
        };
        if trust.revoked_key_ids.contains(&key.key_id()) || !verified.insert(signature.suite as u16)
        {
            return Err(fail("revoked or duplicate release signature"));
        }
        key.verify(SigningPurpose::Release, manifest_bytes, signature)?;
    }
    if !verified.contains(&(SignatureSuite::MlDsa65 as u16))
        || (trust.slh_dsa_key.is_some()
            && !verified.contains(&(SignatureSuite::SlhDsaSha2_128s as u16)))
    {
        return Err(fail("hybrid release signature missing"));
    }
    Ok(manifest)
}
