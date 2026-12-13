use core::fmt;

use k256::{
    PublicKey,
    ecdsa::{Signature, VerifyingKey, signature::Verifier},
    pkcs8::DecodePublicKey,
};

use crate::{
    NetworkParams,
    chain::deterministic_genesis,
    params::{
        MAINNET_ASERT_ACTIVATION_HEIGHT, MAINNET_ASERT_HALF_LIFE_SECS,
        MAINNET_ASERT_RECOVERY_HEIGHT, MAINNET_ASERT_RECOVERY_OFFSET_SECS,
        MAINNET_ASERT_RECOVERY_TIME_CEILING, MAINNET_HISTORY_RECOVERY_HEIGHT, MAINNET_BLOCK_SUBSIDY_GEN,
        MAINNET_GENESIS_ALLOCATION_GEN, MAINNET_LINEAR_DECAY_ACTIVATION_HEIGHT,
        MAINNET_MINEABLE_SUPPLY_GEN, MAX_MONEY_GEN,
    },
};

pub const HISTORICAL_MAINNET_BLOCK_1_HASH: &str =
    "0000000c1dad9e6eda4f3d7e84a34d392a71daf04d86bbd907262821e8eb119f";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseSignatureError {
    InvalidTrustedPublicKey,
    InvalidDerSignature,
    VerificationFailed,
}

impl fmt::Display for ReleaseSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTrustedPublicKey => {
                f.write_str("trusted public key is not valid secp256k1 SEC1 or SPKI DER")
            }
            Self::InvalidDerSignature => {
                f.write_str("release signature is not valid ASN.1 DER ECDSA")
            }
            Self::VerificationFailed => f.write_str("release signature verification failed"),
        }
    }
}

impl std::error::Error for ReleaseSignatureError {}

/// Verifies a detached ECDSA/secp256k1/SHA-256 signature.
///
/// The caller supplies the exact trusted public key as SEC1 bytes (compressed
/// or uncompressed) or X.509 SubjectPublicKeyInfo DER, the signed bytes, and an
/// ASN.1 DER signature. No key is selected or trusted by the software, and
/// verification never mutates the release package.
pub fn verify_detached_signature(
    trusted_public_key_sec1: &[u8],
    signed_bytes: &[u8],
    signature_der: &[u8],
) -> Result<(), ReleaseSignatureError> {
    let key = VerifyingKey::from_sec1_bytes(trusted_public_key_sec1)
        .or_else(|_| {
            PublicKey::from_public_key_der(trusted_public_key_sec1).map(VerifyingKey::from)
        })
        .map_err(|_| ReleaseSignatureError::InvalidTrustedPublicKey)?;
    let signature = Signature::from_der(signature_der)
        .map_err(|_| ReleaseSignatureError::InvalidDerSignature)?;
    key.verify(signed_bytes, &signature)
        .map_err(|_| ReleaseSignatureError::VerificationFailed)
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn release_id() -> &'static str {
    option_env!("GENSYE_RELEASE_ID").unwrap_or("local")
}

pub fn source_commit() -> &'static str {
    option_env!("GENSYE_BUILD_COMMIT").unwrap_or("unknown")
}

pub fn source_tree() -> &'static str {
    option_env!("GENSYE_BUILD_DIRTY").unwrap_or("unknown")
}

pub fn build_target() -> &'static str {
    option_env!("GENSYE_BUILD_TARGET").unwrap_or("unknown")
}

pub fn version_line(binary_name: &str) -> String {
    format!(
        "{binary_name} {} release={} commit={} tree={} target={}",
        version(),
        release_id(),
        source_commit(),
        source_tree(),
        build_target()
    )
}

pub fn mainnet_release_info_json(binary_name: &str) -> String {
    let params = NetworkParams::mainnet_candidate();
    let genesis = deterministic_genesis(&params);
    format!(
        concat!(
            "{{\n",
            "  \"binary\": \"{}\",\n",
            "  \"version\": \"{}\",\n",
            "  \"release_id\": \"{}\",\n",
            "  \"source_commit\": \"{}\",\n",
            "  \"source_tree\": \"{}\",\n",
            "  \"build_target\": \"{}\",\n",
            "  \"rustc_verbose\": \"{}\",\n",
            "  \"mainnet\": {{\n",
            "    \"network_id\": \"{}\",\n",
            "    \"network_magic\": \"{}\",\n",
            "    \"p2p_port\": {},\n",
            "    \"rpc_port\": {},\n",
            "    \"address_version\": {},\n",
            "    \"coinbase_maturity\": {},\n",
            "    \"max_supply_gen\": {},\n",
            "    \"genesis_allocation_gen\": {},\n",
            "    \"mineable_supply_gen\": {},\n",
            "    \"block_subsidy_gen\": {},\n",
            "    \"subsidy_schedule\": \"fixed-then-linear-decay\",\n",
            "    \"linear_decay_activation_height\": {},\n",
            "    \"asert_activation_height\": {},\n",
            "    \"asert_half_life_seconds\": {},\n",
            "    \"asert_recovery_height\": {},\n",
            "    \"asert_recovery_offset_seconds\": {},\n",
            "    \"asert_recovery_time_ceiling\": {},\n",
            "    \"validated_history_recovery_height\": {},\n",
            "    \"historical_checkpoint_profile\": \"{}\",\n",
            "    \"prospective_checkpoint_profile\": \"{}\",\n",
            "    \"post_quantum_activation_height\": {},\n",
            "    \"post_quantum_new_output_activation_height\": {},\n",
            "    \"post_quantum_mandatory_spending_activation_height\": {},\n",
            "    \"slh_dsa_activation_height\": {},\n",
            "    \"state_commitment_activation_height\": {},\n",
            "    \"titan_activation_height\": {},\n",
            "    \"group_activation_height\": {},\n",
            "    \"group_transaction_verification_limit\": {},\n",
            "    \"group_block_verification_limit\": {},\n",
            "    \"titan_block_verification_limit\": {},\n",
            "    \"max_post_quantum_inputs_after_transition\": {},\n",
            "    \"max_post_quantum_inputs_per_block_after_transition\": {},\n",
            "    \"max_post_quantum_inputs\": {},\n",
            "    \"max_post_quantum_inputs_per_block\": {},\n",
            "    \"pq_budget_status\": \"source-defined-weighted-verification-limits\",\n",
            "    \"pq_consensus_profile\": \"{}\",\n",
            "    \"genesis_hash\": \"{}\",\n",
            "    \"founder_migration_height\": {},\n",
            "    \"founder_migration_outpoint\": \"{}:0\",\n",
            "    \"founder_migration_allocation_base_units\": {},\n",
            "    \"founder_migration_max_fee_base_units\": {},\n",
            "    \"historical_block_1_hash\": \"{}\"\n",
            "  }}\n",
            "}}\n"
        ),
        json(binary_name),
        env!("CARGO_PKG_VERSION"),
        json(option_env!("GENSYE_RELEASE_ID").unwrap_or("local")),
        json(option_env!("GENSYE_BUILD_COMMIT").unwrap_or("unknown")),
        json(option_env!("GENSYE_BUILD_DIRTY").unwrap_or("unknown")),
        json(option_env!("GENSYE_BUILD_TARGET").unwrap_or("unknown")),
        json(option_env!("GENSYE_RUSTC_VERBOSE").unwrap_or("unknown")),
        params.network_id,
        hex_bytes(&params.magic),
        params.default_port,
        params.default_rpc_port,
        params.address_prefix,
        params.coinbase_maturity,
        MAX_MONEY_GEN,
        MAINNET_GENESIS_ALLOCATION_GEN,
        MAINNET_MINEABLE_SUPPLY_GEN,
        MAINNET_BLOCK_SUBSIDY_GEN,
        MAINNET_LINEAR_DECAY_ACTIVATION_HEIGHT.expect("MAINNET linear decay is activated"),
        MAINNET_ASERT_ACTIVATION_HEIGHT.expect("MAINNET ASERT is activated"),
        MAINNET_ASERT_HALF_LIFE_SECS.expect("MAINNET ASERT half-life is configured"),
        MAINNET_ASERT_RECOVERY_HEIGHT,
        MAINNET_ASERT_RECOVERY_OFFSET_SECS,
        MAINNET_ASERT_RECOVERY_TIME_CEILING,
        MAINNET_HISTORY_RECOVERY_HEIGHT,
        params.checkpoint_profile_at_height(MAINNET_HISTORY_RECOVERY_HEIGHT - 1),
        params.checkpoint_profile_at_height(MAINNET_HISTORY_RECOVERY_HEIGHT),
        params
            .post_quantum_activation_height
            .expect("source-defined State B"),
        params
            .post_quantum_new_output_activation_height
            .expect("source-defined State C"),
        params
            .post_quantum_mandatory_spending_activation_height
            .expect("source-defined State D"),
        params.post_quantum_slh_dsa_activation_height.unwrap_or(0),
        params.state_commitment_activation_height.unwrap_or(0),
        params.titan_activation_height.map_or_else(|| "null".to_owned(), |h| h.to_string()),
        params.group_activation_height.map_or_else(|| "null".to_owned(), |h| h.to_string()),
        params.group_activation_height.map_or_else(
            || "null".to_owned(),
            |h| params.max_post_quantum_inputs_at(h).to_string(),
        ),
        params.group_activation_height.map_or_else(
            || "null".to_owned(),
            |h| params.max_post_quantum_inputs_per_block_at(h).to_string(),
        ),
        params.titan_activation_height.map_or_else(
            || "null".to_owned(),
            |h| params.max_post_quantum_inputs_per_block_at(h).to_string(),
        ),
        params.max_post_quantum_inputs_at(MAINNET_ASERT_RECOVERY_HEIGHT),
        params.max_post_quantum_inputs_per_block_at(MAINNET_ASERT_RECOVERY_HEIGHT),
        params.max_post_quantum_inputs,
        params.max_post_quantum_inputs_per_block,
        params
            .post_quantum_consensus_profile()
            .expect("MAINNET engineering profile"),
        genesis.hash(),
        params
            .founder_migration
            .as_ref()
            .expect("JANUS migration")
            .height,
        params
            .founder_migration
            .as_ref()
            .expect("JANUS migration")
            .outpoint
            .txid,
        params
            .founder_migration
            .as_ref()
            .expect("JANUS migration")
            .allocation
            .as_base_units(),
        params
            .founder_migration
            .as_ref()
            .expect("JANUS migration")
            .max_fee
            .as_base_units(),
        HISTORICAL_MAINNET_BLOCK_1_HASH
    )
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

fn json(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use k256::{
        PublicKey,
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::EncodePublicKey,
    };

    use super::{ReleaseSignatureError, mainnet_release_info_json, verify_detached_signature};

    #[test]
    fn release_fingerprint_reports_activated_mainnet_rules() {
        let info = mainnet_release_info_json("gensye-node");
        assert!(info.contains("\"subsidy_schedule\": \"fixed-then-linear-decay\""));
        assert!(info.contains("\"linear_decay_activation_height\": 20"));
        assert!(info.contains("\"asert_activation_height\": 20"));
        assert!(info.contains("\"asert_half_life_seconds\": 21600"));
        assert!(info.contains("\"post_quantum_activation_height\": 1"));
        assert!(info.contains("\"post_quantum_new_output_activation_height\": 1"));
        assert!(info.contains("\"post_quantum_mandatory_spending_activation_height\": 1"));
        assert!(info.contains("\"max_post_quantum_inputs\": 8"));
        assert!(info.contains("\"max_post_quantum_inputs_per_block\": 16"));
        assert!(info.contains(r#""titan_activation_height": 227"#));
        assert!(info.contains(r#""group_activation_height": 229"#));
        assert!(info.contains(r#""titan_block_verification_limit": 360"#));
        assert!(info.contains(r#""slh_dsa_activation_height": 137"#));
        assert!(info.contains(&format!(r#""source_commit": "{}""#, super::source_commit())));
    }

    #[test]
    fn detached_release_signature_requires_the_explicit_trusted_key() {
        let signing = SigningKey::from_bytes((&[7_u8; 32]).into()).unwrap();
        let other = SigningKey::from_bytes((&[8_u8; 32]).into()).unwrap();
        let payload = b"SHA256SUMS exact bytes\n";
        let signature: Signature = signing.sign(payload);
        let der = signature.to_der();
        let trusted = signing.verifying_key().to_sec1_point(true);
        let trusted_spki = PublicKey::from_sec1_bytes(trusted.as_bytes())
            .unwrap()
            .to_public_key_der()
            .unwrap();
        let untrusted = other.verifying_key().to_sec1_point(true);

        verify_detached_signature(trusted.as_bytes(), payload, der.as_bytes()).unwrap();
        verify_detached_signature(trusted_spki.as_bytes(), payload, der.as_bytes()).unwrap();
        assert_eq!(
            verify_detached_signature(untrusted.as_bytes(), payload, der.as_bytes()),
            Err(ReleaseSignatureError::VerificationFailed)
        );
        assert_eq!(
            verify_detached_signature(trusted.as_bytes(), b"altered\n", der.as_bytes()),
            Err(ReleaseSignatureError::VerificationFailed)
        );
    }
}
