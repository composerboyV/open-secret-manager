// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Canonical release manifest (`release-manifest.json`) and offline Ed25519
//! signature (`release-manifest.json.sig`) verification and signing.

use std::collections::HashSet;

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::strict_json::parse_strict_json;
use crate::trust_root::{
    hex_decode_exact, manifest_key_id, PinnedManifestKey, ML_DSA_65_PUBKEY_LEN, ML_DSA_65_SEED_LEN,
    ML_DSA_65_SIG_LEN,
};
use crate::version::{Platform, Version};
use crate::VerifyError;

/// Maximum accepted `release-manifest.json` size (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum accepted `release-manifest.json.sig` size (16 KiB, accommodates
/// hybrid Ed25519 + FIPS 204 ML-DSA-65 detached signature JSON ~4.7 KiB).
pub const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
/// Maximum number of artifacts listed in one manifest.
pub const MAX_ARTIFACTS: usize = 16;
/// Maximum single artifact size accepted (256 MiB).
pub const MAX_ARTIFACT_SIZE_BYTES: u64 = 256 * 1024 * 1024;
/// Current canonical manifest & signature schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Required hybrid post-quantum signature algorithm identifier.
pub const SIGNATURE_ALGORITHM: &str = "ed25519+ml-dsa-65";
/// Domain-separation prefix signed by the offline maintainer Ed25519 key.
pub const SIGNATURE_DOMAIN: &[u8] = b"osm-release-manifest-v1\0";
/// Native FIPS 204 domain-separation context string for ML-DSA-65 signatures
/// (must be <= 255 bytes per FIPS 204 Algorithm 2).
pub const ML_DSA_65_CONTEXT: &[u8] = b"osm-release-manifest-v1";

/// One downloadable or attested artifact listed inside `release-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestArtifact {
    pub name: String,
    pub target: String,
    pub sha256: String,
    pub size: u64,
}

/// Canonical release manifest attached to every Desktop and Android release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub platform: Platform,
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub released_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_signing_cert_sha256: Option<String>,
    pub artifacts: Vec<ManifestArtifact>,
}

/// Detached offline hybrid Ed25519 + FIPS 204 ML-DSA-65 signature envelope
/// (`release-manifest.json.sig`). Both signatures must verify against the same
/// pinned maintainer identity (`keyId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseManifestSignature {
    pub schema_version: u32,
    pub algorithm: String,
    pub key_id: String,
    pub ed25519_signature: String,
    pub ml_dsa_65_signature: String,
}

/// Zeroizing wrapper around the 4,032-byte FIPS 204 ML-DSA-65 signing key.
struct ZeroizingMlDsa65SigningKey(MLDSA65SigningKey);

impl Drop for ZeroizingMlDsa65SigningKey {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Offline hybrid Ed25519 + FIPS 204 ML-DSA-65 maintainer signing keypair.
/// Both private keys are zeroized on drop.
pub struct HybridSigningKey {
    ed25519: SigningKey,
    ml_dsa_65_sk: ZeroizingMlDsa65SigningKey,
    ml_dsa_65_vk: [u8; ML_DSA_65_PUBKEY_LEN],
}

impl HybridSigningKey {
    /// Deterministically constructs a hybrid Ed25519 + ML-DSA-65 signing keypair
    /// from two independent 32-byte seeds.
    pub fn from_seeds(ed25519_seed: &[u8; 32], ml_dsa_65_seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
        let ed25519 = SigningKey::from_bytes(ed25519_seed);
        let kp = ml_dsa_65::generate_key_pair(*ml_dsa_65_seed);
        let ml_dsa_65_vk = *kp.verification_key.as_ref();
        Self {
            ed25519,
            ml_dsa_65_sk: ZeroizingMlDsa65SigningKey(kp.signing_key),
            ml_dsa_65_vk,
        }
    }

    /// Returns the paired pinned public verification key.
    pub fn public_key(&self) -> PinnedManifestKey {
        PinnedManifestKey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            ml_dsa_65: self.ml_dsa_65_vk,
        }
    }

    pub fn key_id(&self) -> String {
        manifest_key_id(&self.public_key())
    }
}

/// Manifest verified under a pinned offline maintainer hybrid key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub manifest: ReleaseManifest,
    pub version: Version,
    pub key_id: String,
}

impl ReleaseManifest {
    /// Validates every structural and domain invariant of a parsed manifest.
    pub fn validate(&self) -> Result<Version, VerifyError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(VerifyError::InvalidManifest("unsupported schemaVersion"));
        }
        let version = Version::parse(&self.version)
            .ok_or(VerifyError::InvalidManifest("invalid semantic version"))?;
        if self.tag != self.platform.expected_tag(version) {
            return Err(VerifyError::InvalidManifest(
                "tag does not match platform and version",
            ));
        }
        if hex_decode_exact::<20>(&self.commit).is_none() {
            return Err(VerifyError::InvalidManifest(
                "commit must be a 40-char lowercase hex git SHA-1",
            ));
        }
        if !is_utc_rfc3339(&self.released_at) {
            return Err(VerifyError::InvalidManifest(
                "releasedAt must be an ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)",
            ));
        }
        match self.platform {
            Platform::Desktop => {
                if self.android_signing_cert_sha256.is_some() {
                    return Err(VerifyError::InvalidManifest(
                        "desktop manifest must not carry androidSigningCertSha256",
                    ));
                }
            }
            Platform::Android => {
                let cert = self.android_signing_cert_sha256.as_deref().ok_or(
                    VerifyError::InvalidManifest(
                        "android manifest must carry androidSigningCertSha256",
                    ),
                )?;
                if hex_decode_exact::<32>(cert).is_none() {
                    return Err(VerifyError::InvalidManifest(
                        "androidSigningCertSha256 must be 64 lowercase hex chars",
                    ));
                }
            }
        }
        if self.artifacts.is_empty() || self.artifacts.len() > MAX_ARTIFACTS {
            return Err(VerifyError::InvalidManifest(
                "artifacts count out of bounds",
            ));
        }
        let mut seen_names = HashSet::new();
        let mut seen_targets = HashSet::new();
        for artifact in &self.artifacts {
            if !is_safe_filename(&artifact.name) {
                return Err(VerifyError::InvalidManifest("unsafe artifact filename"));
            }
            if !is_safe_target(&artifact.target) {
                return Err(VerifyError::InvalidManifest("invalid artifact target"));
            }
            if hex_decode_exact::<32>(&artifact.sha256).is_none() {
                return Err(VerifyError::InvalidManifest(
                    "artifact sha256 must be 64 lowercase hex chars",
                ));
            }
            if artifact.size == 0 || artifact.size > MAX_ARTIFACT_SIZE_BYTES {
                return Err(VerifyError::InvalidManifest("artifact size out of bounds"));
            }
            if !seen_names.insert(&artifact.name) || !seen_targets.insert(&artifact.target) {
                return Err(VerifyError::InvalidManifest(
                    "duplicate artifact name or target",
                ));
            }
        }
        Ok(version)
    }

    pub fn artifact_by_target(&self, target: &str) -> Option<&ManifestArtifact> {
        self.artifacts.iter().find(|a| a.target == target)
    }
}

/// Parses and validates `manifest_bytes` without verifying a signature.
pub fn parse_manifest(manifest_bytes: &[u8]) -> Result<(ReleaseManifest, Version), VerifyError> {
    if manifest_bytes.is_empty() || manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(VerifyError::InvalidManifest("manifest size out of bounds"));
    }
    let manifest: ReleaseManifest = parse_strict_json(manifest_bytes)
        .map_err(|_| VerifyError::InvalidManifest("malformed release manifest JSON"))?;
    let version = manifest.validate()?;
    Ok((manifest, version))
}

/// Verifies Factor 1: the detached offline maintainer hybrid Ed25519 + FIPS 204
/// ML-DSA-65 signature over `manifest_bytes` against `pinned_pubkeys`, then
/// parses and validates `ReleaseManifest`. Both signatures must pass.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pinned_pubkeys: &[PinnedManifestKey],
) -> Result<VerifiedManifest, VerifyError> {
    if pinned_pubkeys.is_empty() {
        return Err(VerifyError::NoPinnedManifestKeys);
    }
    if manifest_bytes.is_empty() || manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(VerifyError::InvalidManifest("manifest size out of bounds"));
    }
    if sig_bytes.is_empty() || sig_bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerifyError::InvalidManifestSignature(
            "signature envelope size out of bounds",
        ));
    }

    let envelope: ReleaseManifestSignature = parse_strict_json(sig_bytes)
        .map_err(|_| VerifyError::InvalidManifestSignature("malformed manifest signature JSON"))?;
    if envelope.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(VerifyError::InvalidManifestSignature(
            "unsupported signature schemaVersion",
        ));
    }
    if envelope.algorithm != SIGNATURE_ALGORITHM {
        return Err(VerifyError::InvalidManifestSignature(
            "unsupported signature algorithm (expected ed25519+ml-dsa-65)",
        ));
    }
    if hex_decode_exact::<8>(&envelope.key_id).is_none() {
        return Err(VerifyError::InvalidManifestSignature(
            "keyId must be 16 lowercase hex chars",
        ));
    }

    let raw_ed_sig = Base64::decode_vec(&envelope.ed25519_signature).map_err(|_| {
        VerifyError::InvalidManifestSignature("ed25519Signature is not valid base64")
    })?;
    let ed_sig_arr: [u8; 64] = raw_ed_sig
        .try_into()
        .map_err(|_| VerifyError::InvalidManifestSignature("ed25519Signature must be 64 bytes"))?;
    let ed_signature = Signature::from_bytes(&ed_sig_arr);

    let raw_pq_sig = Base64::decode_vec(&envelope.ml_dsa_65_signature).map_err(|_| {
        VerifyError::InvalidManifestSignature("mlDsa65Signature is not valid base64")
    })?;
    let pq_sig_arr: [u8; ML_DSA_65_SIG_LEN] = raw_pq_sig.try_into().map_err(|_| {
        VerifyError::InvalidManifestSignature("mlDsa65Signature must be 3309 bytes")
    })?;
    let pq_signature = MLDSA65Signature::new(pq_sig_arr);

    let matched_pubkey = pinned_pubkeys
        .iter()
        .find(|pk| manifest_key_id(pk) == envelope.key_id)
        .ok_or(VerifyError::UnknownManifestKey)?;

    let ed_verifying_key = VerifyingKey::from_bytes(&matched_pubkey.ed25519)
        .map_err(|_| VerifyError::InvalidManifestSignature("invalid pinned Ed25519 key"))?;

    let mut ed_message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + manifest_bytes.len());
    ed_message.extend_from_slice(SIGNATURE_DOMAIN);
    ed_message.extend_from_slice(manifest_bytes);

    ed_verifying_key
        .verify_strict(&ed_message, &ed_signature)
        .map_err(|_| VerifyError::InvalidManifestSignature("Ed25519 signature check failed"))?;

    let pq_verifying_key = MLDSA65VerificationKey::new(matched_pubkey.ml_dsa_65);
    ml_dsa_65::verify(
        &pq_verifying_key,
        manifest_bytes,
        ML_DSA_65_CONTEXT,
        &pq_signature,
    )
    .map_err(|_| VerifyError::InvalidManifestSignature("ML-DSA-65 signature check failed"))?;

    let (manifest, version) = parse_manifest(manifest_bytes)?;
    Ok(VerifiedManifest {
        manifest,
        version,
        key_id: envelope.key_id,
    })
}

/// Validates `manifest_bytes` and signs it with both Ed25519 (over
/// `SIGNATURE_DOMAIN || manifest_bytes`) and FIPS 204 ML-DSA-65 (over
/// `manifest_bytes` with `context = ML_DSA_65_CONTEXT`).
pub fn sign_manifest_bytes(
    manifest_bytes: &[u8],
    signing_key: &HybridSigningKey,
    ml_dsa_randomness: [u8; 32],
) -> Result<ReleaseManifestSignature, VerifyError> {
    let _ = parse_manifest(manifest_bytes)?;

    let mut ed_message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + manifest_bytes.len());
    ed_message.extend_from_slice(SIGNATURE_DOMAIN);
    ed_message.extend_from_slice(manifest_bytes);
    let ed_sig = signing_key.ed25519.sign(&ed_message);

    let pq_sig = ml_dsa_65::sign(
        &signing_key.ml_dsa_65_sk.0,
        manifest_bytes,
        ML_DSA_65_CONTEXT,
        ml_dsa_randomness,
    )
    .map_err(|_| VerifyError::InvalidManifestSignature("ML-DSA-65 signing failed"))?;

    Ok(ReleaseManifestSignature {
        schema_version: MANIFEST_SCHEMA_VERSION,
        algorithm: SIGNATURE_ALGORITHM.to_owned(),
        key_id: signing_key.key_id(),
        ed25519_signature: Base64::encode_string(&ed_sig.to_bytes()),
        ml_dsa_65_signature: Base64::encode_string(pq_sig.as_slice()),
    })
}

fn is_safe_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name == "." || name == ".." {
        return false;
    }
    if name.starts_with('.') || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_safe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > 48 {
        return false;
    }
    target
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_utc_rfc3339(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 20 {
        return false;
    }
    let seps = b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z';
    if !seps {
        return false;
    }
    let digits = [
        &b[0..4],
        &b[5..7],
        &b[8..10],
        &b[11..13],
        &b[14..16],
        &b[17..19],
    ]
    .into_iter()
    .all(|slice| slice.iter().all(u8::is_ascii_digit));
    if !digits {
        return false;
    }
    let Ok(month) = ts[5..7].parse::<u8>() else {
        return false;
    };
    let Ok(day) = ts[8..10].parse::<u8>() else {
        return false;
    };
    let Ok(hour) = ts[11..13].parse::<u8>() else {
        return false;
    };
    let Ok(min) = ts[14..16].parse::<u8>() else {
        return false;
    };
    let Ok(sec) = ts[17..19].parse::<u8>() else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day) && hour <= 23 && min <= 59 && sec <= 59
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_desktop_manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            platform: Platform::Desktop,
            version: "0.5.0".into(),
            tag: "desktop-v0.5.0".into(),
            commit: "a".repeat(40),
            released_at: "2026-12-14T12:00:00Z".into(),
            android_signing_cert_sha256: None,
            artifacts: vec![ManifestArtifact {
                name: "Open-Secret-Manager-0.5.0-macos-arm64.dmg".into(),
                target: "macos-arm64".into(),
                sha256: "b".repeat(64),
                size: 1024,
            }],
        }
    }

    #[test]
    fn manifest_validation_rejects_every_malformed_field() {
        let base = sample_desktop_manifest();
        assert!(base.validate().is_ok());
        assert!(base.artifact_by_target("macos-arm64").is_some());
        assert!(base.artifact_by_target("missing").is_none());

        let mut bad = base.clone();
        bad.schema_version = 99;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.tag = "desktop-v0.9.9".into();
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.commit = "A".repeat(40); // uppercase refused
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.released_at = "2026-13-01T00:00:00Z".into();
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.android_signing_cert_sha256 = Some("c".repeat(64));
        assert!(bad.validate().is_err());

        let mut android = base.clone();
        android.platform = Platform::Android;
        android.tag = "android-v0.5.0".into();
        android.android_signing_cert_sha256 = None;
        assert!(android.validate().is_err());
        android.android_signing_cert_sha256 = Some("not-hex".into());
        assert!(android.validate().is_err());
        android.android_signing_cert_sha256 = Some("c".repeat(64));
        assert!(android.validate().is_ok());

        let mut bad = base.clone();
        bad.artifacts.clear();
        assert!(bad.validate().is_err());

        for unsafe_name in [
            "",
            "../evil.dmg",
            ".hidden",
            "sub/file.dmg",
            &"a".repeat(129),
        ] {
            let mut bad = base.clone();
            bad.artifacts[0].name = unsafe_name.into();
            assert!(
                bad.validate().is_err(),
                "expected failure for {unsafe_name}"
            );
        }

        for bad_target in ["", "MacOS", "bad_target", &"a".repeat(49)] {
            let mut bad = base.clone();
            bad.artifacts[0].target = bad_target.into();
            assert!(bad.validate().is_err(), "expected failure for {bad_target}");
        }

        let mut bad = base.clone();
        bad.artifacts[0].sha256 = "short".into();
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.artifacts[0].size = 0;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.artifacts.push(bad.artifacts[0].clone());
        assert!(bad.validate().is_err());
    }

    #[test]
    fn signature_verification_rejects_bad_envelopes_and_bounds() {
        let manifest_bytes = serde_json::to_vec(&sample_desktop_manifest()).unwrap();
        let dummy_key = PinnedManifestKey {
            ed25519: [0x11; 32],
            ml_dsa_65: [0x22; ML_DSA_65_PUBKEY_LEN],
        };
        let key_id = manifest_key_id(&dummy_key);
        let pinned = [dummy_key];
        assert!(matches!(
            verify_manifest_signature(&manifest_bytes, b"{}", &[]),
            Err(VerifyError::NoPinnedManifestKeys)
        ));
        assert!(verify_manifest_signature(&[], b"{}", &pinned).is_err());
        assert!(verify_manifest_signature(&manifest_bytes, &[], &pinned).is_err());
        assert!(parse_manifest(&[]).is_err());
        assert!(parse_manifest(&vec![b' '; MAX_MANIFEST_BYTES + 1]).is_err());

        let bad_schema = serde_json::json!({
            "schemaVersion": 2,
            "algorithm": SIGNATURE_ALGORITHM,
            "keyId": key_id,
            "ed25519Signature": Base64::encode_string(&[0u8; 64]),
            "mlDsa65Signature": Base64::encode_string(&[0u8; ML_DSA_65_SIG_LEN]),
        });
        assert!(verify_manifest_signature(
            &manifest_bytes,
            &serde_json::to_vec(&bad_schema).unwrap(),
            &pinned,
        )
        .is_err());

        let bad_alg = serde_json::json!({
            "schemaVersion": 1,
            "algorithm": "ed25519",
            "keyId": key_id,
            "ed25519Signature": Base64::encode_string(&[0u8; 64]),
            "mlDsa65Signature": Base64::encode_string(&[0u8; ML_DSA_65_SIG_LEN]),
        });
        assert!(verify_manifest_signature(
            &manifest_bytes,
            &serde_json::to_vec(&bad_alg).unwrap(),
            &pinned,
        )
        .is_err());

        let bad_ed_len = serde_json::json!({
            "schemaVersion": 1,
            "algorithm": SIGNATURE_ALGORITHM,
            "keyId": key_id,
            "ed25519Signature": Base64::encode_string(&[0u8; 32]),
            "mlDsa65Signature": Base64::encode_string(&[0u8; ML_DSA_65_SIG_LEN]),
        });
        assert!(verify_manifest_signature(
            &manifest_bytes,
            &serde_json::to_vec(&bad_ed_len).unwrap(),
            &pinned,
        )
        .is_err());

        let unknown_key = serde_json::json!({
            "schemaVersion": 1,
            "algorithm": SIGNATURE_ALGORITHM,
            "keyId": "0000000000000000",
            "ed25519Signature": Base64::encode_string(&[0u8; 64]),
            "mlDsa65Signature": Base64::encode_string(&[0u8; ML_DSA_65_SIG_LEN]),
        });
        assert!(matches!(
            verify_manifest_signature(
                &manifest_bytes,
                &serde_json::to_vec(&unknown_key).unwrap(),
                &pinned,
            ),
            Err(VerifyError::UnknownManifestKey)
        ));
    }

    #[test]
    fn rfc3339_validator_checks_exact_shape_and_ranges() {
        assert!(is_utc_rfc3339("2026-12-14T23:59:59Z"));
        for bad in [
            "2026-12-14T23:59:59+00:00",
            "2026/12/14T23:59:59Z",
            "2026-00-14T23:59:59Z",
            "2026-12-32T23:59:59Z",
            "2026-12-14T24:00:00Z",
            "2026-12-14T23:60:00Z",
            "2026-12-14T23:59:60Z",
            "abcd-12-14T00:00:00Z",
        ] {
            assert!(!is_utc_rfc3339(bad), "expected false for {bad}");
        }
    }
}
