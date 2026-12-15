// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust sans-IO 2-of-2 cryptographic update verifier for Open Secret
//! Manager (ADR-0003).
//!
//! Accepts raw bytes only (zero networking, zero filesystem I/O,
//! `#![forbid(unsafe_code)]`) and verifies both independent trust factors:
//!
//! 1. **Offline maintainer hybrid post-quantum signature (`Ed25519 + ML-DSA-65`,
//!    FIPS 204)** over canonical `release-manifest.json` against compile-time
//!    pinned Primary / Cold Backup public keys. Both classical and post-quantum
//!    signatures must verify.
//! 2. **GitHub Actions Sigstore SLSA v1 + Rekor transparency log bundle**
//!    (`.sigstore.json`, bundle v0.3) against the compile-time pinned Sigstore
//!    Public Good Instance trust root.

pub mod manifest;
pub mod sigstore;
mod strict_json;
pub mod trust_root;
pub mod version;
pub mod x509;

use serde::Serialize;

use crate::manifest::{verify_manifest_signature, ManifestArtifact};
use crate::sigstore::{verify_sigstore_bundle, ExpectedProvenance, VerifiedSigstore};
use crate::trust_root::{hex_encode, TrustPolicy};
use crate::version::{
    expected_android_apk_name, DesktopTarget, Platform, Version, ANDROID_APK_TARGET,
    ANDROID_CONTENTS_FILENAME, ANDROID_CONTENTS_TARGET,
};

/// Verification failure reasons (never include raw secrets or unbounded inputs).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("invalid current version")]
    InvalidCurrentVersion,
    #[error("no pinned offline release-manifest public keys configured")]
    NoPinnedManifestKeys,
    #[error("manifest was signed by an unrecognized key")]
    UnknownManifestKey,
    #[error("invalid release manifest: {0}")]
    InvalidManifest(&'static str),
    #[error("invalid release manifest signature: {0}")]
    InvalidManifestSignature(&'static str),
    #[error("update version is not newer than the installed build")]
    NotNewer,
    #[error("manifest platform mismatch")]
    PlatformMismatch,
    #[error("requested artifact missing or non-canonical in manifest")]
    ArtifactMissing,
    #[error("downloaded artifact SHA-256 does not match verified manifest")]
    ArtifactDigestMismatch,
    #[error("Android signing certificate fingerprint does not match pinned release key")]
    AndroidCertMismatch,
    #[error("invalid Sigstore bundle: {0}")]
    InvalidSigstore(&'static str),
    #[error("Sigstore provenance mismatch: {0}")]
    ProvenanceMismatch(&'static str),
}

/// Cryptographically verified Desktop update ready for owner-confirmed
/// installer handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedDesktopUpdate {
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub released_at: String,
    pub release_url: String,
    pub artifact_name: String,
    pub artifact_sha256: String,
    pub artifact_size: u64,
    pub manifest_key_id: String,
    pub rekor_log_index: u64,
    pub rekor_integrated_time: u64,
}

/// Cryptographically verified Android update ready for owner-confirmed
/// F-Droid / Obtainium / browser handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedAndroidUpdate {
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub released_at: String,
    pub release_url: String,
    pub apk_name: String,
    pub apk_sha256: String,
    pub apk_size: u64,
    pub apk_contents_sha256: String,
    pub signing_cert_sha256: String,
    pub manifest_key_id: String,
    pub rekor_log_index: u64,
    pub rekor_integrated_time: u64,
}

/// Verifies a Desktop release using 2-of-2 dual trust (offline Ed25519 manifest
/// signature + GitHub Actions Sigstore SLSA v1/Rekor bundle) and strict
/// monotonic version check.
///
/// When `downloaded_artifact_sha256` is `Some`, also enforces that the locally
/// downloaded installer's SHA-256 matches both the signed manifest and the
/// Sigstore SLSA subject digest.
pub fn verify_desktop_update(
    current_version: &str,
    target: DesktopTarget,
    manifest_bytes: &[u8],
    manifest_sig_bytes: &[u8],
    sigstore_bundle_bytes: &[u8],
    downloaded_artifact_sha256: Option<&[u8; 32]>,
    policy: &TrustPolicy,
) -> Result<VerifiedDesktopUpdate, VerifyError> {
    let current = Version::parse(current_version).ok_or(VerifyError::InvalidCurrentVersion)?;
    let verified_manifest =
        verify_manifest_signature(manifest_bytes, manifest_sig_bytes, &policy.manifest_pubkeys)?;

    if verified_manifest.manifest.platform != Platform::Desktop {
        return Err(VerifyError::PlatformMismatch);
    }
    if verified_manifest.version <= current {
        return Err(VerifyError::NotNewer);
    }

    let expected_name = target.expected_artifact_name(verified_manifest.version);
    let artifact = find_canonical_artifact(
        &verified_manifest.manifest.artifacts,
        target.id(),
        &expected_name,
    )?;

    if let Some(actual_hash) = downloaded_artifact_sha256 {
        if hex_encode(actual_hash) != artifact.sha256 {
            return Err(VerifyError::ArtifactDigestMismatch);
        }
    }

    let provenance = ExpectedProvenance {
        workflow_path: Platform::Desktop.workflow_path(),
        tag: &verified_manifest.manifest.tag,
        commit: &verified_manifest.manifest.commit,
        subject_name: &artifact.name,
        subject_sha256: &artifact.sha256,
    };
    let VerifiedSigstore {
        rekor_log_index,
        integrated_time,
        ..
    } = verify_sigstore_bundle(sigstore_bundle_bytes, &provenance, policy)?;

    Ok(VerifiedDesktopUpdate {
        version: verified_manifest.version.to_string(),
        tag: verified_manifest.manifest.tag,
        commit: verified_manifest.manifest.commit,
        released_at: verified_manifest.manifest.released_at,
        release_url: Platform::Desktop.release_url(
            &policy.repo_owner,
            &policy.repo_name,
            verified_manifest.version,
        ),
        artifact_name: artifact.name.clone(),
        artifact_sha256: artifact.sha256.clone(),
        artifact_size: artifact.size,
        manifest_key_id: verified_manifest.key_id,
        rekor_log_index,
        rekor_integrated_time: integrated_time,
    })
}

/// Verifies an Android release using 2-of-2 dual trust (offline Ed25519
/// manifest signature + GitHub Actions `attest-android.yml` Sigstore SLSA
/// v1/Rekor attestation over `apk-contents.sha256`), pinned signing certificate
/// check, and strict monotonic version check.
pub fn verify_android_update(
    current_version: &str,
    manifest_bytes: &[u8],
    manifest_sig_bytes: &[u8],
    sigstore_bundle_bytes: &[u8],
    policy: &TrustPolicy,
) -> Result<VerifiedAndroidUpdate, VerifyError> {
    let current = Version::parse(current_version).ok_or(VerifyError::InvalidCurrentVersion)?;
    let verified_manifest =
        verify_manifest_signature(manifest_bytes, manifest_sig_bytes, &policy.manifest_pubkeys)?;

    if verified_manifest.manifest.platform != Platform::Android {
        return Err(VerifyError::PlatformMismatch);
    }
    if verified_manifest.version <= current {
        return Err(VerifyError::NotNewer);
    }

    let cert_sha = verified_manifest
        .manifest
        .android_signing_cert_sha256
        .as_deref()
        .ok_or(VerifyError::AndroidCertMismatch)?;
    if cert_sha != policy.android_signing_cert_sha256 {
        return Err(VerifyError::AndroidCertMismatch);
    }

    let expected_apk_name = expected_android_apk_name(verified_manifest.version);
    let apk = find_canonical_artifact(
        &verified_manifest.manifest.artifacts,
        ANDROID_APK_TARGET,
        &expected_apk_name,
    )?;
    let contents = find_canonical_artifact(
        &verified_manifest.manifest.artifacts,
        ANDROID_CONTENTS_TARGET,
        ANDROID_CONTENTS_FILENAME,
    )?;

    let provenance = ExpectedProvenance {
        workflow_path: Platform::Android.workflow_path(),
        tag: &verified_manifest.manifest.tag,
        commit: &verified_manifest.manifest.commit,
        subject_name: &contents.name,
        subject_sha256: &contents.sha256,
    };
    let VerifiedSigstore {
        rekor_log_index,
        integrated_time,
        ..
    } = verify_sigstore_bundle(sigstore_bundle_bytes, &provenance, policy)?;

    Ok(VerifiedAndroidUpdate {
        version: verified_manifest.version.to_string(),
        tag: verified_manifest.manifest.tag,
        commit: verified_manifest.manifest.commit,
        released_at: verified_manifest.manifest.released_at,
        release_url: Platform::Android.release_url(
            &policy.repo_owner,
            &policy.repo_name,
            verified_manifest.version,
        ),
        apk_name: apk.name.clone(),
        apk_sha256: apk.sha256.clone(),
        apk_size: apk.size,
        apk_contents_sha256: contents.sha256.clone(),
        signing_cert_sha256: cert_sha.to_owned(),
        manifest_key_id: verified_manifest.key_id,
        rekor_log_index,
        rekor_integrated_time: integrated_time,
    })
}

fn find_canonical_artifact<'a>(
    artifacts: &'a [ManifestArtifact],
    target: &str,
    expected_name: &str,
) -> Result<&'a ManifestArtifact, VerifyError> {
    let artifact = artifacts
        .iter()
        .find(|a| a.target == target)
        .ok_or(VerifyError::ArtifactMissing)?;
    if artifact.name != expected_name {
        return Err(VerifyError::ArtifactMissing);
    }
    Ok(artifact)
}

#[cfg(test)]
mod update_tests;

#[cfg(test)]
mod tests {
    use base64ct::{Base64, Encoding};
    use proptest::prelude::*;

    use super::*;
    use crate::manifest::{
        sign_manifest_bytes, HybridSigningKey, ManifestArtifact, ReleaseManifest,
        ReleaseManifestSignature,
    };
    use crate::trust_root::hex_decode_exact;

    const MACOS_SIGSTORE: &[u8] =
        include_bytes!("../fixtures/Open-Secret-Manager-0.4.0-macos-arm64.dmg.sigstore.json");
    const LINUX_SIGSTORE: &[u8] =
        include_bytes!("../fixtures/Open-Secret-Manager-0.4.0-linux-amd64.deb.sigstore.json");
    const WINDOWS_SIGSTORE: &[u8] =
        include_bytes!("../fixtures/Open-Secret-Manager-0.4.0-windows-x64-setup.exe.sigstore.json");

    const V040_COMMIT: &str = "b486b9ce917e7b35f5a433a0a9fdbb19877fd10b";
    const V040_MACOS_SHA256: &str =
        "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4";
    const V040_LINUX_SHA256: &str =
        "221cbd53feb33e59b45c2aabfcdfc3145b152c5f90ec924466316debd681048e";
    const V040_WINDOWS_SHA256: &str =
        "7879990267e6a0f24f5544de26ea417a0d384eee1024a448ce0238c3df814298";

    fn primary_key() -> HybridSigningKey {
        HybridSigningKey::from_seeds(&[0x11; 32], &[0x31; 32])
    }

    fn cold_backup_key() -> HybridSigningKey {
        HybridSigningKey::from_seeds(&[0x22; 32], &[0x42; 32])
    }

    fn test_policy() -> TrustPolicy {
        TrustPolicy::with_manifest_pubkeys(vec![
            primary_key().public_key(),
            cold_backup_key().public_key(),
        ])
    }

    fn desktop_v040_manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema_version: 1,
            platform: Platform::Desktop,
            version: "0.4.0".into(),
            tag: "desktop-v0.4.0".into(),
            commit: V040_COMMIT.into(),
            released_at: "2026-12-12T03:00:00Z".into(),
            android_signing_cert_sha256: None,
            artifacts: vec![
                ManifestArtifact {
                    name: "Open-Secret-Manager-0.4.0-macos-arm64.dmg".into(),
                    target: "macos-arm64".into(),
                    sha256: V040_MACOS_SHA256.into(),
                    size: 10_600_000,
                },
                ManifestArtifact {
                    name: "Open-Secret-Manager-0.4.0-linux-amd64.deb".into(),
                    target: "linux-amd64".into(),
                    sha256: V040_LINUX_SHA256.into(),
                    size: 10_500_000,
                },
                ManifestArtifact {
                    name: "Open-Secret-Manager-0.4.0-windows-x64-setup.exe".into(),
                    target: "windows-x64".into(),
                    sha256: V040_WINDOWS_SHA256.into(),
                    size: 7_500_000,
                },
            ],
        }
    }

    fn sign_json(manifest: &ReleaseManifest, key: &HybridSigningKey) -> (Vec<u8>, Vec<u8>) {
        let bytes = serde_json::to_vec_pretty(manifest).expect("serialize manifest");
        let sig = sign_manifest_bytes(&bytes, key, [0x55; 32]).expect("sign manifest");
        let sig_bytes = serde_json::to_vec_pretty(&sig).expect("serialize signature");
        (bytes, sig_bytes)
    }

    #[test]
    fn production_policy_pins_valid_primary_and_cold_backup_hybrid_keys() {
        let policy = TrustPolicy::production();
        assert_eq!(policy.manifest_pubkeys.len(), 2);

        let primary = &policy.manifest_pubkeys[0];
        let backup = &policy.manifest_pubkeys[1];
        assert_ne!(primary, backup);

        assert_eq!(primary.key_id(), "f237ce5adafd7d75");
        assert_eq!(
            primary.ed25519_hex(),
            "b9ec871adee1c4228a420d199c72c112cb9c5b65c8bb1811374e92b72d051cce"
        );
        assert_eq!(
            primary.ml_dsa_65_sha256(),
            "9147ab3e75b4eb5605d12a545d5a19b3c376d332a2920183770d6f7fb6343930"
        );
        assert!(ed25519_dalek::VerifyingKey::from_bytes(&primary.ed25519).is_ok());

        assert_eq!(backup.key_id(), "176042f7acde6541");
        assert_eq!(
            backup.ed25519_hex(),
            "b713080fe76f9d5bc17e243b7f4f4c867dad8643f66fc48771b02a26781c294b"
        );
        assert_eq!(
            backup.ml_dsa_65_sha256(),
            "277698074cc89a244b475994428caf6df0eab180ed6f50962e6976537949c463"
        );
        assert!(ed25519_dalek::VerifyingKey::from_bytes(&backup.ed25519).is_ok());
    }

    #[test]
    fn verifies_all_three_real_desktop_v040_sigstore_bundles() {
        let policy = test_policy();
        let manifest = desktop_v040_manifest();
        let (manifest_bytes, sig_bytes) = sign_json(&manifest, &primary_key());

        let cases = [
            (DesktopTarget::MacosArm64, MACOS_SIGSTORE, V040_MACOS_SHA256),
            (DesktopTarget::LinuxAmd64, LINUX_SIGSTORE, V040_LINUX_SHA256),
            (
                DesktopTarget::WindowsX64,
                WINDOWS_SIGSTORE,
                V040_WINDOWS_SHA256,
            ),
        ];

        for (target, bundle, expected_sha) in cases {
            let digest = hex_decode_exact::<32>(expected_sha).unwrap();
            let verified = verify_desktop_update(
                "0.3.1",
                target,
                &manifest_bytes,
                &sig_bytes,
                bundle,
                Some(&digest),
                &policy,
            )
            .expect("real desktop-v0.4.0 bundle should pass 2-of-2 verification");
            assert_eq!(verified.version, "0.4.0");
            assert_eq!(verified.tag, "desktop-v0.4.0");
            assert_eq!(verified.commit, V040_COMMIT);
            assert_eq!(verified.artifact_sha256, expected_sha);
            assert_eq!(
                verified.release_url,
                "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.4.0"
            );
            assert!(verified.rekor_log_index > 0);
            assert!(verified.rekor_integrated_time > 1_700_000_000);
        }
    }

    #[test]
    fn accepts_cold_backup_manifest_signing_key() {
        let policy = test_policy();
        let (manifest_bytes, sig_bytes) = sign_json(&desktop_v040_manifest(), &cold_backup_key());
        let verified = verify_desktop_update(
            "0.3.1",
            DesktopTarget::MacosArm64,
            &manifest_bytes,
            &sig_bytes,
            MACOS_SIGSTORE,
            None,
            &policy,
        )
        .expect("cold backup key must verify");
        assert_eq!(verified.manifest_key_id, cold_backup_key().key_id());
    }

    #[test]
    fn enforces_both_ed25519_and_ml_dsa_65_signatures_without_downgrade() {
        let policy = test_policy();
        let (manifest_bytes, sig_bytes) = sign_json(&desktop_v040_manifest(), &primary_key());
        let valid: ReleaseManifestSignature = serde_json::from_slice(&sig_bytes).unwrap();

        // 1. Flip one bit in ML-DSA-65 signature while Ed25519 stays valid -> rejected.
        let mut pq_raw = Base64::decode_vec(&valid.ml_dsa_65_signature).unwrap();
        pq_raw[17] ^= 0x01;
        let mut bad_pq = valid.clone();
        bad_pq.ml_dsa_65_signature = Base64::encode_string(&pq_raw);
        let bad_pq_bytes = serde_json::to_vec(&bad_pq).unwrap();
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &bad_pq_bytes,
                MACOS_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidManifestSignature(
                "ML-DSA-65 signature check failed"
            ))
        );

        // 2. Flip one bit in Ed25519 signature while ML-DSA-65 stays valid -> rejected.
        let mut ed_raw = Base64::decode_vec(&valid.ed25519_signature).unwrap();
        ed_raw[0] ^= 0x01;
        let mut bad_ed = valid.clone();
        bad_ed.ed25519_signature = Base64::encode_string(&ed_raw);
        let bad_ed_bytes = serde_json::to_vec(&bad_ed).unwrap();
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &bad_ed_bytes,
                MACOS_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidManifestSignature(
                "Ed25519 signature check failed"
            ))
        );

        // 3. Classical-only algorithm label downgrade -> rejected.
        let mut downgrade = valid;
        downgrade.algorithm = "ed25519".into();
        let downgrade_bytes = serde_json::to_vec(&downgrade).unwrap();
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &downgrade_bytes,
                MACOS_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidManifestSignature(_))
        ));
    }

    #[test]
    fn rejects_downgrade_or_same_version() {
        let policy = test_policy();
        let (manifest_bytes, sig_bytes) = sign_json(&desktop_v040_manifest(), &primary_key());
        assert_eq!(
            verify_desktop_update(
                "0.4.0",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                MACOS_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::NotNewer)
        );
        assert_eq!(
            verify_desktop_update(
                "0.4.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                MACOS_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::NotNewer)
        );
    }

    #[test]
    fn rejects_unknown_key_tampered_manifest_and_empty_pin_list() {
        let policy = test_policy();
        let rogue_key = HybridSigningKey::from_seeds(&[0x99; 32], &[0x88; 32]);
        let (manifest_bytes, rogue_sig) = sign_json(&desktop_v040_manifest(), &rogue_key);
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &rogue_sig,
                MACOS_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::UnknownManifestKey)
        );

        let (mut tampered, valid_sig) = sign_json(&desktop_v040_manifest(), &primary_key());
        tampered.push(b' ');
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &tampered,
                &valid_sig,
                MACOS_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidManifestSignature(_))
        ));

        let empty_policy = TrustPolicy::with_manifest_pubkeys(vec![]);
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &valid_sig,
                MACOS_SIGSTORE,
                None,
                &empty_policy,
            ),
            Err(VerifyError::NoPinnedManifestKeys)
        );
    }

    #[test]
    fn rejects_swapped_platform_sigstore_bundle_and_bad_artifact_digest() {
        let policy = test_policy();
        let (manifest_bytes, sig_bytes) = sign_json(&desktop_v040_manifest(), &primary_key());

        // Linux Sigstore bundle presented for macOS target -> subject mismatch.
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                LINUX_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::ProvenanceMismatch(_))
        ));

        // Wrong downloaded file hash -> ArtifactDigestMismatch.
        let wrong_hash = [0xAA; 32];
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                MACOS_SIGSTORE,
                Some(&wrong_hash),
                &policy,
            ),
            Err(VerifyError::ArtifactDigestMismatch)
        );
    }

    #[test]
    fn rejects_tampered_rekor_checkpoint_set_merkle_proof_and_wrong_repo_policy() {
        let policy = test_policy();
        let (manifest_bytes, sig_bytes) = sign_json(&desktop_v040_manifest(), &primary_key());

        // 1. Tamper Rekor integratedTime -> SET verification fails.
        let mut bundle_val: serde_json::Value = serde_json::from_slice(MACOS_SIGSTORE).unwrap();
        bundle_val["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
            serde_json::json!("1797043813");
        let tampered_time = serde_json::to_vec(&bundle_val).unwrap();
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                &tampered_time,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidSigstore(_))
        ));

        // 2. Tamper Merkle inclusion proof hash -> root mismatch.
        let mut bundle_val2: serde_json::Value = serde_json::from_slice(MACOS_SIGSTORE).unwrap();
        bundle_val2["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"][0] =
            serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        let tampered_merkle = serde_json::to_vec(&bundle_val2).unwrap();
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                &tampered_merkle,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidSigstore(_))
        ));

        // 3. Tamper checkpoint envelope -> checkpoint sig fails.
        let mut bundle_val3: serde_json::Value = serde_json::from_slice(MACOS_SIGSTORE).unwrap();
        let env = bundle_val3["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
            ["checkpoint"]["envelope"]
            .as_str()
            .unwrap()
            .replace("rekor.sigstore.dev", "evil.sigstore.dev");
        bundle_val3["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]
            ["envelope"] = serde_json::json!(env);
        let tampered_cp = serde_json::to_vec(&bundle_val3).unwrap();
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                &tampered_cp,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidSigstore(_))
        ));

        // 4. Policy expecting a different repository -> Fulcio identity rejected.
        let mut wrong_repo = test_policy();
        wrong_repo.repo_owner = "someone-else".into();
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                MACOS_SIGSTORE,
                None,
                &wrong_repo,
            ),
            Err(VerifyError::ProvenanceMismatch(_))
        ));
    }

    #[test]
    fn rejects_duplicate_json_keys_in_manifest_and_sigstore() {
        let policy = test_policy();
        let dup_manifest = br#"{"schemaVersion":1,"schemaVersion":1}"#;
        let (_, sig_bytes) = sign_json(&desktop_v040_manifest(), &primary_key());
        assert!(verify_desktop_update(
            "0.3.1",
            DesktopTarget::MacosArm64,
            dup_manifest,
            &sig_bytes,
            MACOS_SIGSTORE,
            None,
            &policy,
        )
        .is_err());

        let (manifest_bytes, sig_bytes) = sign_json(&desktop_v040_manifest(), &primary_key());
        let dup_bundle = br#"{"mediaType":"a","mediaType":"b"}"#;
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest_bytes,
                &sig_bytes,
                dup_bundle,
                None,
                &policy,
            ),
            Err(VerifyError::InvalidSigstore(_))
        ));
    }

    #[test]
    fn desktop_target_ids_and_canonical_filenames_include_linux_appimage() {
        let v = Version(0, 4, 2);
        let cases = [
            (
                DesktopTarget::MacosArm64,
                "macos-arm64",
                "Open-Secret-Manager-0.4.2-macos-arm64.dmg",
                "Open-Secret-Manager-0.4.2-macos-arm64.dmg.sigstore.json",
            ),
            (
                DesktopTarget::LinuxAmd64,
                "linux-amd64",
                "Open-Secret-Manager-0.4.2-linux-amd64.deb",
                "Open-Secret-Manager-0.4.2-linux-amd64.deb.sigstore.json",
            ),
            (
                DesktopTarget::LinuxAmd64AppImage,
                "linux-amd64-appimage",
                "Open-Secret-Manager-0.4.2-linux-amd64.AppImage",
                "Open-Secret-Manager-0.4.2-linux-amd64.AppImage.sigstore.json",
            ),
            (
                DesktopTarget::WindowsX64,
                "windows-x64",
                "Open-Secret-Manager-0.4.2-windows-x64-setup.exe",
                "Open-Secret-Manager-0.4.2-windows-x64-setup.exe.sigstore.json",
            ),
        ];

        for (target, id, artifact, bundle) in cases {
            assert_eq!(target.id(), id);
            assert_eq!(DesktopTarget::from_id(id), Some(target));
            assert_eq!(target.expected_artifact_name(v), artifact);
            assert_eq!(target.expected_sigstore_bundle_name(v), bundle);
        }
        assert_eq!(DesktopTarget::from_id("linux-arm64"), None);
        assert_eq!(DesktopTarget::from_id("linux-amd64-AppImage"), None);
    }

    #[test]
    fn four_artifact_manifest_round_trips_and_enforces_appimage_provenance_isolation() {
        let policy = test_policy();
        let appimage_sha = "3333333333333333333333333333333333333333333333333333333333333333";

        let mut manifest_4 = desktop_v040_manifest();
        manifest_4.artifacts.insert(
            2,
            ManifestArtifact {
                name: "Open-Secret-Manager-0.4.0-linux-amd64.AppImage".into(),
                target: "linux-amd64-appimage".into(),
                sha256: appimage_sha.into(),
                size: 28_500_000,
            },
        );
        let (manifest_4_bytes, sig_4_bytes) = sign_json(&manifest_4, &primary_key());

        // Factor 1: 4-artifact manifest verifies cleanly and exposes all 4 targets.
        let verified_manifest =
            verify_manifest_signature(&manifest_4_bytes, &sig_4_bytes, &policy.manifest_pubkeys)
                .expect("4-artifact manifest should pass hybrid signature verification");
        assert_eq!(verified_manifest.manifest.artifacts.len(), 4);
        let appimage_entry = verified_manifest
            .manifest
            .artifact_by_target(DesktopTarget::LinuxAmd64AppImage.id())
            .expect("linux-amd64-appimage artifact should be present");
        assert_eq!(
            appimage_entry.name,
            "Open-Secret-Manager-0.4.0-linux-amd64.AppImage"
        );
        assert_eq!(appimage_entry.sha256, appimage_sha);

        // Existing real Sigstore bundles still pass 2-of-2 verification against the 4-artifact manifest.
        for (target, bundle, expected_sha) in [
            (DesktopTarget::MacosArm64, MACOS_SIGSTORE, V040_MACOS_SHA256),
            (DesktopTarget::LinuxAmd64, LINUX_SIGSTORE, V040_LINUX_SHA256),
            (
                DesktopTarget::WindowsX64,
                WINDOWS_SIGSTORE,
                V040_WINDOWS_SHA256,
            ),
        ] {
            let digest = hex_decode_exact::<32>(expected_sha).unwrap();
            let verified = verify_desktop_update(
                "0.3.1",
                target,
                &manifest_4_bytes,
                &sig_4_bytes,
                bundle,
                Some(&digest),
                &policy,
            )
            .expect("existing desktop targets must verify against 4-artifact manifest");
            assert_eq!(verified.artifact_sha256, expected_sha);
        }

        // Presenting the .deb Sigstore bundle for the .AppImage target must fail closed.
        let appimage_digest = hex_decode_exact::<32>(appimage_sha).unwrap();
        assert!(matches!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::LinuxAmd64AppImage,
                &manifest_4_bytes,
                &sig_4_bytes,
                LINUX_SIGSTORE,
                Some(&appimage_digest),
                &policy,
            ),
            Err(VerifyError::ProvenanceMismatch(_))
        ));

        // Wrong downloaded digest for .AppImage fails with ArtifactDigestMismatch.
        let wrong_digest = [0xBB; 32];
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::LinuxAmd64AppImage,
                &manifest_4_bytes,
                &sig_4_bytes,
                LINUX_SIGSTORE,
                Some(&wrong_digest),
                &policy,
            ),
            Err(VerifyError::ArtifactDigestMismatch)
        );

        // Requesting LinuxAmd64AppImage against a legacy 3-artifact manifest fails closed with ArtifactMissing.
        let (manifest_3_bytes, sig_3_bytes) = sign_json(&desktop_v040_manifest(), &primary_key());
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::LinuxAmd64AppImage,
                &manifest_3_bytes,
                &sig_3_bytes,
                LINUX_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::ArtifactMissing)
        );

        // Non-canonical filename under linux-amd64-appimage target is rejected as ArtifactMissing.
        let mut bad_name_manifest = manifest_4;
        bad_name_manifest.artifacts[2].name =
            "Open-Secret-Manager-0.4.0-linux-amd64.appimage".into();
        let (bad_bytes, bad_sig) = sign_json(&bad_name_manifest, &primary_key());
        assert_eq!(
            verify_desktop_update(
                "0.3.1",
                DesktopTarget::LinuxAmd64AppImage,
                &bad_bytes,
                &bad_sig,
                LINUX_SIGSTORE,
                None,
                &policy,
            ),
            Err(VerifyError::ArtifactMissing)
        );
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_never_pass_2of2(
            manifest in proptest::collection::vec(any::<u8>(), 0..512),
            sig in proptest::collection::vec(any::<u8>(), 0..256),
            bundle in proptest::collection::vec(any::<u8>(), 0..1024),
        ) {
            let policy = test_policy();
            let res = verify_desktop_update(
                "0.3.1",
                DesktopTarget::MacosArm64,
                &manifest,
                &sig,
                &bundle,
                None,
                &policy,
            );
            prop_assert!(res.is_err());
        }
    }
}
