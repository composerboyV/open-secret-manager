// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use serde_json::json;

use super::*;
use crate::manifest::{sign_manifest_bytes, HybridSigningKey, ManifestArtifact, ReleaseManifest};
use crate::sigstore::tests::build_synthetic_ed25519_bundle;
use crate::trust_root::PINNED_ANDROID_SIGNING_CERT_SHA256;
use crate::version::{
    DesktopTarget, Platform, ANDROID_APK_TARGET, ANDROID_CONTENTS_FILENAME, ANDROID_CONTENTS_TARGET,
};

const TEST_COMMIT: &str = "b486b9ce917e7b35f5a433a0a9fdbb19877fd10b";
const TEST_APK_SHA256: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const TEST_CONTENTS_SHA256: &str =
    "2222222222222222222222222222222222222222222222222222222222222222";
const WRONG_CERT_SHA256: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn signing_key() -> HybridSigningKey {
    HybridSigningKey::from_seeds(&[0x19; 32], &[0x39; 32])
}

fn base_policy() -> TrustPolicy {
    TrustPolicy::with_manifest_pubkeys(vec![signing_key().public_key()])
}

fn sign_manifest(manifest: &ReleaseManifest) -> (Vec<u8>, Vec<u8>) {
    let bytes = serde_json::to_vec_pretty(manifest).unwrap();
    let sig = sign_manifest_bytes(&bytes, &signing_key(), [0x55; 32]).unwrap();
    let sig_bytes = serde_json::to_vec_pretty(&sig).unwrap();
    (bytes, sig_bytes)
}

fn android_manifest(version: &str, cert_sha: &str) -> ReleaseManifest {
    ReleaseManifest {
        schema_version: 1,
        platform: Platform::Android,
        version: version.into(),
        tag: format!("android-v{version}"),
        commit: TEST_COMMIT.into(),
        released_at: "2026-12-12T04:00:00Z".into(),
        android_signing_cert_sha256: Some(cert_sha.into()),
        artifacts: vec![
            ManifestArtifact {
                name: format!("Open-Secret-Manager-{version}-android-arm64.apk"),
                target: ANDROID_APK_TARGET.into(),
                sha256: TEST_APK_SHA256.into(),
                size: 18_500_000,
            },
            ManifestArtifact {
                name: ANDROID_CONTENTS_FILENAME.into(),
                target: ANDROID_CONTENTS_TARGET.into(),
                sha256: TEST_CONTENTS_SHA256.into(),
                size: 4_096,
            },
        ],
    }
}

fn android_statement_json(
    policy: &TrustPolicy,
    tag: &str,
    subject_name: &str,
    subject_sha: &str,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": subject_name,
            "digest": { "sha256": subject_sha }
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "workflow": {
                        "ref": format!("refs/tags/{tag}"),
                        "repository": policy.repo_uri(),
                        "path": Platform::Android.workflow_path()
                    }
                }
            }
        }
    }))
    .unwrap()
}

#[test]
fn verify_android_update_end_to_end_happy_path_and_all_rejection_branches() {
    let base = base_policy();
    let manifest = android_manifest("0.5.0", PINNED_ANDROID_SIGNING_CERT_SHA256);
    let (manifest_bytes, sig_bytes) = sign_manifest(&manifest);

    let stmt = android_statement_json(
        &base,
        "android-v0.5.0",
        ANDROID_CONTENTS_FILENAME,
        TEST_CONTENTS_SHA256,
    );
    let synth = build_synthetic_ed25519_bundle(
        &base,
        Platform::Android.workflow_path(),
        "android-v0.5.0",
        TEST_COMMIT,
        &stmt,
        true,
        false,
    );

    // 1. Happy path verifies both offline hybrid manifest signature and Android Sigstore attestation.
    let verified = verify_android_update(
        "0.4.0",
        &manifest_bytes,
        &sig_bytes,
        &synth.bundle_bytes,
        &synth.policy,
    )
    .expect("valid android release should verify");
    assert_eq!(verified.version, "0.5.0");
    assert_eq!(verified.tag, "android-v0.5.0");
    assert_eq!(verified.commit, TEST_COMMIT);
    assert_eq!(verified.released_at, "2026-12-12T04:00:00Z");
    assert_eq!(
        verified.release_url,
        "https://github.com/tksuns12/open-secret-manager/releases/tag/android-v0.5.0"
    );
    assert_eq!(
        verified.apk_name,
        "Open-Secret-Manager-0.5.0-android-arm64.apk"
    );
    assert_eq!(verified.apk_sha256, TEST_APK_SHA256);
    assert_eq!(verified.apk_size, 18_500_000);
    assert_eq!(verified.apk_contents_sha256, TEST_CONTENTS_SHA256);
    assert_eq!(
        verified.signing_cert_sha256,
        PINNED_ANDROID_SIGNING_CERT_SHA256
    );
    assert_eq!(verified.manifest_key_id, signing_key().key_id());
    assert_eq!(verified.rekor_log_index, synth.rekor_log_index);
    assert_eq!(verified.rekor_integrated_time, synth.integrated_time);

    // 2. InvalidCurrentVersion on both Android and Desktop verifiers.
    assert_eq!(
        verify_android_update(
            "0.4",
            &manifest_bytes,
            &sig_bytes,
            &synth.bundle_bytes,
            &synth.policy,
        ),
        Err(VerifyError::InvalidCurrentVersion)
    );
    assert_eq!(
        verify_desktop_update(
            "not-a-version",
            DesktopTarget::MacosArm64,
            &manifest_bytes,
            &sig_bytes,
            &synth.bundle_bytes,
            None,
            &synth.policy,
        ),
        Err(VerifyError::InvalidCurrentVersion)
    );

    // 3. Cross-platform confusion rejected on BOTH Desktop and Android verifiers.
    assert_eq!(
        verify_desktop_update(
            "0.4.0",
            DesktopTarget::MacosArm64,
            &manifest_bytes,
            &sig_bytes,
            &synth.bundle_bytes,
            None,
            &synth.policy,
        ),
        Err(VerifyError::PlatformMismatch)
    );
    let desktop_manifest = ReleaseManifest {
        schema_version: 1,
        platform: Platform::Desktop,
        version: "0.5.0".into(),
        tag: "desktop-v0.5.0".into(),
        commit: TEST_COMMIT.into(),
        released_at: "2026-12-12T04:00:00Z".into(),
        android_signing_cert_sha256: None,
        artifacts: vec![ManifestArtifact {
            name: "Open-Secret-Manager-0.5.0-macos-arm64.dmg".into(),
            target: "macos-arm64".into(),
            sha256: TEST_APK_SHA256.into(),
            size: 10_000_000,
        }],
    };
    let (desk_bytes, desk_sig) = sign_manifest(&desktop_manifest);
    assert_eq!(
        verify_android_update(
            "0.4.0",
            &desk_bytes,
            &desk_sig,
            &synth.bundle_bytes,
            &synth.policy,
        ),
        Err(VerifyError::PlatformMismatch)
    );

    // 4. NotNewer on Android (same version and higher installed version).
    assert_eq!(
        verify_android_update(
            "0.5.0",
            &manifest_bytes,
            &sig_bytes,
            &synth.bundle_bytes,
            &synth.policy,
        ),
        Err(VerifyError::NotNewer)
    );
    assert_eq!(
        verify_android_update(
            "0.6.0",
            &manifest_bytes,
            &sig_bytes,
            &synth.bundle_bytes,
            &synth.policy,
        ),
        Err(VerifyError::NotNewer)
    );

    // 5. AndroidCertMismatch when manifest pins an unexpected APK signing cert fingerprint.
    let wrong_cert_manifest = android_manifest("0.5.0", WRONG_CERT_SHA256);
    let (wc_bytes, wc_sig) = sign_manifest(&wrong_cert_manifest);
    assert_eq!(
        verify_android_update(
            "0.4.0",
            &wc_bytes,
            &wc_sig,
            &synth.bundle_bytes,
            &synth.policy
        ),
        Err(VerifyError::AndroidCertMismatch)
    );

    // 6. ArtifactMissing: missing APK artifact, non-canonical APK name, missing contents artifact.
    let mut no_apk = manifest.clone();
    no_apk.artifacts.retain(|a| a.target != ANDROID_APK_TARGET);
    let (no_apk_b, no_apk_s) = sign_manifest(&no_apk);
    assert_eq!(
        verify_android_update(
            "0.4.0",
            &no_apk_b,
            &no_apk_s,
            &synth.bundle_bytes,
            &synth.policy
        ),
        Err(VerifyError::ArtifactMissing)
    );

    let mut bad_apk_name = manifest.clone();
    bad_apk_name.artifacts[0].name = "Open-Secret-Manager-0.5.0-wrong.apk".into();
    let (bad_name_b, bad_name_s) = sign_manifest(&bad_apk_name);
    assert_eq!(
        verify_android_update(
            "0.4.0",
            &bad_name_b,
            &bad_name_s,
            &synth.bundle_bytes,
            &synth.policy,
        ),
        Err(VerifyError::ArtifactMissing)
    );

    let mut no_contents = manifest;
    no_contents
        .artifacts
        .retain(|a| a.target != ANDROID_CONTENTS_TARGET);
    let (no_c_b, no_c_s) = sign_manifest(&no_contents);
    assert_eq!(
        verify_android_update(
            "0.4.0",
            &no_c_b,
            &no_c_s,
            &synth.bundle_bytes,
            &synth.policy
        ),
        Err(VerifyError::ArtifactMissing)
    );
}

#[test]
#[ignore = "prints local release-mode verification latency benchmarks"]
fn bench_2of2_verification() {
    use std::hint::black_box;
    use std::time::Instant;

    const MACOS_SIGSTORE: &[u8] =
        include_bytes!("../fixtures/Open-Secret-Manager-0.4.0-macos-arm64.dmg.sigstore.json");
    const MACOS_SHA256: &str = "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4";

    let policy = base_policy();
    let manifest = ReleaseManifest {
        schema_version: 1,
        platform: Platform::Desktop,
        version: "0.4.0".into(),
        tag: "desktop-v0.4.0".into(),
        commit: TEST_COMMIT.into(),
        released_at: "2026-12-12T03:00:00Z".into(),
        android_signing_cert_sha256: None,
        artifacts: vec![ManifestArtifact {
            name: "Open-Secret-Manager-0.4.0-macos-arm64.dmg".into(),
            target: DesktopTarget::MacosArm64.id().into(),
            sha256: MACOS_SHA256.into(),
            size: 10_600_000,
        }],
    };
    let (manifest_bytes, sig_bytes) = sign_manifest(&manifest);
    let artifact_sha = crate::trust_root::hex_decode_exact::<32>(MACOS_SHA256).unwrap();
    let provenance = ExpectedProvenance {
        workflow_path: Platform::Desktop.workflow_path(),
        tag: "desktop-v0.4.0",
        commit: TEST_COMMIT,
        subject_name: "Open-Secret-Manager-0.4.0-macos-arm64.dmg",
        subject_sha256: MACOS_SHA256,
    };

    fn measure(label: &str, iters: usize, mut f: impl FnMut()) {
        for _ in 0..50 {
            f();
        }
        let mut samples = Vec::with_capacity(iters);
        for _ in 0..iters {
            let start = Instant::now();
            f();
            samples.push(start.elapsed().as_nanos() as u64);
        }
        samples.sort_unstable();
        let median_us = samples[iters / 2] as f64 / 1_000.0;
        let p95_us = samples[(iters * 95) / 100] as f64 / 1_000.0;
        let mean_us = (samples.iter().sum::<u64>() as f64 / iters as f64) / 1_000.0;
        println!(
            "{label}: median={median_us:.1} us, p95={p95_us:.1} us, mean={mean_us:.1} us (n={iters})"
        );
    }

    println!(
        "payload sizes: manifest={} B, manifest.sig={} B, sigstore.json={} B",
        manifest_bytes.len(),
        sig_bytes.len(),
        MACOS_SIGSTORE.len()
    );

    measure("factor1_ed25519_mldsa65_manifest", 1_000, || {
        let ok = verify_manifest_signature(
            black_box(&manifest_bytes),
            black_box(&sig_bytes),
            &policy.manifest_pubkeys,
        )
        .unwrap();
        black_box(ok);
    });

    measure("factor2_sigstore_v03_8step", 1_000, || {
        let ok = verify_sigstore_bundle(black_box(MACOS_SIGSTORE), &provenance, &policy).unwrap();
        black_box(ok);
    });

    measure("full_2of2_desktop_verify", 1_000, || {
        let ok = verify_desktop_update(
            "0.3.1",
            DesktopTarget::MacosArm64,
            black_box(&manifest_bytes),
            black_box(&sig_bytes),
            black_box(MACOS_SIGSTORE),
            Some(&artifact_sha),
            &policy,
        )
        .unwrap();
        black_box(ok);
    });
}
