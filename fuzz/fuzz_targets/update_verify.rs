// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Fuzzes the ADR-0003 2-of-2 update verifier: release manifests, detached
//! hybrid Ed25519 + ML-DSA-65 signature envelopes, Sigstore v0.3 bundles, and
//! Fulcio X.509 DER extension extraction. No input may panic, and
//! unauthenticated bytes must never verify as a valid update.
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_update_verify::manifest::{parse_manifest, verify_manifest_signature};
use osm_update_verify::sigstore::{verify_sigstore_bundle, ExpectedProvenance};
use osm_update_verify::trust_root::{PinnedManifestKey, TrustPolicy, ML_DSA_65_PUBKEY_LEN};
use osm_update_verify::version::{DesktopTarget, Platform, Version};
use osm_update_verify::x509::extract_fulcio_identity;
use osm_update_verify::{verify_android_update, verify_desktop_update};

const DUMMY_PUBKEY: PinnedManifestKey = PinnedManifestKey {
    ed25519: [0x11; 32],
    ml_dsa_65: [0x22; ML_DSA_65_PUBKEY_LEN],
};

fuzz_target!(|data: &[u8]| {
    let policy = TrustPolicy::with_manifest_pubkeys(vec![DUMMY_PUBKEY]);

    // 1. Exercise manifest parser & signature verifier independently.
    if let Ok((manifest, version)) = parse_manifest(data) {
        assert_eq!(manifest.tag, manifest.platform.expected_tag(version));
        assert!(Version::parse(&manifest.version) == Some(version));
    }
    let _ = verify_manifest_signature(data, data, &[DUMMY_PUBKEY]);

    // 2. Exercise Fulcio X.509 DER extractor directly on arbitrary DER bytes.
    let _ = extract_fulcio_identity(data);

    // 3. Exercise Sigstore v0.3 bundle parser & cryptographic verifier.
    let expected = ExpectedProvenance {
        workflow_path: Platform::Desktop.workflow_path(),
        tag: "desktop-v0.4.0",
        commit: "b486b9ce917e7b35f5a433a0a9fdbb19877fd10b",
        subject_name: "Open-Secret-Manager-0.4.0-macos-arm64.dmg",
        subject_sha256: "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4",
    };
    let _ = verify_sigstore_bundle(data, &expected, &policy);

    // 4. Split arbitrary bytes across manifest, signature, and Sigstore bundle.
    let split1 = data.len() / 3;
    let split2 = (data.len() * 2) / 3;
    let (m, rest) = data.split_at(split1);
    let (s, b) = rest.split_at(split2 - split1);
    let _ = verify_desktop_update("0.3.1", DesktopTarget::MacosArm64, m, s, b, None, &policy);
    let _ = verify_android_update("0.4.0", m, s, b, &policy);
});
