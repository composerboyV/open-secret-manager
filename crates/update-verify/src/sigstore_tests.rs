// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;
use crate::trust_root::{RekorLogTrust, RekorPublicKey, SigstoreTrustRoot, TrustPolicy};

const MACOS_SIGSTORE: &[u8] =
    include_bytes!("../fixtures/Open-Secret-Manager-0.4.0-macos-arm64.dmg.sigstore.json");
const V040_COMMIT: &str = "b486b9ce917e7b35f5a433a0a9fdbb19877fd10b";
const V040_MACOS_SHA256: &str = "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4";

fn expected_macos() -> ExpectedProvenance<'static> {
    ExpectedProvenance {
        workflow_path: ".github/workflows/release-desktop.yml",
        tag: "desktop-v0.4.0",
        commit: V040_COMMIT,
        subject_name: "Open-Secret-Manager-0.4.0-macos-arm64.dmg",
        subject_sha256: V040_MACOS_SHA256,
    }
}

// ---------------------------------------------------------------------------
// Minimal DER X.509 v3 + synthetic Fulcio/Rekor v2 (Ed25519) bundle builder
// ---------------------------------------------------------------------------

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 4);
    out.push(tag);
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xFF {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        assert!(value.len() <= 0xFFFF);
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push((value.len() & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_bit_string(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8(text: &str) -> Vec<u8> {
    der_tlv(0x0C, text.as_bytes())
}

fn der_cn(cn: &str) -> Vec<u8> {
    let oid_cn = der_oid(&[0x55, 0x04, 0x03]);
    let val = der_utf8(cn);
    let atv = der_seq(&[&oid_cn, &val]);
    let rdn = der_tlv(0x31, &atv);
    der_seq(&[&rdn])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid_tlv = der_oid(oid);
    let val_tlv = der_octet(value);
    if critical {
        let crit = der_tlv(0x01, &[0xFF]);
        der_seq(&[&oid_tlv, &crit, &val_tlv])
    } else {
        der_seq(&[&oid_tlv, &val_tlv])
    }
}

fn ecdsa_sha256_alg() -> Vec<u8> {
    // 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    let oid = der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]);
    der_seq(&[&oid])
}

fn p256_spki(pub_point: &[u8]) -> Vec<u8> {
    // id-ecPublicKey (1.2.840.10045.2.1), prime256v1 (1.2.840.10045.3.1.7)
    let alg = der_seq(&[
        &der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        &der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let key = der_bit_string(0, pub_point);
    der_seq(&[&alg, &key])
}

fn sign_x509_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: Option<&str>,
    subject_pub: &[u8],
    extensions: &[Vec<u8>],
    issuer_key: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_int(&[2]));
    let serial_tlv = der_int(&[serial]);
    let alg = ecdsa_sha256_alg();
    let issuer = der_cn(issuer_cn);
    let validity = der_seq(&[
        &der_tlv(0x17, b"250101000000Z"),
        &der_tlv(0x17, b"350101000000Z"),
    ]);
    let subject = match subject_cn {
        Some(cn) => der_cn(cn),
        None => der_seq(&[]),
    };
    let spki = p256_spki(subject_pub);
    let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let exts_wrap = der_tlv(0xA3, &der_seq(&ext_refs));

    let tbs = der_seq(&[
        &version,
        &serial_tlv,
        &alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &exts_wrap,
    ]);
    let sig = issuer_key.sign(rng, &tbs).unwrap();
    let sig_bits = der_bit_string(0, sig.as_ref());
    der_seq(&[&tbs, &alg, &sig_bits])
}

fn fulcio_ext(suffix: u8, val: &str) -> Vec<u8> {
    let oid = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01, suffix];
    der_ext(&oid, false, &der_utf8(val))
}

fn encode_pem_cert(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        Base64::encode_string(der)
    )
}

pub(crate) struct SyntheticSigstore {
    pub policy: TrustPolicy,
    pub bundle_bytes: Vec<u8>,
    pub rekor_log_index: u64,
    pub integrated_time: u64,
}

/// Builds a complete, cryptographically valid Sigstore v0.3 bundle backed by a
/// synthetic P-256 Fulcio Root->Intermediate->Leaf chain and a Rekor v2 Ed25519
/// transparency log with a multi-leaf Merkle inclusion proof.
pub(crate) fn build_synthetic_ed25519_bundle(
    policy_base: &TrustPolicy,
    workflow_path: &str,
    tag: &str,
    commit: &str,
    statement_json: &[u8],
    include_oidc_extensions: bool,
    corrupt_dsse_sig: bool,
) -> SyntheticSigstore {
    let rng = SystemRandom::new();
    let gen = || {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
    };
    let root_kp = gen();
    let inter_kp = gen();
    let leaf_kp = gen();

    let oid_bc = [0x55, 0x1D, 0x13];
    let oid_ku = [0x55, 0x1D, 0x0F];
    let oid_eku = [0x55, 0x1D, 0x25];
    let oid_san = [0x55, 0x1D, 0x11];

    let root_exts = vec![
        der_ext(&oid_bc, true, &der_seq(&[&der_tlv(0x01, &[0xFF])])),
        der_ext(&oid_ku, true, &der_bit_string(2, &[0x04])),
    ];
    let root_der = sign_x509_cert(
        1,
        "test-fulcio-root",
        Some("test-fulcio-root"),
        root_kp.public_key().as_ref(),
        &root_exts,
        &root_kp,
        &rng,
    );

    let inter_exts = vec![
        der_ext(
            &oid_bc,
            true,
            &der_seq(&[&der_tlv(0x01, &[0xFF]), &der_int(&[0])]),
        ),
        der_ext(&oid_ku, true, &der_bit_string(2, &[0x04])),
        der_ext(&oid_eku, false, &der_seq(&[&der_oid(EKU_CODE_SIGNING)])),
    ];
    let inter_der = sign_x509_cert(
        2,
        "test-fulcio-root",
        Some("test-fulcio-inter"),
        inter_kp.public_key().as_ref(),
        &inter_exts,
        &root_kp,
        &rng,
    );

    let repo_uri = policy_base.repo_uri();
    let owner_uri = policy_base.owner_uri();
    let git_ref = format!("refs/tags/{tag}");
    let wf_uri = format!("{repo_uri}/{workflow_path}@{git_ref}");

    let mut leaf_exts = vec![
        der_ext(&oid_ku, true, &der_bit_string(7, &[0x80])),
        der_ext(&oid_eku, false, &der_seq(&[&der_oid(EKU_CODE_SIGNING)])),
    ];
    if include_oidc_extensions {
        leaf_exts.push(der_ext(
            &oid_san,
            false,
            &der_seq(&[&der_tlv(0x86, wf_uri.as_bytes())]),
        ));
        leaf_exts.push(fulcio_ext(8, &policy_base.oidc_issuer));
        leaf_exts.push(fulcio_ext(9, &wf_uri));
        leaf_exts.push(fulcio_ext(11, "github-hosted"));
        leaf_exts.push(fulcio_ext(12, &repo_uri));
        leaf_exts.push(fulcio_ext(13, commit));
        leaf_exts.push(fulcio_ext(14, &git_ref));
        leaf_exts.push(fulcio_ext(16, &owner_uri));
        leaf_exts.push(fulcio_ext(18, &wf_uri));
    }
    let leaf_der = sign_x509_cert(
        3,
        "test-fulcio-inter",
        None,
        leaf_kp.public_key().as_ref(),
        &leaf_exts,
        &inter_kp,
        &rng,
    );

    // DSSE PAE signature under leaf key.
    let pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE.as_bytes(), statement_json);
    let mut dsse_sig = leaf_kp.sign(&rng, &pae).unwrap().as_ref().to_vec();
    if corrupt_dsse_sig {
        let last = dsse_sig.len() - 1;
        dsse_sig[last] ^= 0x01;
    }
    let dsse_sig_b64 = Base64::encode_string(&dsse_sig);

    // Rekor canonicalizedBody (`dsse` 0.0.1).
    let payload_sha_hex = hex_encode(&Sha256::digest(statement_json));
    let leaf_pem_b64 = Base64::encode_string(encode_pem_cert(&leaf_der).as_bytes());
    let rekor_body = json!({
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "payloadHash": {
                "algorithm": "sha256",
                "value": payload_sha_hex
            },
            "signatures": [{
                "signature": dsse_sig_b64,
                "verifier": leaf_pem_b64
            }]
        }
    });
    let rekor_body_bytes = serde_json::to_vec(&rekor_body).unwrap();
    let rekor_body_b64 = Base64::encode_string(&rekor_body_bytes);

    // Synthetic Rekor v2 Ed25519 key & log ID.
    let rekor_sk = Ed25519SigningKey::from_bytes(&[0x77; 32]);
    let rekor_vk = rekor_sk.verifying_key().to_bytes();
    let rekor_log_id: [u8; 32] = Sha256::digest(rekor_vk).into();
    let origin_prefix = "log2025-test.rekor.sigstore.dev - ".to_owned();

    let rekor_log_index = 42u64;
    let integrated_time = 1_797_043_812u64;

    // Sign SET (inclusionPromise).
    let log_id_hex = hex_encode(&rekor_log_id);
    let canonical_set = format!(
        "{{\"body\":\"{rekor_body_b64}\",\"integratedTime\":{integrated_time},\"logID\":\"{log_id_hex}\",\"logIndex\":{rekor_log_index}}}"
    );
    let set_sig = rekor_sk.sign(canonical_set.as_bytes()).to_bytes();
    let set_sig_b64 = Base64::encode_string(&set_sig);

    // Build a 3-leaf Merkle proof where our entry is at index 2 (exercises right-most even leaf).
    let sibling = [0xABu8; 32];
    let root = compute_merkle_root(&rekor_body_bytes, 2, 3, &[sibling]).unwrap();
    let root_b64 = Base64::encode_string(&root);
    let note_body = format!("{origin_prefix}12345\n3\n{root_b64}");
    let signed_payload = format!("{note_body}\n");
    let cp_sig = rekor_sk.sign(signed_payload.as_bytes()).to_bytes();
    let mut sig_with_id = Vec::with_capacity(68);
    sig_with_id.extend_from_slice(&rekor_log_id[..4]);
    sig_with_id.extend_from_slice(&cp_sig);
    let cp_sig_b64 = Base64::encode_string(&sig_with_id);
    let envelope =
        format!("{note_body}\n\n\u{2014} log2025-test.rekor.sigstore.dev {cp_sig_b64}\n");

    let bundle = json!({
        "mediaType": SIGSTORE_BUNDLE_V03,
        "verificationMaterial": {
            "certificate": {
                "rawBytes": Base64::encode_string(&leaf_der)
            },
            "tlogEntries": [{
                "logIndex": rekor_log_index.to_string(),
                "logId": { "keyId": Base64::encode_string(&rekor_log_id) },
                "kindVersion": { "kind": "dsse", "version": "0.0.1" },
                "integratedTime": integrated_time.to_string(),
                "inclusionPromise": { "signedEntryTimestamp": set_sig_b64 },
                "inclusionProof": {
                    "logIndex": "2",
                    "rootHash": root_b64,
                    "treeSize": "3",
                    "hashes": [Base64::encode_string(&sibling)],
                    "checkpoint": { "envelope": envelope }
                },
                "canonicalizedBody": rekor_body_b64
            }]
        },
        "dsseEnvelope": {
            "payload": Base64::encode_string(statement_json),
            "payloadType": IN_TOTO_PAYLOAD_TYPE,
            "signatures": [{ "sig": dsse_sig_b64 }]
        }
    });

    let mut policy = policy_base.clone();
    policy.sigstore_root = SigstoreTrustRoot {
        fulcio_root_der: root_der,
        fulcio_intermediate_der: inter_der,
        rekor_logs: vec![RekorLogTrust {
            origin_prefix,
            log_id: rekor_log_id,
            key: RekorPublicKey::Ed25519(rekor_vk),
        }],
    };

    SyntheticSigstore {
        policy,
        bundle_bytes: serde_json::to_vec(&bundle).unwrap(),
        rekor_log_index,
        integrated_time,
    }
}

fn statement_json(
    stmt_type: &str,
    pred_type: &str,
    repo: &str,
    wf_path: &str,
    git_ref: &str,
    subject_name: &str,
    subject_sha: &str,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "_type": stmt_type,
        "subject": [{
            "name": subject_name,
            "digest": { "sha256": subject_sha }
        }],
        "predicateType": pred_type,
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "workflow": {
                        "ref": git_ref,
                        "repository": repo,
                        "path": wf_path
                    }
                }
            }
        }
    }))
    .unwrap()
}

// ---------------------------------------------------------------------------
// Direct unit tests for Sigstore verification branches
// ---------------------------------------------------------------------------

#[test]
fn verifies_synthetic_ed25519_rekor_v2_bundle_and_unknown_log_fallback() {
    let base_policy = TrustPolicy::production();
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let stmt = statement_json(
        IN_TOTO_STATEMENT_V1,
        SLSA_PROVENANCE_V1,
        &base_policy.repo_uri(),
        ".github/workflows/release-desktop.yml",
        "refs/tags/desktop-v0.5.0",
        "Open-Secret-Manager-0.5.0-macos-arm64.dmg",
        sha,
    );
    let synth = build_synthetic_ed25519_bundle(
        &base_policy,
        ".github/workflows/release-desktop.yml",
        "desktop-v0.5.0",
        V040_COMMIT,
        &stmt,
        true,
        false,
    );
    let expected = ExpectedProvenance {
        workflow_path: ".github/workflows/release-desktop.yml",
        tag: "desktop-v0.5.0",
        commit: V040_COMMIT,
        subject_name: "Open-Secret-Manager-0.5.0-macos-arm64.dmg",
        subject_sha256: sha,
    };

    // Direct Ed25519 Rekor v2 bundle succeeds.
    let verified = verify_sigstore_bundle(&synth.bundle_bytes, &expected, &synth.policy).unwrap();
    assert_eq!(verified.rekor_log_index, synth.rekor_log_index);
    assert_eq!(verified.integrated_time, synth.integrated_time);
    assert_eq!(verified.commit, V040_COMMIT);

    // Prepending an unrecognized Rekor log entry skips it (`continue`) and verifies the second.
    let mut val: Value = serde_json::from_slice(&synth.bundle_bytes).unwrap();
    let mut unknown_entry = val["verificationMaterial"]["tlogEntries"][0].clone();
    unknown_entry["logId"]["keyId"] = json!(Base64::encode_string(&[0xEEu8; 32]));
    val["verificationMaterial"]["tlogEntries"]
        .as_array_mut()
        .unwrap()
        .insert(0, unknown_entry);
    let with_unknown_first = serde_json::to_vec(&val).unwrap();
    assert!(verify_sigstore_bundle(&with_unknown_first, &expected, &synth.policy).is_ok());

    // Having ONLY the unknown Rekor log entry fails with "no transparency log entry matched".
    val["verificationMaterial"]["tlogEntries"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    let only_unknown = serde_json::to_vec(&val).unwrap();
    assert_eq!(
        verify_sigstore_bundle(&only_unknown, &expected, &synth.policy),
        Err(VerifyError::InvalidSigstore(
            "no transparency log entry matched a pinned Rekor key"
        ))
    );
}

#[test]
fn rejects_bundle_size_envelope_media_type_counts_and_base64_errors() {
    let policy = TrustPolicy::production();
    let expected = expected_macos();

    // Empty and oversized bundles.
    assert_eq!(
        verify_sigstore_bundle(&[], &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "Sigstore bundle size out of bounds"
        ))
    );
    let oversized = vec![b' '; MAX_SIGSTORE_BUNDLE_BYTES + 1];
    assert_eq!(
        verify_sigstore_bundle(&oversized, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "Sigstore bundle size out of bounds"
        ))
    );

    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_slice(MACOS_SIGSTORE).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };

    // Wrong mediaType.
    let bad_media =
        mutate(&|v| v["mediaType"] = json!("application/vnd.dev.sigstore.bundle+json;version=0.1"));
    assert_eq!(
        verify_sigstore_bundle(&bad_media, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "unsupported Sigstore bundle mediaType"
        ))
    );

    // Wrong DSSE payloadType.
    let bad_ptype = mutate(&|v| v["dsseEnvelope"]["payloadType"] = json!("application/json"));
    assert_eq!(
        verify_sigstore_bundle(&bad_ptype, &expected, &policy),
        Err(VerifyError::InvalidSigstore("unexpected DSSE payloadType"))
    );

    // Empty signatures & > MAX_DSSE_SIGNATURES.
    let empty_sigs = mutate(&|v| v["dsseEnvelope"]["signatures"] = json!([]));
    assert_eq!(
        verify_sigstore_bundle(&empty_sigs, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "unexpected DSSE signatures count"
        ))
    );
    let too_many_sigs = mutate(&|v| {
        let one = v["dsseEnvelope"]["signatures"][0].clone();
        v["dsseEnvelope"]["signatures"] = json!(vec![one; MAX_DSSE_SIGNATURES + 1]);
    });
    assert_eq!(
        verify_sigstore_bundle(&too_many_sigs, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "unexpected DSSE signatures count"
        ))
    );

    // Empty tlogEntries & > MAX_TLOG_ENTRIES.
    let empty_tlog = mutate(&|v| v["verificationMaterial"]["tlogEntries"] = json!([]));
    assert_eq!(
        verify_sigstore_bundle(&empty_tlog, &expected, &policy),
        Err(VerifyError::InvalidSigstore("unexpected tlogEntries count"))
    );
    let too_many_tlog = mutate(&|v| {
        let one = v["verificationMaterial"]["tlogEntries"][0].clone();
        v["verificationMaterial"]["tlogEntries"] = json!(vec![one; MAX_TLOG_ENTRIES + 1]);
    });
    assert_eq!(
        verify_sigstore_bundle(&too_many_tlog, &expected, &policy),
        Err(VerifyError::InvalidSigstore("unexpected tlogEntries count"))
    );

    // Bad base64 fields.
    let bad_cert_b64 =
        mutate(&|v| v["verificationMaterial"]["certificate"]["rawBytes"] = json!("***"));
    assert_eq!(
        verify_sigstore_bundle(&bad_cert_b64, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "invalid leaf certificate base64"
        ))
    );
    let bad_payload_b64 = mutate(&|v| v["dsseEnvelope"]["payload"] = json!("***"));
    assert_eq!(
        verify_sigstore_bundle(&bad_payload_b64, &expected, &policy),
        Err(VerifyError::InvalidSigstore("invalid DSSE payload base64"))
    );
    let bad_sig_b64 = mutate(&|v| v["dsseEnvelope"]["signatures"][0]["sig"] = json!("***"));
    assert_eq!(
        verify_sigstore_bundle(&bad_sig_b64, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "invalid DSSE signature base64"
        ))
    );
}

#[test]
fn rejects_tlog_entry_field_validation_and_checkpoint_mismatch_errors() {
    let policy = TrustPolicy::production();
    let expected = expected_macos();

    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_slice(MACOS_SIGSTORE).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };

    // Wrong kindVersion.
    let bad_kind = mutate(&|v| {
        v["verificationMaterial"]["tlogEntries"][0]["kindVersion"]["kind"] = json!("hashedrekord");
    });
    assert_eq!(
        verify_sigstore_bundle(&bad_kind, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "unsupported Rekor entry kind/version"
        ))
    );

    // Zero integratedTime.
    let zero_time = mutate(&|v| {
        v["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = json!("0");
    });
    assert_eq!(
        verify_sigstore_bundle(&zero_time, &expected, &policy),
        Err(VerifyError::InvalidSigstore("zero Rekor integratedTime"))
    );

    // Invalid chars in canonicalizedBody (and empty).
    let bad_body_chars = mutate(&|v| {
        v["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"] = json!("abc def!");
    });
    assert_eq!(
        verify_sigstore_bundle(&bad_body_chars, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "invalid characters in tlog canonicalizedBody"
        ))
    );

    // Missing inclusionPromise / inclusionProof.
    let no_promise = mutate(&|v| {
        v["verificationMaterial"]["tlogEntries"][0]["inclusionPromise"] = Value::Null;
    });
    assert_eq!(
        verify_sigstore_bundle(&no_promise, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "missing Rekor inclusionPromise (signedEntryTimestamp)"
        ))
    );
    let no_proof = mutate(&|v| {
        v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"] = Value::Null;
    });
    assert_eq!(
        verify_sigstore_bundle(&no_proof, &expected, &policy),
        Err(VerifyError::InvalidSigstore("missing Rekor inclusionProof"))
    );

    // Too many Merkle hashes (> MAX_MERKLE_HASHES).
    let too_many_hashes = mutate(&|v| {
        let h = Base64::encode_string(&[0u8; 32]);
        v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"] =
            json!(vec![h; MAX_MERKLE_HASHES + 1]);
    });
    assert_eq!(
        verify_sigstore_bundle(&too_many_hashes, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "too many hashes in Merkle inclusion proof"
        ))
    );

    // Checkpoint treeSize disagrees with inclusionProof.
    let cp_size_mismatch = mutate(&|v| {
        let env = v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]
            ["envelope"]
            .as_str()
            .unwrap()
            .replace("\n12755836\n", "\n12755837\n");
        v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
            json!(env);
    });
    assert_eq!(
        verify_sigstore_bundle(&cp_size_mismatch, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "checkpoint treeSize disagrees with inclusionProof"
        ))
    );

    // Checkpoint rootHash disagrees with inclusionProof.
    let cp_root_mismatch = mutate(&|v| {
        let fake_root = Base64::encode_string(&[0x11u8; 32]);
        let env = v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]
            ["envelope"]
            .as_str()
            .unwrap();
        let (body, sigs) = env.split_once("\n\n").unwrap();
        let mut lines: Vec<&str> = body.lines().collect();
        lines[2] = &fake_root;
        let new_env = format!("{}\n\n{sigs}", lines.join("\n"));
        v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
            json!(new_env);
    });
    assert_eq!(
        verify_sigstore_bundle(&cp_root_mismatch, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "checkpoint rootHash disagrees with inclusionProof"
        ))
    );

    // Checkpoint signature block exercises every skip branch (missing em-dash, no space,
    // invalid base64, wrong 4-byte logId prefix, wrong signature bytes) before failing closed.
    let bad_cp_sigs = mutate(&|v| {
        let env = v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]
            ["envelope"]
            .as_str()
            .unwrap();
        let (body, _) = env.split_once("\n\n").unwrap();
        let wrong_prefix = Base64::encode_string(&[0u8; 20]);
        let mut right_prefix_bad_sig = Vec::new();
        right_prefix_bad_sig.extend_from_slice(&crate::trust_root::REKOR_V1_LOG_ID[..4]);
        right_prefix_bad_sig.extend_from_slice(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        let bad_sig_b64 = Base64::encode_string(&right_prefix_bad_sig);
        let sig_block = format!(
            "not-a-sig-line\n\u{2014} nospacehere\n\u{2014} rekor.sigstore.dev !!!notb64!!!\n\u{2014} rekor.sigstore.dev {wrong_prefix}\n\u{2014} rekor.sigstore.dev {bad_sig_b64}\n"
        );
        v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
            json!(format!("{body}\n\n{sig_block}"));
    });
    assert_eq!(
        verify_sigstore_bundle(&bad_cp_sigs, &expected, &policy),
        Err(VerifyError::InvalidSigstore(
            "Rekor checkpoint signature verification failed"
        ))
    );
}

#[test]
fn rejects_bad_statement_type_workflow_params_missing_oidc_and_corrupt_dsse_sig() {
    let base_policy = TrustPolicy::production();
    let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let expected = ExpectedProvenance {
        workflow_path: ".github/workflows/release-desktop.yml",
        tag: "desktop-v0.5.0",
        commit: V040_COMMIT,
        subject_name: "Open-Secret-Manager-0.5.0-macos-arm64.dmg",
        subject_sha256: sha,
    };

    // 1. Wrong in-toto statementType / predicateType.
    let bad_stmt = statement_json(
        "https://in-toto.io/Statement/v0.1",
        SLSA_PROVENANCE_V1,
        &base_policy.repo_uri(),
        ".github/workflows/release-desktop.yml",
        "refs/tags/desktop-v0.5.0",
        "Open-Secret-Manager-0.5.0-macos-arm64.dmg",
        sha,
    );
    let synth_bad_stmt = build_synthetic_ed25519_bundle(
        &base_policy,
        ".github/workflows/release-desktop.yml",
        "desktop-v0.5.0",
        V040_COMMIT,
        &bad_stmt,
        true,
        false,
    );
    assert_eq!(
        verify_sigstore_bundle(
            &synth_bad_stmt.bundle_bytes,
            &expected,
            &synth_bad_stmt.policy
        ),
        Err(VerifyError::InvalidSigstore(
            "statement is not in-toto v1 / SLSA provenance v1"
        ))
    );

    // 2. Fulcio cert matches, but SLSA workflow parameters in statement disagree.
    let bad_wf_stmt = statement_json(
        IN_TOTO_STATEMENT_V1,
        SLSA_PROVENANCE_V1,
        &base_policy.repo_uri(),
        ".github/workflows/other.yml",
        "refs/tags/desktop-v0.5.0",
        "Open-Secret-Manager-0.5.0-macos-arm64.dmg",
        sha,
    );
    let synth_bad_wf = build_synthetic_ed25519_bundle(
        &base_policy,
        ".github/workflows/release-desktop.yml",
        "desktop-v0.5.0",
        V040_COMMIT,
        &bad_wf_stmt,
        true,
        false,
    );
    assert_eq!(
        verify_sigstore_bundle(&synth_bad_wf.bundle_bytes, &expected, &synth_bad_wf.policy),
        Err(VerifyError::ProvenanceMismatch(
            "SLSA workflow parameters do not match expected release"
        ))
    );

    // 3. Valid Fulcio chain without OIDC extensions -> missing or invalid Fulcio OIDC extensions.
    let valid_stmt = statement_json(
        IN_TOTO_STATEMENT_V1,
        SLSA_PROVENANCE_V1,
        &base_policy.repo_uri(),
        ".github/workflows/release-desktop.yml",
        "refs/tags/desktop-v0.5.0",
        "Open-Secret-Manager-0.5.0-macos-arm64.dmg",
        sha,
    );
    let synth_no_oidc = build_synthetic_ed25519_bundle(
        &base_policy,
        ".github/workflows/release-desktop.yml",
        "desktop-v0.5.0",
        V040_COMMIT,
        &valid_stmt,
        false,
        false,
    );
    assert_eq!(
        verify_sigstore_bundle(
            &synth_no_oidc.bundle_bytes,
            &expected,
            &synth_no_oidc.policy
        ),
        Err(VerifyError::InvalidSigstore(
            "missing or invalid Fulcio OIDC extensions"
        ))
    );

    // 4. Valid Rekor + Fulcio cert + OIDC, but DSSE signature itself is corrupt.
    let synth_bad_dsse = build_synthetic_ed25519_bundle(
        &base_policy,
        ".github/workflows/release-desktop.yml",
        "desktop-v0.5.0",
        V040_COMMIT,
        &valid_stmt,
        true,
        true,
    );
    assert_eq!(
        verify_sigstore_bundle(
            &synth_bad_dsse.bundle_bytes,
            &expected,
            &synth_bad_dsse.policy
        ),
        Err(VerifyError::InvalidSigstore(
            "DSSE signature verification failed"
        ))
    );
}

#[test]
fn merkle_root_rekor_dsse_body_pem_and_strict_u64_unit_edge_cases() {
    // compute_merkle_root bounds and proof length mismatches.
    assert_eq!(
        compute_merkle_root(b"leaf", 0, 0, &[]),
        Err(VerifyError::InvalidSigstore(
            "Merkle logIndex out of bounds"
        ))
    );
    assert_eq!(
        compute_merkle_root(b"leaf", 3, 3, &[]),
        Err(VerifyError::InvalidSigstore(
            "Merkle logIndex out of bounds"
        ))
    );
    assert_eq!(
        compute_merkle_root(b"leaf", 0, 1, &[[1u8; 32]]),
        Err(VerifyError::InvalidSigstore(
            "extra hashes in Merkle inclusion proof"
        ))
    );
    assert_eq!(
        compute_merkle_root(b"leaf", 0, 4, &[[1u8; 32]]),
        Err(VerifyError::InvalidSigstore(
            "incomplete Merkle inclusion proof"
        ))
    );
    // Single-leaf tree succeeds with empty hashes.
    let leaf_hash: [u8; 32] = {
        let mut h = Sha256::new();
        h.update([0x00]);
        h.update(b"only-leaf");
        h.finalize().into()
    };
    assert_eq!(
        compute_merkle_root(b"only-leaf", 0, 1, &[]).unwrap(),
        leaf_hash
    );

    // verify_rekor_dsse_body error branches.
    let payload = b"{\"hello\":1}";
    let payload_hash = hex_encode(&Sha256::digest(payload));
    let leaf_der = b"fake-cert-der";
    let good_sig = "AAAA";

    let bad_kind_body = serde_json::to_vec(&json!({
        "apiVersion": "0.0.2",
        "kind": "dsse",
        "spec": {
            "payloadHash": { "algorithm": "sha256", "value": payload_hash },
            "signatures": []
        }
    }))
    .unwrap();
    assert_eq!(
        verify_rekor_dsse_body(&bad_kind_body, payload, good_sig, leaf_der),
        Err(VerifyError::InvalidSigstore(
            "unexpected Rekor canonicalizedBody kind or apiVersion"
        ))
    );

    let bad_hash_body = serde_json::to_vec(&json!({
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "payloadHash": { "algorithm": "sha512", "value": payload_hash },
            "signatures": []
        }
    }))
    .unwrap();
    assert_eq!(
        verify_rekor_dsse_body(&bad_hash_body, payload, good_sig, leaf_der),
        Err(VerifyError::InvalidSigstore(
            "Rekor entry payloadHash does not match DSSE payload"
        ))
    );

    // Signatures list exercises mismatched sig, bad verifier base64, bad PEM, and wrong cert DER.
    let wrong_cert_pem = Base64::encode_string(encode_pem_cert(b"other-cert").as_bytes());
    let bad_pem = Base64::encode_string(b"not a pem block");
    let unmatched_sigs_body = serde_json::to_vec(&json!({
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "payloadHash": { "algorithm": "sha256", "value": payload_hash },
            "signatures": [
                { "signature": "DIFFERENT", "verifier": wrong_cert_pem },
                { "signature": good_sig, "verifier": "!!!not-b64!!!" },
                { "signature": good_sig, "verifier": bad_pem },
                { "signature": good_sig, "verifier": wrong_cert_pem }
            ]
        }
    }))
    .unwrap();
    assert_eq!(
        verify_rekor_dsse_body(&unmatched_sigs_body, payload, good_sig, leaf_der),
        Err(VerifyError::InvalidSigstore(
            "Rekor entry signature or verifier certificate does not match bundle"
        ))
    );

    // decode_pem_certificate rejects illegal characters inside PEM body.
    let bad_char_pem = b"-----BEGIN CERTIFICATE-----\nAAAA!BBB\n-----END CERTIFICATE-----";
    assert!(decode_pem_certificate(bad_char_pem).is_err());

    // parse_u64_strict edge cases.
    assert_eq!(parse_u64_strict(""), None);
    assert_eq!(parse_u64_strict("12x"), None);
    assert_eq!(parse_u64_strict("01"), None);
    assert_eq!(parse_u64_strict("0"), Some(0));
    assert_eq!(parse_u64_strict("999999999999999999999999"), None);

    // verify_rekor_sig with Ed25519 rejects wrong signature length and bad signature bytes.
    let sk = Ed25519SigningKey::from_bytes(&[0x55; 32]);
    let trust = RekorLogTrust {
        origin_prefix: "test - ".into(),
        log_id: [0u8; 32],
        key: RekorPublicKey::Ed25519(sk.verifying_key().to_bytes()),
    };
    let sig = sk.sign(b"msg").to_bytes();
    assert!(verify_rekor_sig(&trust, b"msg", &sig).is_ok());
    assert!(verify_rekor_sig(&trust, b"msg", &sig[..63]).is_err());
    assert!(verify_rekor_sig(&trust, b"other", &sig).is_err());
}
