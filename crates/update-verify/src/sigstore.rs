// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Offline Sigstore v0.3 bundle verification (`application/vnd.dev.sigstore.bundle.v0.3+json`).
//!
//! Verifies:
//! 1. Rekor transparency log checkpoint signature (ECDSA P-256 or Ed25519) under pinned Rekor key.
//! 2. RFC 6962 Merkle inclusion proof from `canonicalizedBody` to the signed checkpoint root.
//! 3. Rekor `inclusionPromise.signedEntryTimestamp` (SET) binding `integratedTime` cryptographically.
//! 4. `canonicalizedBody` (`dsse` 0.0.1) binding the DSSE payload SHA-256, DSSE signature, and leaf cert.
//! 5. Fulcio X.509 certificate chain (`root -> intermediate -> leaf`), EKU `id-kp-codeSigning`, and
//!    validity window at Rekor `integratedTime` via `rustls-webpki`.
//! 6. Fulcio V2 OIDC extensions and single SAN URI matching repository, owner, workflow, tag, commit,
//!    and `github-hosted` runner environment.
//! 7. DSSE PAE ECDSA P-256 signature under the verified Fulcio leaf certificate.
//! 8. in-toto v1 / SLSA v1 statement matching expected artifact name, SHA-256 digest, and workflow.

use std::time::Duration;

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};

use crate::strict_json::parse_strict_json;
use crate::trust_root::{hex_decode_exact, hex_encode, RekorLogTrust, RekorPublicKey, TrustPolicy};
use crate::x509::extract_fulcio_identity;
use crate::VerifyError;

/// Maximum accepted `.sigstore.json` bundle size (256 KiB).
pub const MAX_SIGSTORE_BUNDLE_BYTES: usize = 256 * 1024;
const MAX_TLOG_ENTRIES: usize = 8;
const MAX_MERKLE_HASHES: usize = 64;
const MAX_DSSE_SIGNATURES: usize = 4;

const SIGSTORE_BUNDLE_V03: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

/// DER-encoded OID `1.3.6.1.5.5.7.3.3` (`id-kp-codeSigning`).
const EKU_CODE_SIGNING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];

/// Expected provenance identity and artifact binding for Factor 2 verification.
#[derive(Debug, Clone)]
pub struct ExpectedProvenance<'a> {
    pub workflow_path: &'a str,
    pub tag: &'a str,
    pub commit: &'a str,
    pub subject_name: &'a str,
    pub subject_sha256: &'a str,
}

/// Verified metadata extracted from a Sigstore SLSA v1 bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSigstore {
    pub rekor_log_index: u64,
    pub integrated_time: u64,
    pub san_uri: String,
    pub commit: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigstoreBundle {
    media_type: String,
    verification_material: VerificationMaterial,
    dsse_envelope: DsseEnvelope,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationMaterial {
    certificate: DerCertificateField,
    tlog_entries: Vec<TlogEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DerCertificateField {
    raw_bytes: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogEntry {
    log_index: String,
    log_id: LogIdField,
    kind_version: KindVersion,
    integrated_time: String,
    inclusion_promise: Option<InclusionPromise>,
    inclusion_proof: Option<InclusionProof>,
    canonicalized_body: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogIdField {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KindVersion {
    kind: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionPromise {
    signed_entry_timestamp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionProof {
    log_index: String,
    root_hash: String,
    tree_size: String,
    hashes: Vec<String>,
    checkpoint: CheckpointField,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointField {
    envelope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsseEnvelope {
    payload: String,
    payload_type: String,
    signatures: Vec<DsseSignature>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsseSignature {
    sig: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RekorDsseBody {
    api_version: String,
    kind: String,
    spec: RekorDsseSpec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RekorDsseSpec {
    payload_hash: RekorHash,
    signatures: Vec<RekorDsseSig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RekorHash {
    algorithm: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RekorDsseSig {
    signature: String,
    verifier: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InTotoStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<InTotoSubject>,
    predicate_type: String,
    predicate: SlsaPredicate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InTotoSubject {
    name: String,
    digest: SubjectDigest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubjectDigest {
    sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlsaPredicate {
    build_definition: BuildDefinition,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BuildDefinition {
    external_parameters: ExternalParameters,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExternalParameters {
    workflow: WorkflowParameters,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkflowParameters {
    #[serde(rename = "ref")]
    git_ref: String,
    repository: String,
    path: String,
}

/// Verifies Factor 2: a complete offline Sigstore v0.3 SLSA v1 provenance
/// bundle against `expected` and the compile-time pinned `policy`.
pub fn verify_sigstore_bundle(
    bundle_bytes: &[u8],
    expected: &ExpectedProvenance<'_>,
    policy: &TrustPolicy,
) -> Result<VerifiedSigstore, VerifyError> {
    if bundle_bytes.is_empty() || bundle_bytes.len() > MAX_SIGSTORE_BUNDLE_BYTES {
        return Err(VerifyError::InvalidSigstore(
            "Sigstore bundle size out of bounds",
        ));
    }

    let bundle: SigstoreBundle = parse_strict_json(bundle_bytes)
        .map_err(|_| VerifyError::InvalidSigstore("malformed Sigstore bundle JSON"))?;

    if bundle.media_type != SIGSTORE_BUNDLE_V03 {
        return Err(VerifyError::InvalidSigstore(
            "unsupported Sigstore bundle mediaType",
        ));
    }
    if bundle.dsse_envelope.payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(VerifyError::InvalidSigstore("unexpected DSSE payloadType"));
    }
    if bundle.dsse_envelope.signatures.is_empty()
        || bundle.dsse_envelope.signatures.len() > MAX_DSSE_SIGNATURES
    {
        return Err(VerifyError::InvalidSigstore(
            "unexpected DSSE signatures count",
        ));
    }
    if bundle.verification_material.tlog_entries.is_empty()
        || bundle.verification_material.tlog_entries.len() > MAX_TLOG_ENTRIES
    {
        return Err(VerifyError::InvalidSigstore("unexpected tlogEntries count"));
    }

    let leaf_cert_der = Base64::decode_vec(&bundle.verification_material.certificate.raw_bytes)
        .map_err(|_| VerifyError::InvalidSigstore("invalid leaf certificate base64"))?;
    let dsse_payload_bytes = Base64::decode_vec(&bundle.dsse_envelope.payload)
        .map_err(|_| VerifyError::InvalidSigstore("invalid DSSE payload base64"))?;
    let dsse_sig_b64 = &bundle.dsse_envelope.signatures[0].sig;
    let dsse_sig_bytes = Base64::decode_vec(dsse_sig_b64)
        .map_err(|_| VerifyError::InvalidSigstore("invalid DSSE signature base64"))?;

    // Step 1-4: Verify Rekor transparency log inclusion proof, checkpoint, SET, and body binding.
    let (rekor_log_index, integrated_time) = verify_tlog_entries(
        &bundle.verification_material.tlog_entries,
        &dsse_payload_bytes,
        dsse_sig_b64,
        &leaf_cert_der,
        policy,
    )?;

    // Step 5: Verify Fulcio X.509 certificate chain & EKU at Rekor integratedTime.
    let root_der = CertificateDer::from(policy.sigstore_root.fulcio_root_der.as_slice());
    let inter_der = CertificateDer::from(policy.sigstore_root.fulcio_intermediate_der.as_slice());
    let leaf_der = CertificateDer::from(leaf_cert_der.as_slice());

    let trust_anchor = anchor_from_trusted_cert(&root_der)
        .map_err(|_| VerifyError::InvalidSigstore("invalid pinned Fulcio root anchor"))?;
    let end_entity = EndEntityCert::try_from(&leaf_der)
        .map_err(|_| VerifyError::InvalidSigstore("malformed Fulcio leaf certificate"))?;

    let chain_algs = &[
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P384_SHA384,
    ];
    end_entity
        .verify_for_usage(
            chain_algs,
            &[trust_anchor],
            &[inter_der],
            UnixTime::since_unix_epoch(Duration::from_secs(integrated_time)),
            KeyUsage::required(EKU_CODE_SIGNING),
            None,
            None,
        )
        .map_err(|_| VerifyError::InvalidSigstore("Fulcio X.509 chain verification failed"))?;

    // Step 6: Extract and enforce Fulcio V2 OIDC extensions and single SAN URI.
    let identity = extract_fulcio_identity(&leaf_cert_der)
        .map_err(|_| VerifyError::InvalidSigstore("missing or invalid Fulcio OIDC extensions"))?;

    let expected_repo_uri = policy.repo_uri();
    let expected_owner_uri = policy.owner_uri();
    let expected_ref = format!("refs/tags/{}", expected.tag);
    let expected_workflow_uri = format!(
        "{}/{}@{}",
        expected_repo_uri, expected.workflow_path, expected_ref
    );

    if identity.issuer_v2 != policy.oidc_issuer
        || identity.san_uri != expected_workflow_uri
        || identity.build_signer_uri != expected_workflow_uri
        || identity.build_config_uri != expected_workflow_uri
        || identity.runner_environment != "github-hosted"
        || identity.source_repository_uri != expected_repo_uri
        || identity.source_repository_owner_uri != expected_owner_uri
        || identity.source_repository_ref != expected_ref
        || identity.source_repository_digest != expected.commit
    {
        return Err(VerifyError::ProvenanceMismatch(
            "Fulcio certificate identity does not match expected workflow, tag, or commit",
        ));
    }

    // Step 7: Verify DSSE PAE ECDSA P-256 signature under the verified Fulcio leaf certificate.
    let pae = dsse_pae(
        bundle.dsse_envelope.payload_type.as_bytes(),
        &dsse_payload_bytes,
    );
    end_entity
        .verify_signature(webpki::ring::ECDSA_P256_SHA256, &pae, &dsse_sig_bytes)
        .map_err(|_| VerifyError::InvalidSigstore("DSSE signature verification failed"))?;

    // Step 8: Parse and verify the SLSA v1 in-toto statement and artifact digest.
    let statement: InTotoStatement = parse_strict_json(&dsse_payload_bytes)
        .map_err(|_| VerifyError::InvalidSigstore("malformed in-toto statement JSON"))?;
    if statement.statement_type != IN_TOTO_STATEMENT_V1
        || statement.predicate_type != SLSA_PROVENANCE_V1
    {
        return Err(VerifyError::InvalidSigstore(
            "statement is not in-toto v1 / SLSA provenance v1",
        ));
    }
    let wf = &statement
        .predicate
        .build_definition
        .external_parameters
        .workflow;
    if wf.repository != expected_repo_uri
        || wf.path != expected.workflow_path
        || wf.git_ref != expected_ref
    {
        return Err(VerifyError::ProvenanceMismatch(
            "SLSA workflow parameters do not match expected release",
        ));
    }
    let subject_matched = statement.subject.iter().any(|subj| {
        subj.name == expected.subject_name
            && subj
                .digest
                .sha256
                .eq_ignore_ascii_case(expected.subject_sha256)
            && hex_decode_exact::<32>(&subj.digest.sha256).is_some()
    });
    if !subject_matched {
        return Err(VerifyError::ProvenanceMismatch(
            "SLSA statement subject name or SHA-256 does not match artifact",
        ));
    }

    Ok(VerifiedSigstore {
        rekor_log_index,
        integrated_time,
        san_uri: identity.san_uri,
        commit: identity.source_repository_digest,
    })
}

fn verify_tlog_entries(
    entries: &[TlogEntry],
    dsse_payload_bytes: &[u8],
    dsse_sig_b64: &str,
    leaf_cert_der: &[u8],
    policy: &TrustPolicy,
) -> Result<(u64, u64), VerifyError> {
    for entry in entries {
        let log_id_bytes = Base64::decode_vec(&entry.log_id.key_id)
            .map_err(|_| VerifyError::InvalidSigstore("invalid tlog logId base64"))?;
        let log_id: [u8; 32] = log_id_bytes
            .try_into()
            .map_err(|_| VerifyError::InvalidSigstore("tlog logId must be 32 bytes"))?;
        let Some(rekor_trust) = policy.sigstore_root.find_rekor_log(&log_id) else {
            continue;
        };

        if entry.kind_version.kind != "dsse" || entry.kind_version.version != "0.0.1" {
            return Err(VerifyError::InvalidSigstore(
                "unsupported Rekor entry kind/version",
            ));
        }

        let log_index = parse_u64_strict(&entry.log_index)
            .ok_or(VerifyError::InvalidSigstore("invalid tlog logIndex"))?;
        let integrated_time = parse_u64_strict(&entry.integrated_time)
            .ok_or(VerifyError::InvalidSigstore("invalid tlog integratedTime"))?;
        if integrated_time == 0 {
            return Err(VerifyError::InvalidSigstore("zero Rekor integratedTime"));
        }

        // Reject any non-base64 chars in canonicalizedBody before using it in SET canonical JSON.
        if entry.canonicalized_body.is_empty()
            || !entry
                .canonicalized_body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Err(VerifyError::InvalidSigstore(
                "invalid characters in tlog canonicalizedBody",
            ));
        }
        let body_bytes = Base64::decode_vec(&entry.canonicalized_body)
            .map_err(|_| VerifyError::InvalidSigstore("invalid canonicalizedBody base64"))?;

        // Require and verify Rekor SET (inclusionPromise) so integratedTime is cryptographically signed.
        let promise = entry
            .inclusion_promise
            .as_ref()
            .ok_or(VerifyError::InvalidSigstore(
                "missing Rekor inclusionPromise (signedEntryTimestamp)",
            ))?;
        verify_rekor_set(
            rekor_trust,
            &entry.canonicalized_body,
            integrated_time,
            &log_id,
            log_index,
            &promise.signed_entry_timestamp,
        )?;

        // Require and verify Rekor Merkle inclusionProof + signed checkpoint.
        let proof = entry
            .inclusion_proof
            .as_ref()
            .ok_or(VerifyError::InvalidSigstore("missing Rekor inclusionProof"))?;
        verify_rekor_inclusion_proof(rekor_trust, &body_bytes, proof)?;

        // Verify canonicalizedBody binds the exact DSSE payload hash, signature, and leaf cert.
        verify_rekor_dsse_body(&body_bytes, dsse_payload_bytes, dsse_sig_b64, leaf_cert_der)?;

        return Ok((log_index, integrated_time));
    }

    Err(VerifyError::InvalidSigstore(
        "no transparency log entry matched a pinned Rekor key",
    ))
}

fn verify_rekor_set(
    rekor_trust: &RekorLogTrust,
    body_b64: &str,
    integrated_time: u64,
    log_id: &[u8; 32],
    log_index: u64,
    set_sig_b64: &str,
) -> Result<(), VerifyError> {
    let set_sig = Base64::decode_vec(set_sig_b64)
        .map_err(|_| VerifyError::InvalidSigstore("invalid Rekor SET base64"))?;
    let log_id_hex = hex_encode(log_id);
    // RFC 8785 canonical JSON with sorted keys and ASCII-only values.
    let canonical = format!(
        "{{\"body\":\"{body_b64}\",\"integratedTime\":{integrated_time},\"logID\":\"{log_id_hex}\",\"logIndex\":{log_index}}}"
    );
    verify_rekor_sig(rekor_trust, canonical.as_bytes(), &set_sig)
        .map_err(|_| VerifyError::InvalidSigstore("Rekor SET signature verification failed"))
}

fn verify_rekor_inclusion_proof(
    rekor_trust: &RekorLogTrust,
    leaf_bytes: &[u8],
    proof: &InclusionProof,
) -> Result<(), VerifyError> {
    let proof_index = parse_u64_strict(&proof.log_index).ok_or(VerifyError::InvalidSigstore(
        "invalid inclusionProof logIndex",
    ))?;
    let tree_size = parse_u64_strict(&proof.tree_size).ok_or(VerifyError::InvalidSigstore(
        "invalid inclusionProof treeSize",
    ))?;
    let expected_root: [u8; 32] = Base64::decode_vec(&proof.root_hash)
        .map_err(|_| VerifyError::InvalidSigstore("invalid inclusionProof rootHash base64"))?
        .try_into()
        .map_err(|_| VerifyError::InvalidSigstore("inclusionProof rootHash must be 32 bytes"))?;

    if proof.hashes.len() > MAX_MERKLE_HASHES {
        return Err(VerifyError::InvalidSigstore(
            "too many hashes in Merkle inclusion proof",
        ));
    }
    let mut hashes = Vec::with_capacity(proof.hashes.len());
    for h_b64 in &proof.hashes {
        let h: [u8; 32] = Base64::decode_vec(h_b64)
            .map_err(|_| VerifyError::InvalidSigstore("invalid Merkle proof hash base64"))?
            .try_into()
            .map_err(|_| VerifyError::InvalidSigstore("Merkle proof hash must be 32 bytes"))?;
        hashes.push(h);
    }

    // Parse and verify signed-note checkpoint envelope.
    let (note_body, sig_block) = proof
        .checkpoint
        .envelope
        .split_once("\n\n")
        .ok_or(VerifyError::InvalidSigstore("malformed Rekor checkpoint"))?;
    let mut lines = note_body.lines();
    let origin = lines
        .next()
        .ok_or(VerifyError::InvalidSigstore("missing checkpoint origin"))?;
    let cp_size_str = lines
        .next()
        .ok_or(VerifyError::InvalidSigstore("missing checkpoint treeSize"))?;
    let cp_root_b64 = lines
        .next()
        .ok_or(VerifyError::InvalidSigstore("missing checkpoint rootHash"))?;
    if !origin.starts_with(&rekor_trust.origin_prefix) {
        return Err(VerifyError::InvalidSigstore(
            "Rekor checkpoint origin does not match pinned log",
        ));
    }
    let cp_size = parse_u64_strict(cp_size_str)
        .ok_or(VerifyError::InvalidSigstore("invalid checkpoint treeSize"))?;
    if cp_size != tree_size {
        return Err(VerifyError::InvalidSigstore(
            "checkpoint treeSize disagrees with inclusionProof",
        ));
    }
    let cp_root: [u8; 32] = Base64::decode_vec(cp_root_b64)
        .map_err(|_| VerifyError::InvalidSigstore("invalid checkpoint rootHash base64"))?
        .try_into()
        .map_err(|_| VerifyError::InvalidSigstore("checkpoint rootHash must be 32 bytes"))?;
    if cp_root != expected_root {
        return Err(VerifyError::InvalidSigstore(
            "checkpoint rootHash disagrees with inclusionProof",
        ));
    }

    let signed_payload = format!("{note_body}\n");
    let mut checkpoint_sig_verified = false;
    for sig_line in sig_block.lines() {
        let Some(rest) = sig_line.strip_prefix("\u{2014} ") else {
            continue;
        };
        let Some((_, b64)) = rest.split_once(' ') else {
            continue;
        };
        let Ok(raw) = Base64::decode_vec(b64) else {
            continue;
        };
        if raw.len() <= 4 || raw[..4] != rekor_trust.log_id[..4] {
            continue;
        }
        if verify_rekor_sig(rekor_trust, signed_payload.as_bytes(), &raw[4..]).is_ok() {
            checkpoint_sig_verified = true;
            break;
        }
    }
    if !checkpoint_sig_verified {
        return Err(VerifyError::InvalidSigstore(
            "Rekor checkpoint signature verification failed",
        ));
    }

    // Compute and verify RFC 6962 Merkle root.
    let computed_root = compute_merkle_root(leaf_bytes, proof_index, tree_size, &hashes)?;
    if computed_root != cp_root {
        return Err(VerifyError::InvalidSigstore(
            "Merkle inclusion proof root does not match signed checkpoint",
        ));
    }
    Ok(())
}

fn compute_merkle_root(
    leaf_bytes: &[u8],
    log_index: u64,
    tree_size: u64,
    hashes: &[[u8; 32]],
) -> Result<[u8; 32], VerifyError> {
    if tree_size == 0 || log_index >= tree_size {
        return Err(VerifyError::InvalidSigstore(
            "Merkle logIndex out of bounds",
        ));
    }
    let mut idx = log_index;
    let mut last = tree_size - 1;
    let mut hash: [u8; 32] = {
        let mut h = Sha256::new();
        h.update([0x00]);
        h.update(leaf_bytes);
        h.finalize().into()
    };
    for sibling in hashes {
        if last == 0 {
            return Err(VerifyError::InvalidSigstore(
                "extra hashes in Merkle inclusion proof",
            ));
        }
        if (idx & 1) == 1 || idx == last {
            hash = hash_children(sibling, &hash);
            while (idx & 1) == 0 && idx != 0 {
                idx >>= 1;
                last >>= 1;
            }
        } else {
            hash = hash_children(&hash, sibling);
        }
        idx >>= 1;
        last >>= 1;
    }
    if last != 0 {
        return Err(VerifyError::InvalidSigstore(
            "incomplete Merkle inclusion proof",
        ));
    }
    Ok(hash)
}

fn hash_children(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn verify_rekor_sig(rekor: &RekorLogTrust, message: &[u8], sig: &[u8]) -> Result<(), ()> {
    match &rekor.key {
        RekorPublicKey::EcdsaP256Sha256(point) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point.as_slice())
                .verify(message, sig)
                .map_err(|_| ())
        }
        RekorPublicKey::Ed25519(pubkey) => {
            let vk = Ed25519VerifyingKey::from_bytes(pubkey).map_err(|_| ())?;
            let sig_arr: [u8; 64] = sig.try_into().map_err(|_| ())?;
            let ed_sig = Ed25519Signature::from_bytes(&sig_arr);
            vk.verify_strict(message, &ed_sig).map_err(|_| ())
        }
    }
}

fn verify_rekor_dsse_body(
    body_bytes: &[u8],
    dsse_payload_bytes: &[u8],
    dsse_sig_b64: &str,
    leaf_cert_der: &[u8],
) -> Result<(), VerifyError> {
    let body: RekorDsseBody = parse_strict_json(body_bytes)
        .map_err(|_| VerifyError::InvalidSigstore("malformed Rekor canonicalizedBody JSON"))?;
    if body.kind != "dsse" || body.api_version != "0.0.1" {
        return Err(VerifyError::InvalidSigstore(
            "unexpected Rekor canonicalizedBody kind or apiVersion",
        ));
    }
    let expected_payload_hash = hex_encode(&Sha256::digest(dsse_payload_bytes));
    if body.spec.payload_hash.algorithm != "sha256"
        || body.spec.payload_hash.value != expected_payload_hash
    {
        return Err(VerifyError::InvalidSigstore(
            "Rekor entry payloadHash does not match DSSE payload",
        ));
    }

    let matched = body.spec.signatures.iter().any(|entry_sig| {
        if entry_sig.signature != dsse_sig_b64 {
            return false;
        }
        let Ok(pem_bytes) = Base64::decode_vec(&entry_sig.verifier) else {
            return false;
        };
        let Ok(der_bytes) = decode_pem_certificate(&pem_bytes) else {
            return false;
        };
        der_bytes.as_slice() == leaf_cert_der
    });
    if !matched {
        return Err(VerifyError::InvalidSigstore(
            "Rekor entry signature or verifier certificate does not match bundle",
        ));
    }
    Ok(())
}

fn decode_pem_certificate(pem_bytes: &[u8]) -> Result<Vec<u8>, ()> {
    let text = std::str::from_utf8(pem_bytes).map_err(|_| ())?;
    let trimmed = text.trim();
    let body = trimmed
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or(())?;
    let mut b64 = String::with_capacity(body.len());
    for ch in body.chars() {
        match ch {
            '\r' | '\n' | ' ' | '\t' => {}
            c if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') => b64.push(c),
            _ => return Err(()),
        }
    }
    Base64::decode_vec(&b64).map_err(|_| ())
}

fn dsse_pae(payload_type: &[u8], payload: &[u8]) -> Vec<u8> {
    let header_a = format!("DSSEv1 {} ", payload_type.len());
    let header_b = format!(" {} ", payload.len());
    let mut out =
        Vec::with_capacity(header_a.len() + payload_type.len() + header_b.len() + payload.len());
    out.extend_from_slice(header_a.as_bytes());
    out.extend_from_slice(payload_type);
    out.extend_from_slice(header_b.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn parse_u64_strict(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    text.parse::<u64>().ok()
}

#[cfg(test)]
#[path = "sigstore_tests.rs"]
pub(crate) mod tests;
